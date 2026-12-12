"""SQLite WAL hash-chained audit store and canonical JSON-LD exporter."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .policy import canonical_json

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class CircuitBreakerState:
    """Persistent state of the BrainWatch circuit breaker."""

    status: str  # ARMED | TRIPPED | PAUSED
    violation_count: int
    trip_reason: str
    updated_at: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuditEvent:
    """Single hash-chained entry in the tamper-evident audit log."""

    seq: int
    event_id: str
    timestamp: float
    event_type: str
    actor: str
    action: str
    target: str
    verdict: str
    reason_code: str
    reason: str
    payload_sha256: str
    metadata: dict[str, Any]
    prev_hash: str
    event_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_event_hash(
    *,
    seq: int,
    event_id: str,
    timestamp: float,
    event_type: str,
    actor: str,
    action: str,
    target: str,
    verdict: str,
    reason_code: str,
    reason: str,
    payload_sha256: str,
    metadata: dict[str, Any],
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 hash linking this event to prev_hash."""
    body = {
        "seq": seq,
        "event_id": event_id,
        "timestamp": round(timestamp, 6),
        "event_type": event_type,
        "actor": actor,
        "action": action,
        "target": target,
        "verdict": verdict,
        "reason_code": reason_code,
        "reason": reason,
        "payload_sha256": payload_sha256,
        "metadata": metadata,
        "prev_hash": prev_hash,
    }
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


class AuditStore:
    """SQLite WAL-backed tamper-evident audit log and circuit breaker state."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: the MCP proxy reconciles from its downstream
        # pump thread; callers serialize access with their own lock.
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        cur = self._conn.cursor()
        if self.db_path != ":memory:":
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                timestamp REAL NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                verdict TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                reason TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS circuit_breaker (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                status TEXT NOT NULL,
                violation_count INTEGER NOT NULL,
                trip_reason TEXT NOT NULL,
                updated_at REAL NOT NULL
            );
            """
        )
        cur.execute(
            """
            INSERT OR IGNORE INTO circuit_breaker (id, status, violation_count, trip_reason, updated_at)
            VALUES (1, 'ARMED', 0, '', ?);
            """,
            (round(time.time(), 6),),
        )
        self._conn.commit()

    def get_breaker(self) -> CircuitBreakerState:
        row = self._conn.execute(
            "SELECT status, violation_count, trip_reason, updated_at FROM circuit_breaker WHERE id = 1;"
        ).fetchone()
        return CircuitBreakerState(
            status=str(row["status"]),
            violation_count=int(row["violation_count"]),
            trip_reason=str(row["trip_reason"]),
            updated_at=float(row["updated_at"]),
        )

    def set_breaker(
        self,
        *,
        status: str,
        violation_count: int | None = None,
        trip_reason: str = "",
        now: float | None = None,
    ) -> CircuitBreakerState:
        current = self.get_breaker()
        count = current.violation_count if violation_count is None else violation_count
        ts = round(time.time() if now is None else now, 6)
        self._conn.execute(
            """
            UPDATE circuit_breaker
            SET status = ?, violation_count = ?, trip_reason = ?, updated_at = ?
            WHERE id = 1;
            """,
            (status, count, trip_reason, ts),
        )
        self._conn.commit()
        return self.get_breaker()

    def record_violation(self, *, max_violations: int, reason: str, now: float | None = None) -> CircuitBreakerState:
        current = self.get_breaker()
        new_count = current.violation_count + 1
        if new_count >= max_violations:
            return self.set_breaker(
                status="TRIPPED",
                violation_count=new_count,
                trip_reason=reason,
                now=now,
            )
        return self.set_breaker(
            status=current.status,
            violation_count=new_count,
            trip_reason=current.trip_reason,
            now=now,
        )

    def append_event(
        self,
        *,
        event_id: str,
        event_type: str,
        actor: str,
        action: str,
        target: str,
        verdict: str,
        reason_code: str,
        reason: str,
        payload_sha256: str = "",
        metadata: dict[str, Any] | None = None,
        timestamp: float | None = None,
    ) -> AuditEvent:
        ts = round(time.time() if timestamp is None else timestamp, 6)
        meta = metadata or {}
        last_row = self._conn.execute(
            "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1;"
        ).fetchone()
        if last_row is None:
            next_seq = 1
            prev_hash = GENESIS_HASH
        else:
            next_seq = int(last_row["seq"]) + 1
            prev_hash = str(last_row["event_hash"])

        event_hash = compute_event_hash(
            seq=next_seq,
            event_id=event_id,
            timestamp=ts,
            event_type=event_type,
            actor=actor,
            action=action,
            target=target,
            verdict=verdict,
            reason_code=reason_code,
            reason=reason,
            payload_sha256=payload_sha256,
            metadata=meta,
            prev_hash=prev_hash,
        )

        self._conn.execute(
            """
            INSERT INTO audit_events (
                seq, event_id, timestamp, event_type, actor, action, target,
                verdict, reason_code, reason, payload_sha256, metadata_json,
                prev_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                next_seq,
                event_id,
                ts,
                event_type,
                actor,
                action,
                target,
                verdict,
                reason_code,
                reason,
                payload_sha256,
                canonical_json(meta),
                prev_hash,
                event_hash,
            ),
        )
        self._conn.commit()
        return AuditEvent(
            seq=next_seq,
            event_id=event_id,
            timestamp=ts,
            event_type=event_type,
            actor=actor,
            action=action,
            target=target,
            verdict=verdict,
            reason_code=reason_code,
            reason=reason,
            payload_sha256=payload_sha256,
            metadata=meta,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )

    def list_events(self, limit: int | None = None) -> list[AuditEvent]:
        if limit is not None:
            rows = self._conn.execute(
                "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?;", (limit,)
            ).fetchall()
            rows = list(reversed(rows))
        else:
            rows = self._conn.execute("SELECT * FROM audit_events ORDER BY seq ASC;").fetchall()
        events: list[AuditEvent] = []
        for row in rows:
            events.append(
                AuditEvent(
                    seq=int(row["seq"]),
                    event_id=str(row["event_id"]),
                    timestamp=float(row["timestamp"]),
                    event_type=str(row["event_type"]),
                    actor=str(row["actor"]),
                    action=str(row["action"]),
                    target=str(row["target"]),
                    verdict=str(row["verdict"]),
                    reason_code=str(row["reason_code"]),
                    reason=str(row["reason"]),
                    payload_sha256=str(row["payload_sha256"]),
                    metadata=json.loads(str(row["metadata_json"])),
                    prev_hash=str(row["prev_hash"]),
                    event_hash=str(row["event_hash"]),
                )
            )
        return events

    def verify_chain(self) -> tuple[bool, int, int | None]:
        """Verify every event's prev_hash and SHA-256 event_hash from genesis."""
        events = self.list_events()
        expected_prev = GENESIS_HASH
        for idx, ev in enumerate(events, start=1):
            if ev.seq != idx or ev.prev_hash != expected_prev:
                return False, len(events), ev.seq
            recomputed = compute_event_hash(
                seq=ev.seq,
                event_id=ev.event_id,
                timestamp=ev.timestamp,
                event_type=ev.event_type,
                actor=ev.actor,
                action=ev.action,
                target=ev.target,
                verdict=ev.verdict,
                reason_code=ev.reason_code,
                reason=ev.reason,
                payload_sha256=ev.payload_sha256,
                metadata=ev.metadata,
                prev_hash=ev.prev_hash,
            )
            if recomputed != ev.event_hash:
                return False, len(events), ev.seq
            expected_prev = ev.event_hash
        return True, len(events), None

    def export_jsonld(self) -> dict[str, Any]:
        """Export canonical JSON-LD audit trail."""
        events = self.list_events()
        chain_ok, total, broken_at = self.verify_chain()
        breaker = self.get_breaker()
        return {
            "@context": {
                "bw": "https://brainwatch.dev/ns/v1#",
                "schema": "https://schema.org/",
                "prov": "http://www.w3.org/ns/prov#",
                "events": "bw:events",
                "breaker": "bw:circuitBreaker",
                "chainVerified": "bw:chainVerified",
            },
            "@type": "bw:AuditTrail",
            "bw:chainVerified": chain_ok,
            "bw:eventCount": total,
            "bw:brokenAtSeq": broken_at,
            "breaker": breaker.to_dict(),
            "events": [
                {
                    "@type": "prov:Activity",
                    "bw:seq": ev.seq,
                    "bw:eventId": ev.event_id,
                    "prov:startedAtTime": ev.timestamp,
                    "bw:eventType": ev.event_type,
                    "prov:wasAssociatedWith": ev.actor,
                    "bw:action": ev.action,
                    "bw:target": ev.target,
                    "bw:verdict": ev.verdict,
                    "bw:reasonCode": ev.reason_code,
                    "bw:reason": ev.reason,
                    "bw:payloadSha256": ev.payload_sha256,
                    "bw:metadata": ev.metadata,
                    "bw:prevHash": ev.prev_hash,
                    "bw:eventHash": ev.event_hash,
                }
                for ev in events
            ],
        }

    def close(self) -> None:
        self._conn.close()
