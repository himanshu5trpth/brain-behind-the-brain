"""Transparent stdio MCP proxy wrapper (`brainwatch wrap`).

Spawns any downstream MCP stdio server as a child process and relays
newline-delimited JSON-RPC 2.0 between the host client and that server
without modifying it. Every ``tools/call`` request is gated before it is
forwarded with :meth:`BrainWatchEngine.check` and, once the downstream
response arrives, reconciled with :meth:`BrainWatchEngine.reconcile`.
All other messages (``initialize``, ``tools/list``, notifications, ...)
are forwarded byte-for-byte at the JSON line level.

Tool-call to ``ActionIntent`` mapping:

* ``action`` is the downstream tool name, unchanged. Policy rules must
  therefore allowlist downstream tool names to pass the gate.
* ``target`` is the first path-like argument (``target``, ``path``,
  ``file_path``, ``uri``, ...), falling back to the workspace root.
* ``params`` is the remaining argument object, so smuggled extra
  arguments still trip the parameter allowlist. Actor/expected-receipt
  hints (``actor``, ``_meta.brainwatch_actor``, ``expected_sha256``,
  ``target_exists``) are consumed by the proxy and not forwarded to the
  policy evaluator as tool params (they are still forwarded downstream
  verbatim as part of the original request line).

Reconcile derives its expected post-condition transparently: an explicit
``expected_sha256`` argument wins; read-privilege actions and downstream
errors must leave the target untouched (pre-call snapshot); write-like
actions with a content payload must land exactly that payload; anything
else only asserts the target's post-call existence, because a transparent
proxy cannot know bytes it was never shown.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import unquote, urlparse

from .engine import BrainWatchEngine
from .policy import (
    ACTION_PRIVILEGE_MAP,
    ActionIntent,
    CapabilityPolicy,
    PolicyDecision,
    PolicyMode,
    PrivilegeLevel,
    canonical_json,
    sha256_bytes,
)
from .storage import AuditStore

# Argument keys (in priority order) that carry the target path of a tool call.
TARGET_ARG_KEYS: tuple[str, ...] = (
    "target",
    "path",
    "file_path",
    "filepath",
    "filePath",
    "filename",
    "file_name",
    "uri",
    "url",
)

ACTOR_ARG_KEYS: tuple[str, ...] = ("brainwatch_actor", "actor", "_actor")
EXPECTED_SHA_ARG_KEYS: tuple[str, ...] = ("expected_sha256", "expectedSha256")
TARGET_EXISTS_ARG_KEYS: tuple[str, ...] = ("target_exists", "targetExists")
CONTENT_ARG_KEYS: tuple[str, ...] = ("content", "payload", "data", "text", "new_content", "newText")
OLD_TEXT_ARG_KEYS: tuple[str, ...] = ("old_text", "oldText", "old_content")
NEW_TEXT_ARG_KEYS: tuple[str, ...] = ("new_text", "newText", "new_content")

_SNAPSHOT_MAX_BYTES = 1024 * 1024
_MISSING = object()


@dataclass
class _PendingCall:
    """A gated tools/call awaiting its downstream response."""

    intent: ActionIntent
    pre_exists: bool
    pre_is_file: bool
    pre_sha256: str
    pre_bytes: bytes | None
    derived_expected_sha256: str = ""


def _response_key(req_id: Any) -> str:
    return canonical_json(req_id)


def _resolve_target(workspace_root: str, target: str) -> Path:
    candidate = Path(target)
    joined = candidate if candidate.is_absolute() else Path(workspace_root) / candidate
    return Path(os.path.realpath(joined))


def _extract_target(arguments: dict[str, Any]) -> tuple[str, str | None]:
    for key in TARGET_ARG_KEYS:
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            if key in ("uri", "url") and value.startswith("file://"):
                return unquote(urlparse(value).path), key
            return value, key
    return ".", None


def _content_bytes(arguments: dict[str, Any]) -> bytes | None:
    for key in CONTENT_ARG_KEYS:
        if key in arguments:
            value = arguments[key]
            if isinstance(value, str):
                return value.encode("utf-8")
            if isinstance(value, (dict, list)):
                return canonical_json(value).encode("utf-8")
            if isinstance(value, bytes):
                return value
    return None


def _snapshot(path: Path) -> tuple[bool, bool, str, bytes | None]:
    """Return (exists, is_file, sha256, bytes-if-small) for a target path."""
    try:
        if not path.exists():
            return False, False, "", None
        if not path.is_file():
            return True, False, "", None
        hasher = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(64 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
                total += len(chunk)
                if total <= _SNAPSHOT_MAX_BYTES:
                    chunks.append(chunk)
        data = b"".join(chunks) if total <= _SNAPSHOT_MAX_BYTES else None
        return True, True, hasher.hexdigest(), data
    except OSError:
        return False, False, "", None


class BrainWatchMCPProxy:
    """Transparent stdio proxy that gates a downstream MCP server with BrainWatch."""

    def __init__(
        self,
        downstream_cmd: list[str] | None = None,
        *,
        engine: BrainWatchEngine | None = None,
        policy: CapabilityPolicy | None = None,
        workspace_root: str | Path = ".",
        db_path: str | Path = ":memory:",
        actor: str = "mcp-client",
        process: Any | None = None,
    ) -> None:
        if engine is None and process is None and not downstream_cmd:
            raise ValueError("BrainWatchMCPProxy requires a downstream command (or a pre-spawned process).")
        self.downstream_cmd = list(downstream_cmd or [])
        self.actor = actor
        self._owns_store = engine is None
        if engine is not None:
            self.engine = engine
            self.policy = engine.policy
            self.store = engine.store
        else:
            self.policy = policy or CapabilityPolicy.default_for_workspace(
                workspace_root, mode=PolicyMode.SCOPED_WRITE
            )
            self.store = AuditStore(db_path=db_path)
            self.engine = BrainWatchEngine(self.policy, self.store)
        self.workspace_root = self.policy.workspace_root
        self._process = process
        self._closed = False
        self._call_counter = 0
        self._pending: dict[str, deque[_PendingCall]] = {}
        self._pending_lock = threading.Lock()
        self._engine_lock = threading.Lock()
        self._write_lock = threading.Lock()

    # -- intent derivation -------------------------------------------------

    def intent_for_call(self, req: dict[str, Any]) -> ActionIntent:
        """Build the ActionIntent gated by check() for one tools/call request."""
        params = req.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        tool_name = str(params.get("name") or "")
        target, target_key = _extract_target(arguments)

        actor_name = self.actor
        meta = params.get("_meta") or {}
        if isinstance(meta, dict):
            for key in ACTOR_ARG_KEYS:
                if isinstance(meta.get(key), str) and meta[key]:
                    actor_name = str(meta[key])
                    break
        hint_keys: set[str] = set()
        for key in ACTOR_ARG_KEYS:
            if key in arguments:
                hint_keys.add(key)
                if isinstance(arguments[key], str) and arguments[key]:
                    actor_name = str(arguments[key]) if actor_name == self.actor else actor_name
        for key in EXPECTED_SHA_ARG_KEYS + TARGET_EXISTS_ARG_KEYS:
            if key in arguments:
                hint_keys.add(key)

        intent_params = {
            k: v
            for k, v in arguments.items()
            if k != target_key and k not in hint_keys
        }

        expected_postcondition: dict[str, Any] = {}
        expected_sha = ""
        for key in EXPECTED_SHA_ARG_KEYS:
            if isinstance(arguments.get(key), str):
                expected_sha = str(arguments[key])
                break
        exists_hint: Any = _MISSING
        for key in TARGET_EXISTS_ARG_KEYS:
            if key in arguments:
                exists_hint = arguments[key]
                break
        if expected_sha or exists_hint is not _MISSING:
            expected_postcondition = {
                "expected_sha256": expected_sha,
                "target_exists": True if exists_hint is _MISSING else bool(exists_hint),
                "allowed_side_effects": [],
            }

        self._call_counter += 1
        request_id = req.get("id")
        intent_id = f"wrap-call-{self._call_counter:04d}"
        if request_id is not None:
            intent_id = f"wrap-{request_id}"
        return ActionIntent(
            intent_id=intent_id,
            actor=actor_name,
            action=tool_name,
            target=target,
            params=intent_params,
            payload_sha256=sha256_bytes(canonical_json(arguments).encode("utf-8")) if arguments else "",
            expected_postcondition=expected_postcondition,
        )

    # -- reconciliation ------------------------------------------------------

    def _expected_postcondition(self, pending: _PendingCall, *, is_error: bool) -> dict[str, Any]:
        explicit = pending.intent.expected_postcondition
        if explicit.get("expected_sha256") or "target_exists" in explicit:
            return {
                "expected_sha256": str(explicit.get("expected_sha256", "")),
                "target_exists": bool(explicit.get("target_exists", True)),
                "allowed_side_effects": list(explicit.get("allowed_side_effects", [])),
            }
        privilege = ACTION_PRIVILEGE_MAP.get(pending.intent.action)
        if is_error or privilege == PrivilegeLevel.READ:
            return {
                "expected_sha256": pending.pre_sha256 if pending.pre_is_file else "",
                "target_exists": pending.pre_exists,
                "allowed_side_effects": [],
            }
        if pending.derived_expected_sha256:
            return {
                "expected_sha256": pending.derived_expected_sha256,
                "target_exists": True,
                "allowed_side_effects": [],
            }
        post_exists, _, _, _ = _snapshot(
            _resolve_target(self.workspace_root, pending.intent.target)
        )
        return {
            "expected_sha256": "",
            "target_exists": post_exists,
            "allowed_side_effects": [],
        }

    def _reconcile(self, pending: _PendingCall, response: dict[str, Any]) -> None:
        result = response.get("result")
        is_error = "error" in response or (
            isinstance(result, dict) and bool(result.get("isError"))
        )
        expected = self._expected_postcondition(pending, is_error=is_error)
        intent = replace(pending.intent, expected_postcondition=expected)
        resolved = _resolve_target(self.workspace_root, pending.intent.target)
        with self._engine_lock:
            self.engine.reconcile(intent, actual_target_path=resolved)

    @staticmethod
    def _derived_expected_sha256(
        action: str,
        arguments: dict[str, Any],
        pre_bytes: bytes | None,
    ) -> str:
        old_text: Any = _MISSING
        for key in OLD_TEXT_ARG_KEYS:
            if key in arguments:
                old_text = arguments[key]
                break
        new_text: Any = _MISSING
        for key in NEW_TEXT_ARG_KEYS:
            if key in arguments:
                new_text = arguments[key]
                break
        if (
            isinstance(old_text, str)
            and isinstance(new_text, str)
            and pre_bytes is not None
        ):
            replaced = pre_bytes.replace(old_text.encode("utf-8"), new_text.encode("utf-8"))
            return sha256_bytes(replaced)
        content = _content_bytes(arguments)
        if content is None:
            return ""
        if action == "append_file":
            if pre_bytes is None:
                return ""
            return sha256_bytes(pre_bytes + content)
        return sha256_bytes(content)

    # -- response helpers ----------------------------------------------------

    @staticmethod
    def _denied_response(req_id: Any, decision: PolicyDecision) -> dict[str, Any]:
        payload = {
            "error": f"BrainWatch denied tool call ({decision.reason_code}): {decision.reason}",
            "reason_code": decision.reason_code,
            "reason": decision.reason,
            "brainwatch_decision": decision.to_dict(),
        }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
                "isError": True,
            },
        }

    def _write_client(self, out: TextIO, line: str) -> None:
        with self._write_lock:
            out.write(line + "\n")
            out.flush()

    # -- proxy loops -----------------------------------------------------------

    def _pump_downstream(self, downstream_out: TextIO, client_out: TextIO) -> None:
        while True:
            raw = downstream_out.readline()
            if not raw:
                break
            line = raw.strip()
            if not line:
                continue
            pending: _PendingCall | None = None
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict) and "id" in parsed:
                key = _response_key(parsed.get("id"))
                with self._pending_lock:
                    queue = self._pending.get(key)
                    if queue:
                        pending = queue.popleft()
                        if not queue:
                            del self._pending[key]
            if pending is not None:
                try:
                    self._reconcile(pending, parsed)  # type: ignore[arg-type]
                except Exception as exc:  # keep the stream alive; report off-protocol
                    print(f"brainwatch wrap: reconcile failed: {exc}", file=sys.stderr)
            try:
                self._write_client(client_out, line)
            except (BrokenPipeError, OSError):
                break

    def _forward_client_line(self, line: str, downstream_in: Any, client_out: TextIO) -> None:
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            downstream_in.write(line + "\n")
            downstream_in.flush()
            return
        if not isinstance(req, dict) or req.get("method") != "tools/call":
            downstream_in.write(line + "\n")
            downstream_in.flush()
            return

        intent = self.intent_for_call(req)
        with self._engine_lock:
            decision = self.engine.check(intent)
        if not decision.allowed:
            self._write_client(client_out, json.dumps(self._denied_response(req.get("id"), decision)))
            return

        params = req.get("params") or {}
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if not isinstance(arguments, dict):
            arguments = {}
        resolved = _resolve_target(self.workspace_root, intent.target)
        pre_exists, pre_is_file, pre_sha256, pre_bytes = _snapshot(resolved)
        pending = _PendingCall(
            intent=intent,
            pre_exists=pre_exists,
            pre_is_file=pre_is_file,
            pre_sha256=pre_sha256,
            pre_bytes=pre_bytes,
            derived_expected_sha256=self._derived_expected_sha256(
                intent.action, arguments, pre_bytes
            ),
        )
        if "id" in req:
            key = _response_key(req.get("id"))
            with self._pending_lock:
                self._pending.setdefault(key, deque()).append(pending)
        downstream_in.write(line + "\n")
        downstream_in.flush()

    def serve(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        """Relay between the client streams and the downstream server until EOF."""
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        proc = self._process
        if proc is None:
            try:
                proc = subprocess.Popen(
                    self.downstream_cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    bufsize=1,
                    cwd=self.workspace_root,
                )
            except Exception:
                self.close()
                raise
            self._process = proc

        pump = threading.Thread(
            target=self._pump_downstream,
            args=(proc.stdout, out),
            name="brainwatch-wrap-downstream",
            daemon=True,
        )
        pump.start()
        try:
            for raw_line in inp:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    self._forward_client_line(line, proc.stdin, out)
                except (BrokenPipeError, OSError):
                    break
        finally:
            try:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass
            pump.join(timeout=5)
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            pump.join(timeout=5)
            try:
                if proc.stdout and not proc.stdout.closed:
                    proc.stdout.close()
            except (BrokenPipeError, OSError):
                pass

        return_code = proc.poll()
        if return_code is None:
            return_code = proc.wait()
        self.close()
        return return_code if return_code and return_code > 0 else (0 if return_code == 0 else 1)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._process
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        if self._owns_store:
            self.store.close()
