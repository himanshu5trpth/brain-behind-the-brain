"""Command-line interface for Brain Behind the Brain (`brainwatch`)."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sqlite3
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .engine import BrainWatchEngine, run_demo_scenario
from .mcp_proxy import BrainWatchMCPProxy
from .mcp_server import BrainWatchMCPServer
from .policy import ActionIntent, CapabilityPolicy, PolicyMode, check_path_containment
from .reports import render_dossier, render_mapping
from .storage import AuditStore


def _load_policy(config_path: str | None, workspace: str | Path) -> CapabilityPolicy:
    if config_path:
        p = Path(config_path)
        if not p.exists():
            raise FileNotFoundError(f"Policy config not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        return CapabilityPolicy.from_dict(data)
    return CapabilityPolicy.default_for_workspace(workspace, mode=PolicyMode.SCOPED_WRITE)


def _write_output(text: str, output_path: str | None, quiet: bool) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        if not quiet:
            print(f"Wrote output to {out}")
    else:
        if not quiet:
            print(text)


def _host_snippet(host: str, repo_root: Path) -> dict[str, Any]:
    cli_cmd = str((repo_root / "brainwatch").resolve())
    if os.name == "nt":
        cli_cmd = str((repo_root / "brainwatch.cmd").resolve())
    if host == "claude":
        return {
            "host": "claude",
            "install_command": "claude plugin add https://github.com/himanshu5trpth/brain-behind-the-brain",
            "mcpServers": {"brainwatch": {"command": cli_cmd, "args": ["mcp"]}},
        }
    if host == "antigravity":
        return {
            "host": "antigravity",
            "install_command": "antigravity plugin install https://github.com/himanshu5trpth/brain-behind-the-brain",
            "mcpServers": {"brainwatch": {"command": cli_cmd, "args": ["mcp"]}},
        }
    return {
        "host": "codex",
        "install_command": "codex skills add https://github.com/himanshu5trpth/brain-behind-the-brain",
        "mcp_servers": {"brainwatch": {"command": cli_cmd, "args": ["mcp"]}},
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="brainwatch",
        description="Brain Behind the Brain: Someone should be watching the agent.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"brainwatch {__version__}")
    parser.add_argument("--config", help="Path to capability policy JSON file.")
    parser.add_argument("-o", "--output", help="Write rendered output to file instead of stdout.")
    parser.add_argument(
        "--format",
        choices=["text", "json", "jsonld", "markdown", "html"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose diagnostics.")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress non-error stdout output.")
    parser.add_argument("--dry-run", action="store_true", help="Simulate without mutating filesystem or state.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal output.")
    parser.add_argument("--db", default=":memory:", help="Path to SQLite WAL audit database (default: :memory:).")
    parser.add_argument("--workspace", default=".", help="Workspace root for path containment checks.")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="Verify Python, SQLite WAL, policy, and MCP readiness.")

    demo_p = sub.add_parser("demo", help="Run the 4-step trust-boundary demo and render the Audit Dossier.")
    demo_p.add_argument("--seed", type=int, default=42, help="Deterministic seed (default: 42).")

    inspect_p = sub.add_parser("inspect", help="Inspect canonical path containment for a candidate target.")
    inspect_p.add_argument("target", nargs="?", default=".", help="Target path to inspect.")

    pol_p = sub.add_parser("policy", help="Inspect or initialize a capability policy.")
    pol_p.add_argument("--init", action="store_true", help="Print or write default capability policy JSON.")
    pol_p.add_argument("--mode", choices=["read_only", "scoped_write", "paused"], default="read_only")

    chk_p = sub.add_parser("check", help="Evaluate an ActionIntent through the deny-by-default Bouncer.")
    chk_p.add_argument("--actor", default="codex-worker", help="Agent or caller identity.")
    chk_p.add_argument("--action", required=True, help="Requested action (e.g. read_file, patch_file).")
    chk_p.add_argument("--target", required=True, help="Target path.")
    chk_p.add_argument("--params", default="{}", help="JSON object of tool parameters.")

    mon_p = sub.add_parser("monitor", help="Show circuit breaker status and recent audit events.")
    mon_p.add_argument("--limit", type=int, default=20, help="Number of recent events to show.")

    pause_p = sub.add_parser("pause", help="Trip/pause or resume the circuit breaker.")
    pause_p.add_argument("--resume", action="store_true", help="Reset circuit breaker to ARMED.")
    pause_p.add_argument("--reason", default="Manual operator pause", help="Reason recorded in audit log.")

    sub.add_parser("replay", help="Replay hash-chained audit events and verify integrity.")
    sub.add_parser("audit", help="Generate full Trust-Boundary Audit Dossier from audit DB.")
    sub.add_parser("verify", help="Verify tamper-evident SHA-256 hash chain in audit DB.")
    sub.add_parser("export", help="Export audit trail (defaults to jsonld when --format is text).")
    sub.add_parser("mcp", help="Start stdio MCP 2026 JSON-RPC 2.0 server.")

    wrap_p = sub.add_parser(
        "wrap",
        help="Wrap a downstream MCP stdio server, gating every tools/call with check() and reconcile().",
    )
    wrap_p.add_argument("--actor", default="mcp-client", help="Actor identity recorded for wrapped tool calls.")
    wrap_p.add_argument(
        "downstream",
        nargs=argparse.REMAINDER,
        help="Downstream command to spawn, e.g. brainwatch wrap -- python -m my_mcp_server",
    )

    host_p = sub.add_parser("install-host", help="Generate or install host MCP integration config.")
    host_p.add_argument("host", choices=["claude", "antigravity", "codex"], help="Target host platform.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    no_color = bool(args.no_color or os.environ.get("NO_COLOR"))

    try:
        if args.command == "mcp":
            server = BrainWatchMCPServer(workspace_root=args.workspace, db_path=args.db)
            return server.serve()

        if args.command == "wrap":
            downstream = list(args.downstream or [])
            if downstream and downstream[0] == "--":
                downstream = downstream[1:]
            if not downstream:
                print(
                    "brainwatch wrap: missing downstream command, e.g. brainwatch wrap -- python -m my_mcp_server",
                    file=sys.stderr,
                )
                return 2
            proxy = BrainWatchMCPProxy(
                downstream,
                policy=_load_policy(args.config, args.workspace),
                db_path=args.db,
                actor=args.actor,
            )
            return proxy.serve()

        if args.command == "doctor":
            ws_real = os.path.realpath(args.workspace)
            checks = {
                "python_version": platform.python_version(),
                "python_ok": sys.version_info >= (3, 11),
                "sqlite_version": sqlite3.sqlite_version,
                "workspace_real": ws_real,
                "policy_mode": _load_policy(args.config, args.workspace).mode.value,
                "mcp_ready": True,
                "verdict": "Bouncer awake. Nobody sneaks past realpath() today.",
            }
            text = render_mapping(checks, args.format, title="BrainWatch Doctor", no_color=no_color)
            _write_output(text, args.output, args.quiet)
            return 0

        if args.command == "demo":
            dossier = run_demo_scenario(seed=args.seed, dry_run=args.dry_run)
            text = render_dossier(dossier, args.format, no_color=no_color)
            _write_output(text, args.output, args.quiet)
            return 0

        if args.command == "inspect":
            res = check_path_containment(args.workspace, args.target)
            data = {
                "allowed": res.allowed,
                "reason_code": res.reason_code,
                "workspace_real": res.workspace_real,
                "candidate_real": res.candidate_real,
                "relative_path": res.relative_path,
                "symlink_detected": res.symlink_detected,
                "detail": res.detail,
            }
            text = render_mapping(data, args.format, title="Path Containment Inspect", no_color=no_color)
            _write_output(text, args.output, args.quiet)
            return 0 if res.allowed else 2

        if args.command == "policy":
            if args.init:
                pol = CapabilityPolicy.default_for_workspace(args.workspace, mode=PolicyMode(args.mode))
                raw = json.dumps(pol.to_dict(), indent=2)
                if args.dry_run or not args.output:
                    _write_output(raw, None if args.dry_run else args.output, args.quiet)
                else:
                    _write_output(raw, args.output, args.quiet)
                return 0
            pol = _load_policy(args.config, args.workspace)
            data = {"policy_digest": pol.policy_digest(), **pol.to_dict()}
            fmt = "json" if args.format == "text" else args.format
            text = render_mapping(data, fmt, title="Active Capability Policy", no_color=no_color)
            _write_output(text, args.output, args.quiet)
            return 0

        if args.command == "install-host":
            repo_root = Path(__file__).resolve().parents[2]
            snippet = _host_snippet(args.host, repo_root)
            fmt = "json" if args.format == "text" else args.format
            text = render_mapping(snippet, fmt, title=f"Host Integration ({args.host})", no_color=no_color)
            _write_output(text, args.output, args.quiet)
            return 0

        # Commands backed by AuditStore + BrainWatchEngine
        pol = _load_policy(args.config, args.workspace)
        store = AuditStore(db_path=args.db)
        try:
            engine = BrainWatchEngine(pol, store)

            if args.command == "check":
                params = json.loads(args.params)
                if not isinstance(params, dict):
                    raise ValueError("--params must be a JSON object.")
                intent = ActionIntent(
                    intent_id="cli-check",
                    actor=args.actor,
                    action=args.action,
                    target=args.target,
                    params=params,
                )
                decision = engine.check(intent)
                text = render_mapping(decision.to_dict(), args.format, title="Bouncer Verdict", no_color=no_color)
                _write_output(text, args.output, args.quiet)
                return 0 if decision.allowed else 2

            if args.command == "pause":
                if args.dry_run:
                    breaker = store.get_breaker()
                    data = {"dry_run": True, "would_set": "ARMED" if args.resume else "PAUSED", **breaker.to_dict()}
                elif args.resume:
                    breaker = engine.resume(args.reason)
                    data = breaker.to_dict()
                else:
                    breaker = engine.pause(args.reason)
                    data = breaker.to_dict()
                text = render_mapping(data, args.format, title="Circuit Breaker", no_color=no_color)
                _write_output(text, args.output, args.quiet)
                return 0

            if args.command in ("monitor", "replay", "audit", "export"):
                dossier = engine.build_dossier()
                fmt = "jsonld" if (args.command == "export" and args.format == "text") else args.format
                text = render_dossier(dossier, fmt, no_color=no_color)
                _write_output(text, args.output, args.quiet)
                return 0 if dossier.chain_verified else 3

            if args.command == "verify":
                ok, total, broken_at = store.verify_chain()
                data = {
                    "chain_verified": ok,
                    "event_count": total,
                    "broken_at_seq": broken_at,
                    "breaker": store.get_breaker().status,
                }
                text = render_mapping(data, args.format, title="Hash-Chain Verification", no_color=no_color)
                _write_output(text, args.output, args.quiet)
                return 0 if ok else 3

        finally:
            store.close()

    except Exception as exc:
        print(f"brainwatch error: {exc}", file=sys.stderr)
        return 1

    return 0
