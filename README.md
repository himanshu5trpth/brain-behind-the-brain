<p align="center">
  <img src="assets/logo.png" alt="Brain Behind the Brain mascot" width="220" />
</p>

<h1 align="center">Brain Behind the Brain</h1>

<p align="center"><em>Someone should be watching the agent.</em></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-84cc16.svg" alt="MIT License" /></a>
  <a href="https://github.com/himanshu5trpth/brain-behind-the-brain/releases"><img src="https://img.shields.io/badge/version-0.1.0-38bdf8.svg" alt="Version 0.1.0" /></a>
  <a href="https://github.com/himanshu5trpth/brain-behind-the-brain"><img src="https://img.shields.io/badge/platforms-Claude%20%7C%20Antigravity%20%7C%20Codex%20%7C%20CLI-f59e0b.svg" alt="Supported Platforms" /></a>
  <a href="https://github.com/himanshu5trpth/brain-behind-the-brain/actions/workflows/ci.yml"><img src="https://github.com/himanshu5trpth/brain-behind-the-brain/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
</p>

**Brain Behind the Brain** (`brainwatch`) is an independent neurosymbolic capability bouncer, digest-bound execution gate, and hash-chained audit monitor for tool-using AI agents. It sits one layer behind your agent, checks every proposed tool call against canonical path containment and parameter allowlists, binds human approvals to exact SHA-256 payload digests, reconciles post-execution filesystem receipts, and trips a circuit breaker the moment an agent tries to improvise.

## Why it matters and who benefits

Tool-using agents fail at trust boundaries in predictable ways: following symlinks outside a workspace, smuggling extra tool arguments, mutating a payload after approval, or leaving undeclared side effects behind.

- **Developers**: Catch path escapes, scope creep, and post-approval payload mutations before a single byte hits disk.
- **Researchers**: Record deterministic, hash-chained SQLite WAL logs and export canonical JSON-LD provenance trails for reproducible experiments.
- **Students**: Inspect every allowed and blocked step in a self-contained dark-mode HTML **Trust-Boundary Audit Dossier** with zero external dependencies.
- **Everyday users**: Keep agents in read-only mode by default and pause execution immediately with `brainwatch pause` when something looks off.

## How it works

<p align="center">
  <img src="assets/overview.png" alt="Brain Behind the Brain quick overview" width="900" />
</p>

## See it run

<p align="center">
  <img src="assets/demo.gif" alt="BrainWatch CLI and Trust-Boundary Audit Dossier demo" width="900" />
</p>

Full terminal output from the recorded run: [assets/demo-transcript.txt](assets/demo-transcript.txt).

## Platform packages

| Platform | Entry Point | Discovery Manifest | Slash / CLI Command |
| :--- | :--- | :--- | :--- |
| **Claude** | Plugin + MCP 2026 | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` | `/brainwatch` |
| **Antigravity** | Plugin + MCP 2026 | `plugin.json`, `.agents/plugins/marketplace.json` | `/brainwatch` |
| **ChatGPT / Codex** | Skill + MCP 2026 | `skills/brainwatch/SKILL.md`, `plugin.json` | `/brainwatch` |
| **CLI / Direct ZIP** | `brainwatch` / `brainwatch.cmd` | `pyproject.toml`, `src/brainwatch_cli.py` | `brainwatch --help` |

## Install

### Claude

```bash
claude plugin marketplace add https://github.com/himanshu5trpth/brain-behind-the-brain
claude plugin install brain-behind-the-brain
```

### Antigravity

```bash
antigravity plugin install https://github.com/himanshu5trpth/brain-behind-the-brain
```

### ChatGPT / Codex

```bash
codex skills add https://github.com/himanshu5trpth/brain-behind-the-brain
```

### Local pip (Python 3.11+, zero mandatory dependencies)

```bash
git clone https://github.com/himanshu5trpth/brain-behind-the-brain.git
cd brain-behind-the-brain
pip install -e .
brainwatch doctor
```

### Direct ZIP

Download the repository ZIP from GitHub, extract it, and run `./brainwatch --help` (Linux/macOS) or `brainwatch.cmd --help` (Windows).

## Quick start

```bash
# 1. Check runtime readiness
brainwatch doctor

# 2. Run the 4-step trust-boundary demo and open the dark-mode HTML dossier
brainwatch demo --format html --output dossier.html

# 3. Test a path escape against the Bouncer
brainwatch check --actor codex-worker --action read_file --target ../outside_secret.txt

# 4. Verify the tamper-evident SHA-256 audit chain
brainwatch --db .brainwatch/audit.db verify
```

## Detailed workflow

<p align="center">
  <img src="assets/architecture.png" alt="Brain Behind the Brain component architecture" width="960" />
</p>

1. **Bouncer & Scope Creep Alarm (`check`, `inspect`, `policy`)**: Evaluates each `ActionIntent` under a deny-by-default `CapabilityPolicy`. Uses `os.path.realpath` to resolve symlinks and block workspace escapes, enforces parameter allowlists, checks monotonic privilege attenuation, and blocks confused-deputy self-delegation.
2. **Digest-Bound Execution Gate (`approve`, `execute`)**: Issues a short-lived HMAC-SHA256 `CapabilityToken` bound to `(actor, action, canonical_target, payload_sha256, expiry)`. If an agent mutates even one byte after approval, `execute` fails closed with `PAYLOAD_DIGEST_MISMATCH`.
3. **Receipt Scanner & Circuit Breaker (`reconcile`, `pause`)**: Compares intended post-conditions (`expected_sha256`, `target_exists`, `allowed_side_effects`) against actual filesystem state. Any mismatch or repeated policy violation trips the circuit breaker (`TRIPPED` or `PAUSED`).
4. **Incident Replay & Dossier (`replay`, `audit`, `verify`, `export`)**: Reconstructs the SQLite WAL hash chain from genesis, verifies every `prev_hash -> event_hash` link, and renders `text`, `json`, `jsonld`, `markdown`, or interactive `html` dossiers.

## Commands and options

Global flags: `--help`, `--version`, `--config <path>`, `--output <path>`, `--format {text,json,jsonld,markdown,html}`, `--verbose`, `--quiet`, `--dry-run`, `--no-color`, `--db <path>`, `--workspace <path>`.

| Subcommand | Purpose |
| :--- | :--- |
| `doctor` | Check Python version, SQLite WAL, workspace realpath, and MCP readiness |
| `demo` | Run the 4-step symlink escape, payload mutation, and receipt verification demo |
| `inspect` | Check canonical path containment and symlink status for a target path |
| `policy` | Print active capability policy or initialize defaults with `--init` |
| `check` | Evaluate an `ActionIntent` through the deny-by-default Bouncer |
| `monitor` | Show circuit breaker state and recent audit events |
| `pause` | Manually pause (`--resume` to reset) the circuit breaker |
| `replay` | Replay hash-chained audit events and verify integrity |
| `audit` | Generate a full Trust-Boundary Audit Dossier from the audit database |
| `verify` | Verify SHA-256 hash-chain integrity in the audit database |
| `export` | Export the audit trail (defaults to `jsonld`) |
| `mcp` | Start the stdio MCP 2026 JSON-RPC 2.0 server |
| `wrap` | Proxy any downstream MCP stdio server, gating every `tools/call` with `check()` and `reconcile()` |
| `install-host` | Print MCP integration config for `claude`, `antigravity`, or `codex` |

## Wrap any MCP server (`brainwatch wrap`)

Point your MCP host at `brainwatch wrap` instead of the target server and every `tools/call` is gated without modifying that server:

```bash
brainwatch --workspace . --db .brainwatch/audit.db wrap --actor my-agent -- python -m my_mcp_server
```

MCP host config equivalent:

```json
{"mcpServers": {"guarded": {"command": "brainwatch", "args": ["--workspace", ".", "--db", ".brainwatch/audit.db", "wrap", "--", "python", "-m", "my_mcp_server"]}}}
```

`wrap` spawns the downstream command (its stderr is inherited, so stdout stays pure JSON-RPC), forwards non-`tools/call` traffic untouched, and for each `tools/call` it builds an `ActionIntent` (action = tool name, target = first path-like argument such as `path`/`target`/`uri`), runs `BrainWatchEngine.check()` before forwarding (denied calls are never sent downstream and return an `isError` result carrying the policy reason), then runs `BrainWatchEngine.reconcile()` against the post-call filesystem receipt before the downstream response is released to the client. Load a `--config` policy whose rules allowlist the downstream tool names you want to pass (set `require_approval: false` on passthrough rules, since the proxy has no approval-token channel and gates on the `check()` verdict).

## Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT License, Copyright (c) 2026 Himanshu Tripathi. See [LICENSE](LICENSE).
