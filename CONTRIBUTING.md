# Contributing to Nymrel AgentRail

Thank you for your interest in contributing to **Nymrel AgentRail**!

## Design Principles

1. **Zero runtime dependencies:** The Python core (`agentrail_app`), Web Studio UI (`agentrail_app/web`), standalone playground (`docs/index.html`), Node ESM SDK & `WorkspaceRail` (`sdk/node`), demo (`examples/`), and benchmarks (`benchmarks/`) must remain 100% dependency-free and air-gap runnable (no third-party runtime packages, no external CDN URLs).
2. **Fail-closed everywhere:** Never relax `PermitMesh` policy gates, secret zero-echo redaction, `Sandstorm` / `WorkspaceRail` symlink & Windows NTFS junction containment, WAL crash-recovery journal checks, `HumanGate` `auto_approve=True` refusal, `preview_sha256` digest binding, loopback bind restrictions, or `TraceForge` read-only fast-path guards.
3. **One shared receipt & cross-runtime RFC 6962 Merkle truth:** Every significant action across both Python and Node must produce a canonical RFC 8785 `ActionReceipt` verifiable independently by both Python and Node (`0x00` leaf prefix, `0x01` internal node prefix).
4. **Honest provenance & measured benchmarks:** Never fabricate or hardcode benchmark numbers. Synthetic fixtures and baselines must remain explicitly tagged (`synthetic_fixture` / `synthetic_mock_only`), and irreversible Phase-2 residuals must never be disguised as fully undone.

## Local Development Setup

Prerequisites:
- Python `>=3.11` (standard library only)
- Node.js `>=20` (tested on Node 22 / 24 ESM)

```bash
git clone https://github.com/nymrel/agentrail.git
cd agentrail
pip install --no-deps -e .
```

## Running Verification Suites (Linux, macOS & Windows)

```bash
# 1. Python unit, WAL crash-recovery, security, HTTP, MCP & CLI suites
python -B -m unittest discover -s tests -v

# 2. Reproducible Python benchmark & adversarial refusal gauntlet
python -B benchmarks/run_benchmark.py --iterations 200

# 3. JavaScript syntax checks (SDK, WorkspaceRail, Node MCP, Demo, Benchmarks, Web Studio)
node --check sdk/node/agentrail-client.mjs
node --check sdk/node/workspace-rail.mjs
node --check sdk/node/agentrail-mcp.mjs
node --check examples/demo-rollback.mjs
node --check benchmarks/run-benchmark.mjs
node --check agentrail_app/web/app.js
node --check agentrail_app/web/pager.js

# 4. Node ESM SDK, WorkspaceRail, WAL recovery, Node MCP & Cross-Runtime Merkle parity tests
node --test tests/test_node_sdk.mjs tests/test_workspace_rail.mjs

# 5. 1-command interactive rollback demo & reproducible Node workspace benchmark
node examples/demo-rollback.mjs
node benchmarks/run-benchmark.mjs --iterations 60
```

## Pull Request Checklist

- [ ] All Python tests, Node tests (including cross-runtime Python <-> Node Merkle parity), demo, and both benchmarks pass cleanly on Linux and Windows.
- [ ] Zero runtime dependencies added to `pyproject.toml` or `sdk/node/package.json`.
- [ ] Zero external CDN/resource URLs in `agentrail_app/web/` or `docs/`.
- [ ] Never commit contiguous secret-like token literals or local host paths (construct synthetic test strings dynamically in tests).
- [ ] Security or policy fixes include negative regression tests verifying fail-closed behavior and zero raw secret echo.
- [ ] Contributions are licensed under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
