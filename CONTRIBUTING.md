# Contributing to Nymrel AgentRail

Thank you for your interest in contributing to **Nymrel AgentRail**!

## Design Principles

1. **Zero runtime dependencies:** The Python core (`agentrail_app`), Web Studio UI (`agentrail_app/web`), standalone playground (`docs/index.html`), and Node ESM SDK (`sdk/node`) must remain 100% dependency-free and air-gap runnable (no third-party runtime packages, no external CDN URLs).
2. **Fail-closed everywhere:** Never relax `PermitMesh` policy gates, secret zero-echo redaction, `Sandstorm` symlink/traversal containment, `HumanGate` `auto_approve=True` refusal, `preview_sha256` digest binding, loopback bind restrictions, or `TraceForge` read-only fast-path guards.
3. **One shared receipt & RFC 6962 Merkle truth:** Every significant action across all 7 primitives must produce a canonical RFC 8785 `ActionReceipt` verifiable independently by both Python and Node (`0x00` leaf prefix, `0x01` internal node prefix).
4. **Honest provenance & limits:** Synthetic fixtures and baselines must remain explicitly tagged (`synthetic_fixture` / `synthetic_mock_only`), and irreversible Phase-2 residuals must never be disguised as fully undone.

## Local Development Setup

Prerequisites:
- Python `>=3.11` (standard library only)
- Node.js `>=20` (tested on Node 22 / 24 ESM)

```bash
git clone https://github.com/nymrel/agentrail.git
cd agentrail
pip install --no-deps -e .
```

## Running Verification Suites

```bash
# Python unit, security, persistence, HTTP & MCP stdio suites
python -B -m unittest discover -s tests -v

# Reproducible benchmark & adversarial refusal gauntlet
python benchmarks/run_benchmark.py --iterations 200

# JavaScript syntax checks (Web Studio + Node ESM SDK)
node --check agentrail_app/web/app.js
node --check sdk/node/agentrail-client.mjs

# Node ESM SDK E2E + cross-runtime RFC 6962 Merkle verification
node --test tests/test_node_sdk.mjs
```

## Pull Request Checklist

- [ ] All Python tests, benchmarks, and Node ESM E2E tests pass cleanly.
- [ ] Zero runtime dependencies added to `pyproject.toml` or `sdk/node/package.json`.
- [ ] Zero external CDN/resource URLs in `agentrail_app/web/` or `docs/`.
- [ ] Never commit contiguous secret-like token literals (construct synthetic test strings dynamically in tests).
- [ ] Security or policy fixes include negative regression tests verifying fail-closed behavior and zero raw secret echo.
- [ ] Contributions are licensed under the **Apache License 2.0** (see [LICENSE](LICENSE)).
