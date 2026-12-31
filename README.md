# Nymrel AgentRail

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-10b981.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab.svg)](pyproject.toml)
[![Node 20+ ESM](https://img.shields.io/badge/Node_ESM-20%2B-339933.svg)](sdk/node/package.json)
[![Zero Dependencies](https://img.shields.io/badge/Runtime_Deps-0-22d3ee.svg)](pyproject.toml)

> **ACID Transactions, Copy-on-Write Sandbox, Mobile Human Approval, RFC 6962 Merkle Proofs & `<1ms` Fast-Path Runtime for AI Agent Actions.**

**[Try the Zero-Install Browser Playground](https://nymrel.github.io/agentrail/)** · **[MCP Registry Manifest (`server.json`)](server.json)** · **[Security & Threat Model](SECURITY.md)** · **[Reproducible Benchmark](benchmarks/run_benchmark.py)**

![AgentRail Live Studio Demo](assets/demo.gif)

Built by **[Nymrel](https://nymrel.com)** (`github.com/nymrel/agentrail`). Zero third-party Python or Node runtime dependencies. Zero external CDNs. 100% air-gap runnable on Linux, macOS, and Windows.

---

## Architecture: 7 Interlocking Primitives Over One RFC 6962 Merkle Log

Most agent stacks bolt separate wrappers around tool calls — leaving policy checks disconnected from local file edits, human approvals disconnected from what actually commits, and audit logs disconnected from rollback. **AgentRail** unifies all seven execution primitives over a single canonical RFC 8785 **`ActionReceipt`** committed into an append-only **RFC 6962 SHA-256 Merkle log**:

```text
  AI Agent (MCP Stdio 10 Tools / REST API / Node ESM SDK)
                         │
                         ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │ 1. PERMITMESH · Fail-Closed Policy & Secret Exfiltration Guard       │
  │    Deny-by-default contracts · Decimal USD caps · 60s rate limit     │
  │    SQL/shell/git-force/egress blocks · 9-pattern zero-echo redaction │
  └───────────────┬──────────────────────────────────────┬───────────────┘
                  │                                      │
        Mutating / Stateful Action              Repetitive Read-Only Path
                  │                                      │
                  ▼                                      ▼
  ┌────────────────────────────────────┐   ┌─────────────────────────────┐
  │ 2. SANDSTORM (Local CoW Sandbox)   │   │ 6. TRACEFORGE (<1ms Path)   │
  │    Single-realpath containment     │   │    Multi-trace $ref IR      │
  │    Blocks ../, symlinks, junctions │   │    Strict schema guard      │
  │    CoW file diff & pre-image save  │   │    <1ms / $0.00 / 0 tokens  │
  ├────────────────────────────────────┤   │    Auto-fallback on drift   │
  │ 3. SHADOWBRANCH (Multi-SaaS CoW)   │   └──────────────┬──────────────┘
  │    0 live writes · RYW preview     │                  │
  │    USD delta + 3-way drift rebase  │                  │
  │    plan_digest + preview_sha256    │                  │
  └──────────────────┬─────────────────┘                  │
                     │                                    │
                     ▼                                    │
  ┌────────────────────────────────────┐                  │
  │ 4. HUMANGATE (/h/<token> Mobile)   │                  │
  │    Single-use mobile approval card │                  │
  │    Bound to exact preview_sha256   │                  │
  │    auto_approve=True -> HTTP 403   │                  │
  └──────────────────┬─────────────────┘                  │
                     │                                    │
                     ▼                                    │
  ┌────────────────────────────────────┐                  │
  │ 5. UNDORAIL (2-Phase CAS + Unwind) │                  │
  │    Phase 1: CAS SaaS + CoW commit  │                  │
  │    Phase 2: Idempotent external    │                  │
  │    1-Click Undo + honest residual  │                  │
  └──────────────────┬─────────────────┘                  │
                     │                                    │
                     └─────────────────┬──────────────────┘
                                       ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │ 7. PROOFCHAIN · Shared RFC 8785 ActionReceipt + RFC 6962 Merkle Log  │
  │    Leaf: SHA256(0x00 || JCS) · Node: SHA256(0x01 || L || R)          │
  │    SQLite WAL durability · Offline Python + Node proof verification  │
  │    Zero-CDN XML-escaped SVG attestation badges                       │
  └──────────────────────────────────────────────────────────────────────┘
```

---

## `<60s` Quickstart

**Prerequisites:** Python `3.11+` (stdlib only — zero third-party `pip` runtime dependencies). Optional: Node.js `20+` for the zero-dependency ESM SDK.

```bash
git clone https://github.com/nymrel/agentrail.git
cd agentrail
pip install --no-deps -e .
```

### 1. Launch Web Studio & Mobile Pager (`/h/<token>`)

```bash
agentrail-server --port 4310
# or without installing:
python3 -m agentrail_app.server --port 4310
```

Open **`http://127.0.0.1:4310`** in your browser:
1. **Stage & Guard:** Stage a 6-step Multi-SaaS + local CoW file branch (`-$360.00` + `config.json` diff) with zero live mutations, or run secret-exfil and `../.env` traversal probes against `PermitMesh` and `Sandstorm`.
2. **Mobile Presence Gate:** Click **Buzz Phone** to generate a single-use **`/h/<token>`** approval link bound to exact `plan_digest` + `preview_sha256` (`auto_approve=True` returns `HTTP 403`).
3. **Commit, 1-Click UndoRail & Fast Path:** Commit Phase 1 CAS + Phase 2 external dispatch, click **1-Click UndoRail** to revert SaaS state + restore local files (while honestly flagging irreversible external residuals), run `<1ms / $0.00` compiled read-only fast paths, and verify any receipt's RFC 6962 Merkle inclusion proof offline.

### 2. Connect as an MCP Server (10 Tools over Stdio)

AgentRail ships a native JSON-RPC 2.0 MCP stdio server (`agentrail-mcp` / `python3 -m agentrail_app.mcp_server`) documented in [`server.json`](server.json):

```json
{
  "mcpServers": {
    "agentrail": {
      "command": "agentrail-mcp",
      "args": ["--data-dir", ".agentrail-data"]
    }
  }
}
```

**10 Exposed MCP Tools:**
`agentrail_policy_check`, `agentrail_stage_saas`, `agentrail_stage_files`, `agentrail_preview_diff`, `agentrail_open_human_gate`, `agentrail_resolve_human_gate`, `agentrail_commit`, `agentrail_undo`, `agentrail_compile_fastpath`, `agentrail_verify_merkle_proof`.

### 3. Use the Zero-Dep Node 20+ ESM SDK & Offline Merkle Verifier (`@nymrel/agentrail`)

```js
import {
  AgentRailClient,
  verifyMerkleProofOffline,
} from "./sdk/node/agentrail-client.mjs";

const rail = new AgentRailClient({ baseUrl: "http://127.0.0.1:4310" });

// 1. Stage SaaS + local CoW file diff with 0 live writes
const staged = await rail.stageSaas({ scenario_id: "sla_renewal_rescue" });
const branchId = staged.branch_id;
await rail.stageFiles(branchId, {
  path: "config.json",
  content: JSON.stringify({ sla_credit_cap_usd: 500 }, null, 2),
});

// 2. Preview unified diff + exact preview_sha256, open mobile gate & approve
const diff = await rail.previewDiff(branchId);
const gate = await rail.openHumanGate(branchId);
await rail.resolveHumanGate(gate.token, {
  decision: "approve",
  actor_kind: "human",
  approver: "operator_alex",
  expected_plan_digest: diff.plan_digest,
  expected_preview_sha256: diff.preview_sha256,
});

// 3. Commit, unwind via UndoRail, and verify RFC 6962 proof completely offline in Node
const committed = await rail.commit(branchId);
await rail.undo(branchId);

const proofRes = await rail.getMerkleProof(committed.receipt_id);
const verified = verifyMerkleProofOffline(
  proofRes.receipt,
  proofRes.inclusion_proof,
  proofRes.merkle_root
);
console.log("RFC 6962 offline verification:", verified.ok, verified.computed_root);
```

---

## REST API Surface

| Method & Route | Purpose |
| --- | --- |
| `GET /` & `GET /h/<token>` | Air-gapped Web Studio UI & single-use Mobile Approval Pager |
| `GET /api/health` | Health, SQLite WAL state, active RFC 6962 Merkle root & tree size |
| `GET /api/state` | Current synthetic SaaS state, sandbox files, branches, gates, fast-path routines |
| `POST /api/reset` | Reset local synthetic sandbox and SQLite WAL state |
| `POST /api/policy/check` | Evaluate `PermitMesh` contract, `PathSandbox`, `CommandGuard`, and secret exfil guard |
| `POST /api/branches/stage-saas` | Stage multi-SaaS mutations (Phase 1 reversible/compensatable, Phase 2 irreversible) |
| `POST /api/branches/stage-files` | Stage local files into `Sandstorm` Copy-on-Write overlay |
| `GET /api/branches/{id}/diff` | Combined SaaS + CoW file diff, USD delta, `plan_digest`, `preview_sha256`, drift |
| `POST /api/branches/{id}/inject-drift` | Inject upstream drift to test conflict detection |
| `POST /api/branches/{id}/rebase` | Safe 3-way rebase (invalidates prior approvals on change) |
| `POST /api/branches/{id}/inject-fault` | Arm Phase-1 commit or undo faults to verify automatic rollback |
| `POST /api/branches/{id}/human-gate` | Create single-use mobile approval token `/h/<token>` bound to `preview_sha256` |
| `POST /api/human-gate/{token}/resolve` | Resolve human gate (`auto_approve=True` -> `HTTP 403`) |
| `POST /api/branches/{id}/commit` | Two-phase CAS commit (Phase 1 SaaS + CoW files -> Phase 2 external) |
| `POST /api/branches/{id}/undo` | Reverse-order UndoRail rollback + CoW file restore + residual disclosure |
| `POST /api/fastpath/compile` | Compile `>=2` isomorphic read-only traces into a `<1ms` fast-path routine |
| `POST /api/fastpath/execute` | Execute compiled read-only routine (`$0.00 / 0 tokens`) with drift guard |
| `GET /api/receipts` | List append-only canonical `ActionReceipt` entries |
| `GET /api/receipts/{id}/proof` | Fetch RFC 6962 inclusion proof + active Merkle root |
| `GET /api/bundle` | Export offline-verifiable receipt & Merkle proof bundle |

---

## Verification & Benchmarks

```bash
# Python unit, security, persistence, HTTP & MCP stdio suites
python3 -B -m unittest discover -s tests -v

# Reproducible benchmark & adversarial refusal gauntlet
python3 -B benchmarks/run_benchmark.py --iterations 200

# Node 22 ESM syntax & end-to-end cross-runtime RFC 6962 verification
node --check sdk/node/agentrail-client.mjs
node --test tests/test_node_sdk.mjs
```

Sample local run (`benchmarks/run_benchmark.py`, Python 3.12 stdlib, `synthetic_fixture`):

| Metric | Measured Result |
| --- | --- |
| Stage 6-step Multi-SaaS + CoW local file (`0` live writes) | `~21 ms` |
| 2-Phase CAS commit + CoW materialize / 1-click UndoRail restore | `~9.5 ms` / `~5.4 ms` |
| TraceForge compiled fast-path pure executor | **p50 `<0.10 ms`** · p99 `<0.20 ms` (`$0.00 / 0 tokens`) |
| TraceForge E2E incl. SQLite WAL + RFC 6962 Merkle leaf | **p50 `<0.70 ms`** · p99 `<1.10 ms` |
| Adversarial refusals (secret zero-echo, `../.env`, SQL write, `auto_approve=True`) | **`4/4` blocked (`0` secret echoes)** |
| Fast-path drift & fail-closed circuit-breakers + RFC 6962 proof audit | **`5/5` PASS · `100%` leaves verified** |

---

## Open-Core (Apache-2.0) vs. Nymrel Cloud

| Capability | AgentRail Open-Source (Apache-2.0) | Nymrel Cloud ([nymrel.com](https://nymrel.com)) |
| --- | --- | --- |
| `PermitMesh` policy, Decimal caps, secret zero-echo guard | Included (unlimited local) | Included + fleet policy-as-code & org RBAC |
| `Sandstorm` CoW file sandbox & symlink/traversal blocks | Included | Included + ephemeral remote microVM sandboxes |
| `ShadowBranch` staging, drift detection, 3-way rebase | Included (synthetic SQLite WAL + adapter ABC) | Managed live connectors (Stripe, HubSpot, Salesforce, Zendesk, Linear, Resend) |
| `HumanGate` mobile pager `/h/<token>` & `preview_sha256` lock | Included (loopback / self-hosted) | Push notifications (SMS/Slack/Mobile) + multi-approver quorum |
| `UndoRail` 2-phase CAS commit & compensating rollback | Included | Included + dead-letter reconciliation workers |
| `TraceForge` `<1ms / $0.00` read-only fast-path compiler | Included | Fleet-wide trace mining & canary traffic splitting |
| `ProofChain` RFC 6962 Merkle proofs + Node offline verifier | Included (local SQLite WAL) | Externally witnessed KMS/HSM-signed compliance archive |

---

## When NOT to Use AgentRail

Skip AgentRail if your workload falls outside transactional containment and deterministic replay:

- **Stateless chat, creative writing, or pure code completion:** If an agent never touches local files, external APIs, money, or customer comms, a transactional CoW + approval + Merkle runtime adds unnecessary ceremony.
- **Distributed XA / two-phase locking across third-party SaaS APIs:** External SaaS APIs do not support database locks. AgentRail uses optimistic CAS preconditions + compensating saga rollback (`UndoRail`), not distributed locks.
- **Bypassing human accountability on irreversible actions:** AgentRail refuses `auto_approve=True` by design. If you want an unattended fire-and-forget bot sending customer emails or moving money without human review, AgentRail will intentionally get in your way.
- **Turnkey production OAuth connectors out of the box:** The Apache-2.0 core ships local SQLite WAL synthetic adapters and clean adapter interfaces rather than bundled third-party OAuth integrations.

---

## Honest Limits & Synthetic Sandbox Disclosure

1. **Synthetic Local Sandbox by Default:** Out of the box, all multi-SaaS adapters (`crm`, `billing`, `support`, `ops`, `comms`) and sample workspaces operate strictly against local SQLite WAL and an isolated sandbox directory (`synthetic_mock_only: true`, `live_external_systems_contacted: false`). Fast-path speedup baselines (`18,400ms / $0.38`) are explicitly tagged `synthetic_fixture`, not billed receipts.
2. **Irreversible Actions Cannot Be Un-Sent:** Once a human-approved Phase-2 external effect (email, webhook, settled payout) executes, `UndoRail` cannot recall it. AgentRail guarantees Phase-2 never fires if any Phase-1 step fails, and honestly reports `PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL` with explicit manual remediation steps after post-commit undo.
3. **Loopback-First Security Model:** `agentrail-server` defaults strictly to loopback (`127.0.0.1`) with `Host`/`Origin`/`Sec-Fetch-Site` checks. Exposing mobile `/h/<token>` links across a network requires explicit opt-in, TLS termination, and bearer authentication. See [SECURITY.md](SECURITY.md) (`security@nymrel.com`).
4. **Local Merkle Root Anchoring:** RFC 6962 inclusion proofs guarantee tamper-evidence relative to a pinned root digest. For adversarial multi-tenant auditability, anchor periodic tree roots in external immutable storage or sign them with a KMS/HSM key.

---

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright 2026 **Nymrel / JalenBuilds LLC** · [https://nymrel.com](https://nymrel.com)
