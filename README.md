# Nymrel AgentRail

[![CI](https://github.com/nymrel/agentrail/actions/workflows/ci.yml/badge.svg)](https://github.com/nymrel/agentrail/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-10b981.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab.svg)](pyproject.toml)
[![Node 20+ ESM](https://img.shields.io/badge/Node_ESM-20%2B-339933.svg)](sdk/node/package.json)
[![Zero Dependencies](https://img.shields.io/badge/Runtime_Deps-0-22d3ee.svg)](pyproject.toml)

> **Transactional Checkpoints, Copy-on-Write Sandbox, Crash-Recovery WAL Journal, Mobile Human Approval, RFC 6962 Merkle Proofs & `<1ms` Fast-Path Runtime for AI Agents.**

**[Try the Zero-Install Browser Playground](https://nymrel.github.io/agentrail/)** · **[1-Command Rollback Demo](examples/demo-rollback.mjs)** · **[MCP Manifest (`server.json`)](server.json)** · **[Security & Threat Model](SECURITY.md)** · **[Reproducible Benchmarks](benchmarks/run-benchmark.mjs)**

![AgentRail Live Studio Demo](assets/demo.gif)

---

## Why AgentRail?

AI coding and ops agents now edit dozens of files, run shell commands, and mutate SaaS records — yet most agent stacks still rely on `git stash`, fragile prompt rules, and disconnected audit logs:

- **`git checkout` isn't a transaction.** It misses untracked files, breaks mid-crash, can't guard `.env` / symlink / NTFS junction escapes, and has no idea how to unwind a multi-SaaS mutation.
- **Policy wrappers aren't coupled to execution.** A human approves one preview, upstream state drifts, and the agent commits something else — or passes `auto_approve=True`.
- **Audit logs aren't tamper-evident.** JSONL files can be silently edited after an incident, and vendor-locked agent SDKs tie your safety layer to one model provider.

**Nymrel AgentRail** solves this with a **zero-dependency, 100% vendor-agnostic** runtime (works with **Google Gemini / Antigravity, Anthropic Claude, OpenAI Codex, xAI Grok, Cursor, OpenCode**, or any MCP client) uniting **Copy-on-Write transactional checkpoints**, **Write-Ahead crash-recovery journal replay**, **digest-bound mobile human approval**, **2-phase UndoRail rollback**, **`<1ms` compiled read-only fast paths**, and **cross-runtime RFC 6962 SHA-256 Merkle proofs** verified identically in both Python and Node.

Zero third-party Python or Node runtime dependencies. Zero external CDNs. Air-gap runnable on **Linux, macOS, and Windows**.

---

## 30-Second Quickstart

### Option A: Zero-Install Interactive Rollback Demo (Node 20+, `<1s`)

Watch a hallucinating coding agent corrupt `src/auth.ts` & `src/payments.ts`, delete a SQL migration, drop a rogue file, attempt credential exfiltration, and suffer a simulated mid-write `SIGKILL` — while AgentRail previews the exact diff, rolls back atomically in milliseconds, replays its crash-recovery WAL journal, and proves integrity via RFC 6962 Merkle proofs:

```bash
git clone https://github.com/nymrel/agentrail.git
cd agentrail
node examples/demo-rollback.mjs
# Add --step for interactive Enter-to-advance walkthrough:
node examples/demo-rollback.mjs --step
```

### Option B: Full 7-in-1 Python Runtime, Web Studio & CLI (Python 3.11+, 0 `pip` deps)

```bash
pip install --no-deps -e .

# 1. Launch air-gapped Web Studio + Mobile Pager (/h/<token>)
agentrail serve --port 4314

# 2. Or use transactional workspace checkpoints straight from your terminal
agentrail checkpoint --workspace-dir ./my-repo --label "pre-agent-refactor"
agentrail diff <checkpoint_id> --workspace-dir ./my-repo
agentrail rollback <checkpoint_id> --workspace-dir ./my-repo --dry-run
agentrail rollback <checkpoint_id> --workspace-dir ./my-repo
agentrail recover --workspace-dir ./my-repo
agentrail verify --data-dir .agentrail-data
```

---

## 1-Line MCP Setup (Any Coding Agent, Zero Lock-In)

AgentRail ships **two native zero-dependency MCP stdio servers** (both supporting NDJSON and `Content-Length` framing with strict 1 MiB frame caps):

- **Full 14-Tool Python MCP Server (`agentrail-mcp` / `python3 -m agentrail_app.mcp_server`)** — full 7-in-1 runtime + workspace checkpoints + crash-recovery replay ([`server.json`](server.json)).
- **Zero-Python 9-Tool Node 20+ MCP Server (`node sdk/node/agentrail-mcp.mjs`)** — instant transactional checkpoints, dry-run diff, atomic rollback, ShadowBranch CoW staging, WAL recovery, and RFC 6962 proof verification.

<details open>
<summary><strong>Google Antigravity / Gemini CLI (<code>mcp_config.json</code>)</strong></summary>

```json
{
  "mcpServers": {
    "agentrail": {
      "command": "node",
      "args": ["/path/to/agentrail/sdk/node/agentrail-mcp.mjs", "--workspace-dir", "."]
    }
  }
}
```
</details>

<details>
<summary><strong>Anthropic Claude Code / Claude Desktop</strong></summary>

```bash
# Claude Code (1-line CLI)
claude mcp add agentrail -- agentrail-mcp --data-dir .agentrail-data --workspace-dir .
```

Or in `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "agentrail": {
      "command": "agentrail-mcp",
      "args": ["--data-dir", ".agentrail-data", "--workspace-dir", "/path/to/repo"]
    }
  }
}
```
</details>

<details>
<summary><strong>OpenAI Codex CLI (<code>~/.codex/config.toml</code>)</strong></summary>

```toml
[mcp_servers.agentrail]
command = "agentrail-mcp"
args = ["--data-dir", ".agentrail-data", "--workspace-dir", "."]
```
</details>

<details>
<summary><strong>Cursor (<code>.cursor/mcp.json</code>) &amp; OpenCode / xAI Grok / Any MCP Client</strong></summary>

```json
{
  "mcpServers": {
    "agentrail": {
      "command": "agentrail-mcp",
      "args": ["--data-dir", ".agentrail-data", "--workspace-dir", "."]
    }
  }
}
```
</details>

**Exposed MCP Tools (`server.json` — 14 Tools):**
- **Workspace Checkpoints & Crash Recovery:** `agentrail_checkpoint_create`, `agentrail_checkpoint_diff`, `agentrail_checkpoint_rollback`, `agentrail_recover_journal`
- **7-in-1 Transactional Runtime:** `agentrail_policy_check`, `agentrail_stage_saas`, `agentrail_stage_files`, `agentrail_preview_diff`, `agentrail_open_human_gate`, `agentrail_resolve_human_gate`, `agentrail_commit`, `agentrail_undo`, `agentrail_compile_fastpath`, `agentrail_verify_merkle_proof`

---

## Architecture: 7 Interlocking Primitives + Crash-Recovery WAL Over One RFC 6962 Log

Every mutating action, workspace checkpoint, policy denial, human approval, crash-recovery replay, and fast-path run emits a single canonical **RFC 8785 JCS `ActionReceipt`** into an append-only **RFC 6962 SHA-256 Merkle log** verifiable offline in both Python and Node:

```mermaid
flowchart TD
    Agent["AI Agent (Antigravity / Claude / Codex / Cursor / OpenCode / Grok)"] --> Transport["MCP Stdio (Python 14 Tools / Node 9 Tools) · REST API · Node ESM SDK"]
    Transport --> Permit["1. PermitMesh · Fail-Closed Policy & Zero-Echo Secret Guard"]

    Permit -->|"Mutating / Stateful"| Sandstorm["2. Sandstorm CoW Sandbox + Workspace Checkpoints"]
    Permit -->|"Repetitive Read-Only"| TraceForge["6. TraceForge JIT (<1ms / $0.00 / 0 Tokens)"]

    Sandstorm --> Shadow["3. ShadowBranch CoW Overlay + Dry-Run Unified Diff + 5-Class Drift"]
    Shadow --> Gate["4. HumanGate Mobile Pager (/h/token · preview_sha256 Lock · 403 auto_approve)"]
    Gate --> WAL["WAL Crash-Recovery Journal (Pre-Write Durable Intent + Startup Replay)"]
    WAL --> UndoRail["5. UndoRail 2-Phase CAS Commit & Atomic Multi-File Rollback"]

    UndoRail --> ProofChain["7. ProofChain · RFC 8785 JCS + RFC 6962 SHA-256 Merkle Log"]
    TraceForge --> ProofChain
    ProofChain --> Verify["Offline Cross-Runtime Verifier (Python + Node timingSafeEqual + SVG Badges)"]
```

### Core Guarantees

1. **`PermitMesh` (Fail-Closed Policy & Secret Guard):** Deny-by-default capability contract, exact `Decimal` USD caps, 60s sliding rate limits, fencing generations, single-use nonces, SQL/shell/git-force/SSRF blocks, and 9-family secret scanning (`openai`, `anthropic`, `aws`, `github`, `google`, `pem`, `slack`, `stripe`, `jwt`, including URL/base64/UTF-16 smuggling) with **zero raw secret echo**.
2. **`Sandstorm` (Local CoW Sandbox & Workspace Checkpoints):** Content-addressed SHA-256 `ObjectStore` (`objects/<sha[:2]>/<sha>`), single-realpath containment blocking `../`, double-URI encoding, Windows reserved device/8.3/ADS names, symlinks, and NTFS junctions. Safely skips `.git/` and `.env` during checkpoints without copying secrets into object storage.
3. **`ShadowBranch` (Multi-SaaS + File CoW Staging):** Zero live disk or SaaS writes during staging, Read-Your-Writes (RYW) previews, savepoints, exact Decimal USD deltas, 5-class drift detection, and 3-way rebase that automatically invalidates stale approvals.
4. **`HumanGate` (`/h/<token>` Mobile Approval):** Single-use high-entropy approval links cryptographically bound to exact `plan_digest` + `preview_sha256`. Unconditionally refuses `auto_approve=True` and non-human actor forgery with `HTTP 403 AUTO_APPROVE_FORBIDDEN`.
5. **`UndoRail` + Crash-Recovery WAL Journal:** Writes durable intent (`COMMITTING` / `ROLLING_BACK` / `RESTORING`) BEFORE touching any live file on disk. Automatically replays interrupted journals on boot to restore exact `pre_tree_hash` / `target_tree_hash` with SHA-256 verification, and honestly flags irreversible Phase-2 SaaS effects as `PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL`.
6. **`TraceForge` (`<1ms / $0.00` Read-Only Fast Path):** Compiles `>=2` isomorphic read-only traces into typed `$ref` DAGs with strict schema guards (`additionalProperties: false`, `bool != int`), shadow-race verification, and automatic drift circuit-breakers.
7. **`ProofChain` (Cross-Runtime RFC 6962 Merkle Log):** `SHA256(0x00 || JCS)` leaf hashing and `SHA256(0x01 || L || R)` internal nodes with odd-node carry-up. Verified identically offline in both Python (`MerkleLog.verify_inclusion_proof`) and Node (`verifyMerkleProofOffline` using `crypto.timingSafeEqual`).

---

## Reproducible Benchmarks (Real Measured Numbers)

Run both zero-dependency benchmarks yourself — nothing is mocked or hardcoded:

```bash
# Node 20+ Transactional Workspace Checkpoint, Diff, Rollback, Dedup & WAL Recovery
node benchmarks/run-benchmark.mjs --iterations 60

# Python 3.12 Full 7-in-1 Transactional Runtime, TraceForge <1ms Fast-Path & Safety Gauntlet
python3 -B benchmarks/run_benchmark.py --iterations 200
```

### Node Transactional Workspace Benchmark (`benchmarks/run-benchmark.mjs --iterations 60`)

Measured live via `performance.now()` on **Linux (`ubuntu-latest`, Node v22.24.0, CI Run `53219084660`)** and **Windows (`win32 x64` NTFS, Node v24.20.0)** (`synthetic_fixture`, `durability=atomic`):

| Operation | Linux `ubuntu-latest` (p50 / p95) | Windows NTFS (p50 / p95) |
| --- | --- | --- |
| Workspace Checkpoint (10 files, `4,062 B`, 60 runs) | **`0.401 ms`** / `1.218 ms` | **`3.241 ms`** / `3.976 ms` |
| Dry-Run Unified Diff Preview (4 changed files, 0 disk writes) | **`0.348 ms`** / `0.651 ms` | **`8.307 ms`** / `9.956 ms` |
| Atomic Multi-File Rollback + SHA-256 Tree Verify (10 files, 4 corrupted) | **`1.471 ms`** / `2.531 ms` | **`12.657 ms`** / `13.867 ms` |
| Offline RFC 6962 Merkle Inclusion Proof Verify | **`0.194 ms`** / `0.758 ms` | **`0.478 ms`** / `1.021 ms` |
| Workspace Checkpoint (50 files, `20,590 B`, 10 agent turns) | **`1.491 ms`** / `10.769 ms` | **`15.862 ms`** / `76.206 ms` |
| Atomic Rollback + SHA-256 Verify (50 files, 7 corrupted) | **`3.114 ms`** / `4.452 ms` | **`30.714 ms`** / `33.271 ms` |
| Crash-Recovery WAL Journal Replay (simulated mid-write crash) | **`1.834 ms`** (`verified=true`) | **`17.487 ms`** (`verified=true`) |
| Content-Addressed Storage Dedup (50 files × 10 turns) | **`21,400 B`** (`68` blobs) vs `205,900 B` naive — **`89.6%` saved** | **`89.6%` saved** |
| Adversarial Refusals & RFC 6962 Merkle Audit | **`3/3` blocked** (`0` secret echoes) · **`123/123` (`100%`) verified** | **`3/3` blocked · `123/123` verified** |

### Python 3.12 Full 7-in-1 Runtime Benchmark (`benchmarks/run_benchmark.py --iterations 200`)

| Metric (`synthetic_fixture`, SQLite WAL `synchronous=FULL`) | Linux `ubuntu-latest` (Python 3.12.16) | Windows AMD64 (Python 3.12.14) |
| --- | --- | --- |
| Stage 6-step Multi-SaaS + CoW Local File (`0` live writes) | **`16.32 ms`** | `31.815 ms` |
| 2-Phase CAS Commit + CoW Materialize / 1-Click UndoRail Restore | **`10.087 ms` / `5.44 ms`** | `24.579 ms` / `14.584 ms` |
| Workspace Checkpoint / Dry-Run Diff / Atomic Rollback | **`4.015 ms` / `1.685 ms` / `9.102 ms`** | `11.196 ms` / `5.596 ms` / `26.544 ms` |
| TraceForge Pure Executor (200 runs, `$0.00 / 0 tokens`) | **p50 `0.096 ms`** · p99 `0.1896 ms` | **p50 `0.1184 ms`** · p99 `0.1422 ms` |
| TraceForge E2E incl. SQLite WAL + RFC 6962 Merkle Leaf | **p50 `0.9276 ms`** · p99 `2.0433 ms` | **p50 `1.1873 ms`** · p99 `1.7445 ms` |
| Adversarial Refusals (secret zero-echo, `../.env`, SQL write, `auto_approve=True`) | **`4/4` blocked (`0` secret echoes)** | **`4/4` blocked (`0` secret echoes)** |
| Fast-Path Drift & Fail-Closed Breakers + RFC 6962 Full-Tree Audit | **`5/5` PASS · `218/218` (`100%`) verified** | **`5/5` PASS · `218/218` (`100%`) verified** |

---

## Programmatic SDK Examples (Node 20+ ESM, Zero Dependencies)

### Standalone Local Workspace Transactions (`WorkspaceRail`)

```js
import { WorkspaceRail } from "./sdk/node/workspace-rail.mjs";
import { verifyMerkleProofOffline } from "./sdk/node/agentrail-client.mjs";

const rail = new WorkspaceRail({ workspaceDir: "./my-repo" });

// 1. Capture SHA-256 content-addressed checkpoint before letting an agent run
const chk = rail.checkpoint("pre-agent-edit");

// ... AI coding agent edits/corrupts files in ./my-repo ...

// 2. Preview exact unified diff without touching disk
const preview = rail.previewRollback(chk.checkpoint_id);
console.log("Changed files:", preview.changed_file_count, preview.diffs[0]?.unified_diff);

// 3. Roll back atomically via WAL crash-recovery journal & verify SHA-256 proof
const rb = rail.rollback(chk.checkpoint_id);
console.log("Exact SHA-256 restore:", rb.tree_hash_verified);

// 4. Verify RFC 6962 Merkle inclusion proof completely offline
const proof = rail.getMerkleProof(rb.receipt_id);
console.log("Merkle proof:", verifyMerkleProofOffline(proof.receipt, proof.inclusion_proof, proof.merkle_root).ok);
```

### HTTP Client & Offline Cross-Runtime Verifier (`AgentRailClient`)

```js
import { AgentRailClient, verifyMerkleProofOffline } from "./sdk/node/agentrail-client.mjs";

const rail = new AgentRailClient({ baseUrl: "http://127.0.0.1:4314" });
const staged = await rail.stageSaas({ scenario_id: "sla_renewal_rescue" });
const diff = await rail.previewDiff(staged.branch_id);
const gate = await rail.openHumanGate(staged.branch_id);

await rail.resolveHumanGate(gate.token, {
  decision: "approve",
  actor_kind: "human",
  approver: "operator_alex",
  expected_plan_digest: diff.plan_digest,
  expected_preview_sha256: diff.preview_sha256,
});

const committed = await rail.commit(staged.branch_id);
await rail.undo(staged.branch_id);

const proofRes = await rail.getMerkleProof(committed.receipt_id);
console.log(
  "RFC 6962 offline verification:",
  verifyMerkleProofOffline(proofRes.receipt, proofRes.inclusion_proof, proofRes.merkle_root).ok
);
```

---

## REST API Surface

| Method & Route | Purpose |
| --- | --- |
| `GET /` & `GET /h/<token>` | Air-gapped Web Studio UI & single-use Mobile Approval Pager |
| `GET /api/health` | Health, `version`, SQLite WAL state, active RFC 6962 Merkle root, checkpoint & startup recovery counts |
| `GET /api/state` | Synthetic SaaS state, workspace files, checkpoints, branches, gates, fast-path routines |
| `POST /api/reset` | Reset local synthetic sandbox and SQLite WAL state |
| `POST /api/policy/check` | Evaluate `PermitMesh` contract, `PathSandbox`, `CommandGuard`, and zero-echo secret guard |
| `GET/POST /api/checkpoints` | List or capture SHA-256 content-addressed workspace checkpoints |
| `GET /api/checkpoints/{id}/diff` | Dry-run unified diff preview comparing live workspace to checkpoint (0 disk writes) |
| `POST /api/checkpoints/{id}/rollback` | Atomic multi-file checkpoint rollback (`dry_run: true\|false`) via WAL journal |
| `POST /api/recovery/replay` | Replay any incomplete crash-recovery WAL journals |
| `POST /api/branches/stage-saas` | Stage multi-SaaS mutations (Phase 1 reversible/compensatable, Phase 2 irreversible) |
| `POST /api/branches/stage-files` | Stage local files into `Sandstorm` Copy-on-Write overlay |
| `GET /api/branches/{id}/diff` | Combined SaaS + CoW file diff, USD delta, `plan_digest`, `preview_sha256`, drift |
| `POST /api/branches/{id}/inject-drift` & `rebase` | Inject upstream drift and test safe 3-way rebase (invalidates prior approvals) |
| `POST /api/branches/{id}/inject-fault` | Arm mid-commit faults to verify automatic rollback |
| `POST /api/branches/{id}/human-gate` & `/api/human-gate/{token}/resolve` | Open and resolve single-use `/h/<token>` approval (`auto_approve=True` -> `HTTP 403`) |
| `POST /api/branches/{id}/commit` & `undo` | Two-phase CAS commit and reverse-order UndoRail rollback with residual disclosure |
| `POST /api/fastpath/compile` & `execute` | Compile & execute `<1ms / $0.00` read-only routines with drift circuit-breakers |
| `GET /api/receipts`, `/{id}/proof`, `/{id}/badge.svg`, `/api/bundle` | Canonical `ActionReceipt` log, RFC 6962 proofs, sandboxed SVG badges, offline bundles |

---

## Verification & Test Suites

```bash
# 1. Python unit, WAL crash-recovery, security, HTTP, MCP & CLI suite (50 tests)
python3 -B -m unittest discover -s tests -v

# 2. Node 22 ESM SDK, WorkspaceRail, WAL recovery, Node MCP & Cross-Runtime Merkle parity (7 suites)
node --test tests/test_node_sdk.mjs tests/test_workspace_rail.mjs

# 3. 1-command interactive rollback demo + reproducible Node & Python benchmarks
node examples/demo-rollback.mjs
node benchmarks/run-benchmark.mjs --iterations 60
python3 -B benchmarks/run_benchmark.py --iterations 200
```

---

## Open-Core (Apache-2.0) vs. Nymrel Cloud

| Capability | AgentRail Open-Source (Apache-2.0) | Nymrel Cloud ([nymrel.com](https://nymrel.com)) |
| --- | --- | --- |
| `PermitMesh` policy, Decimal caps, secret zero-echo guard | Included (unlimited local) | Included + fleet policy-as-code & org RBAC |
| `Sandstorm` CoW sandbox, checkpoints & WAL crash-recovery | Included (Python + Node) | Included + ephemeral remote microVM sandboxes |
| `ShadowBranch` staging, drift detection, 3-way rebase | Included (synthetic SQLite WAL + adapter ABC) | Managed live connectors (Stripe, HubSpot, Salesforce, Zendesk, Linear, Resend) |
| `HumanGate` mobile pager `/h/<token>` & `preview_sha256` lock | Included (loopback / self-hosted) | Push notifications (SMS/Slack/Mobile) + multi-approver quorum |
| `UndoRail` 2-phase CAS commit & compensating rollback | Included | Included + dead-letter reconciliation workers |
| `TraceForge` `<1ms / $0.00` read-only fast-path compiler | Included | Fleet-wide trace mining & canary traffic splitting |
| `ProofChain` RFC 6962 Merkle proofs + Python/Node offline verifiers | Included (local WAL + NDJSON) | Externally witnessed KMS/HSM-signed compliance archive |

---

## When NOT to Use AgentRail

Skip AgentRail if your workload falls outside transactional containment and deterministic replay:

- **Stateless chat, creative writing, or read-only Q&A:** If an agent never touches local files, APIs, money, or customer comms, transactional CoW + approval + Merkle ceremony is unnecessary.
- **Distributed XA / two-phase locking across third-party SaaS APIs:** External SaaS APIs do not support database locks. AgentRail uses optimistic CAS preconditions + compensating saga rollback (`UndoRail`), not distributed locks.
- **Bypassing human accountability on irreversible actions:** AgentRail refuses `auto_approve=True` by design.
- **Turnkey production OAuth connectors out of the box:** The Apache-2.0 core ships local SQLite WAL synthetic SaaS adapters, real local workspace CoW checkpoints, and clean adapter boundaries rather than bundled OAuth tokens.

---

## Honest Limits & Synthetic Sandbox Disclosure

1. **Synthetic Multi-SaaS Sandbox by Default:** Built-in SaaS adapters (`crm`, `billing`, `support`, `ops`, `comms`) operate strictly against local SQLite WAL (`synthetic_mock_only: true`, `live_external_systems_contacted: false`). Local workspace checkpoints (`WorkspaceRail` and `agentrail checkpoint --workspace-dir ...`) operate directly on the specified local directory, skipping `.git/` and `.env` safely.
2. **Irreversible Actions Cannot Be Un-Sent:** Once a human-approved Phase-2 external effect (email, webhook, settled payout) executes, `UndoRail` cannot recall it. AgentRail guarantees Phase-2 never fires if any Phase-1 step fails, and honestly reports `PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL` with explicit manual remediation steps after post-commit undo.
3. **Loopback-First Security Model:** `agentrail-server` defaults strictly to loopback (`127.0.0.1`) with `Host`/`Origin`/`Sec-Fetch-Site` checks. Non-loopback binds fail closed unless `--allow-non-loopback` and a non-empty `--auth-token` are both set. See [SECURITY.md](SECURITY.md) (`security@nymrel.com`).
4. **Local Merkle Root Anchoring:** RFC 6962 inclusion proofs detect post-hoc tampering relative to a pinned root digest. For adversarial multi-tenant auditability, anchor periodic tree roots externally or sign them with a KMS/HSM key.

---

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright 2026 **Nymrel / JalenBuilds LLC** · [https://nymrel.com](https://nymrel.com)
