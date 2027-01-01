# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities confidentially through one of these channels:

1. **GitHub Security Advisories (preferred):** https://github.com/nymrel/agentrail/security/advisories/new
2. **Email:** `security@nymrel.com`

Include reproduction steps, affected component (`core/`, `server.py`, `mcp_server.py`, `web/`, `sdk/node/`, or `docs/`), impact assessment, and any proof-of-concept payload. We aim to acknowledge reports within 48 hours and coordinate remediation and disclosure responsibly.

## Threat Model & Security Invariants

Nymrel AgentRail is engineered around a **loopback-first, fail-closed** posture across all 7 unified primitives (`PermitMesh`, `Sandstorm`, `ShadowBranch`, `HumanGate`, `UndoRail`, `TraceForge`, and `ProofChain`) in both Python and Node runtimes:

1. **Loopback-First HTTP Bind & Authentication:**
   - `agentrail-server` binds strictly to loopback (`127.0.0.1`, `localhost`, `::1`) by default.
   - Non-loopback binds are refused unless explicitly opted in alongside a non-empty auth token verified with constant-time comparison (`hmac.compare_digest`).
   - Percent-encoded request paths (`/%61pi/...`) are rejected (`HTTP 400`) before auth and routing dispatch.
   - Mobile presence links (`/h/<token>`) use single-use, high-entropy, short-TTL tokens scoped exclusively to the exact pending branch digest and are never leaked in `list_gates`, `/api/state`, or exported bundles.
2. **DNS Rebinding & CSRF Hardening:**
   - Every HTTP request validates the `Host` header against the active loopback allowlist (`127.0.0.1`, `localhost`, `::1`) to block DNS rebinding.
   - State-mutating `POST` requests validate `Origin` and reject cross-site browser requests via `Sec-Fetch-Site` (`HTTP 403`).
   - Strict request framing enforces `Content-Type: application/json` (`415`), bounded payload sizes (`256 KiB` -> `413`), socket timeouts, `Connection: close` with graceful `SHUT_WR` half-close on rejected requests, and sanitized `400`/`500` responses with zero stack-trace or host-path leaks.
3. **Secret-Exfil Zero-Echo Defense (`PermitMesh`, `Sandstorm`, `TraceForge`, `WorkspaceRail`):**
   - Policy checks, staged SaaS/file payloads, compiled fast-path routines, and audit receipts recursively scan for 9 credential families (`openai`, `anthropic`, `aws`, `github`, `google`, `pem`, `slack`, `stripe`, `jwt`) including adjacent-prefix, URL-encoded, base64-encoded, and UTF-16LE/BE binary smuggling.
   - Detections fail closed immediately with **zero raw secret echo** (`4...[REDACTED]...2`) in HTTP errors, MCP tool responses, Web UI panels, or SQLite/Merkle receipt logs.
4. **Path-Sandbox Symlink, NTFS Junction & Sensitive-Path Defenses (`Sandstorm` & `WorkspaceRail`):**
   - Local file staging and checkpoints reject `../`, double URI-encoding (`%252e`), NUL/control bytes, UNC paths, Windows Alternate Data Streams (`:`), Windows 8.3 shortnames (`~1`), Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1`–`COM9`, `LPT1`–`LPT9`, `CONIN$`, `CONOUT$`, superscript variants), symlinks, and Windows NTFS directory junctions (`FILE_ATTRIBUTE_REPARSE_POINT` / `isSymbolicLink()`).
   - Transactional workspace checkpoints safely skip `.git/` and sensitive secret files (`.env`, `.env.*`, `.npmrc`, `id_rsa`, `*.pem`, `*.key`, `secrets.json`) so local credentials are never copied into the content-addressed `ObjectStore` or overwritten during rollback.
5. **Write-Ahead Crash-Recovery Journal & Blob Integrity (`UndoRail` WAL):**
   - Before modifying a single live workspace file during commit or rollback, AgentRail persists an atomic Write-Ahead Journal entry (`cow_wal_journal` in SQLite WAL `synchronous=FULL` or `wal-journal.json` in Node) containing the full pre-image/target restore plan and expected SHA-256 tree hash.
   - Every restored blob is verified against its content-addressed SHA-256 digest on load and again after atomic replacement on disk (`ERR_OBJECT_CORRUPT` / `ERR_ROLLBACK_SHA_MISMATCH`).
   - Interrupted journals left behind by `SIGKILL` or power loss are automatically replayed on startup back to a SHA-256 verified tree hash and recorded in the Merkle log.
6. **Hardened Dual-Framing MCP Stdio Adapters (Python & Node):**
   - Both `agentrail-mcp` (Python) and `sdk/node/agentrail-mcp.mjs` (Node) support NDJSON and `Content-Length` framing, enforce a hard `1 MiB` (`1,048,576` byte) frame cap, reject negative/non-integer/oversized `Content-Length` headers and invalid UTF-8 cleanly with JSON-RPC `-32700` without crashing, and redact any error details before output.
7. **Unconditional `auto_approve=True` Refusal (`HumanGate`):**
   - Any transaction containing irreversible Phase-2 side effects or financial exposure above policy threshold requires explicit human resolution (`actor_kind="human"`) cryptographically bound to both `plan_digest` and `preview_sha256`.
   - `auto_approve=True` and non-human actor forgery are unconditionally refused (`HTTP 403` / MCP `isError=true`). Post-preview edits or rebases immediately invalidate prior approvals.
8. **Air-Gapped Web Studio & Cross-Runtime RFC 6962 Merkle Proofs (`ProofChain`):**
   - Both `agentrail_app/web/` and `docs/index.html` ship with **zero external CDN URLs**, zero third-party scripts/fonts, XSS-safe DOM rendering (`textContent`), strict CSP, and sandboxed XML-escaped SVG attestation badges.
   - Canonical RFC 8785 `ActionReceipt` leaves committed into the RFC 6962 SHA-256 Merkle tree (`0x00` leaf / `0x01` internal node) are verified independently offline in both Python and Node (`crypto.timingSafeEqual`).

## Honest Security Boundaries

- **Irreversible external actions stay irreversible once released:** Once a human-approved Phase-2 external effect (e.g., customer email, webhook, settled transfer) fires, UndoRail cannot un-send it. AgentRail guarantees Phase-2 never fires if Phase-1 fails, and honestly marks post-commit undo as `PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL` with manual remediation steps.
- **Synthetic multi-SaaS sandbox by default:** Built-in SaaS adapters operate against local SQLite WAL (`synthetic_mock_only: true`, `live_external_systems_contacted: false`). Custom live SaaS adapters remain the operator's responsibility for least-privilege tokens, idempotency, and network perimeter controls.
- **Local Merkle tree trust anchor:** Local RFC 6962 roots detect post-hoc log tampering relative to a pinned root digest. Multi-tenant deployments should anchor tree heads externally (HSM/KMS signing, transparency log witness, or immutable object storage).
- **OS-level filesystem durability:** In Node `WorkspaceRail`, `durability: "atomic"` (default) uses atomic temp-file renames for low-latency coding-agent checkpoints; pass `durability: "fsync"` when full disk-flush power-loss durability is required for every blob write. Python's SQLite WAL uses `PRAGMA synchronous=FULL;` by default.
