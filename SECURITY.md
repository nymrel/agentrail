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

Nymrel AgentRail is engineered around a **loopback-first, fail-closed** posture across all 7 unified primitives (`PermitMesh`, `Sandstorm`, `ShadowBranch`, `HumanGate`, `UndoRail`, `TraceForge`, and `ProofChain`):

1. **Loopback-First HTTP Bind & Authentication:**
   - `agentrail-server` binds strictly to loopback (`127.0.0.1`, `localhost`, `::1`) by default.
   - Non-loopback binds are refused unless explicitly opted in alongside a non-empty auth token verified with constant-time comparison (`hmac.compare_digest`).
   - Mobile presence links (`/h/<token>`) use single-use, high-entropy, short-TTL tokens scoped exclusively to the exact pending branch digest.
2. **DNS Rebinding & CSRF Hardening:**
   - Every HTTP request validates the `Host` header against the active loopback allowlist (`127.0.0.1`, `localhost`, `::1`) to block DNS rebinding.
   - State-mutating `POST` requests validate `Origin` and reject cross-site browser requests via `Sec-Fetch-Site` (`HTTP 403`).
   - Strict request framing enforces `Content-Type: application/json` (`415`), bounded payload sizes (`413`), socket timeouts, `Connection: close` on malformed/rejected requests, and sanitized `400`/`500` responses with zero stack-trace or host-path leaks.
3. **Secret-Exfil Zero-Echo Defense (`PermitMesh` & `TraceForge`):**
   - Policy checks, staged SaaS/file payloads, compiled fast-path routines, and audit receipts recursively scan for secret field names and high-entropy credential patterns (API keys, private keys, bearer tokens, env secrets).
   - Detections fail closed immediately with **zero raw secret echo** in HTTP errors, MCP tool responses, Web UI panels, or SQLite/Merkle receipt logs.
4. **Path-Sandbox Symlink & Traversal Defenses (`Sandstorm` CoW Overlay):**
   - Local file staging resolves canonical real paths (`os.path.realpath` / `Path.resolve()`) and enforces strict containment within the configured sandbox root (`relative_to`).
   - Parent directory traversals (`../.env`, `..\\`), absolute path escapes, null bytes, and symlink escapes pointing outside the workspace root are blocked fail-closed before any read or CoW overlay write occurs.
5. **Unconditional `auto_approve=True` Refusal (`HumanGate`):**
   - Any transaction containing irreversible Phase-2 side effects, financial deltas above policy threshold, or protected resource mutations requires explicit human resolution (`actor_kind="human"`) cryptographically bound to both `plan_digest` and `preview_sha256`.
   - Requests passing `auto_approve=True` (or non-human actor forgery on human-gated endpoints) are unconditionally refused (`HTTP 403` / MCP `isError=true`).
   - Any post-preview mutation, file edit, or rebase immediately invalidates previously issued approvals.
6. **Air-Gapped Web Studio & Zero-CDN Hygiene:**
   - Both `agentrail_app/web/` and the standalone browser playground (`docs/index.html`) ship with **zero external CDN links**, zero third-party scripts/fonts, XSS-safe DOM rendering (`textContent`), and strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`).
7. **Tamper-Evident RFC 6962 Merkle Log (`ProofChain`):**
   - Every policy verdict, staged diff, human approval, commit, undo, and fast-path run emits a canonical RFC 8785 `ActionReceipt` committed to an RFC 6962 SHA-256 Merkle tree (`0x00` leaf domain separator, `0x01` internal node separator).
   - Both Python and the independent zero-dependency Node ESM SDK verify inclusion proofs offline without trusting the server.

## Honest Security Boundaries

- **Irreversible external actions stay irreversible once released:** Once a human-approved Phase-2 external effect (e.g., customer email, webhook, settled transfer) fires, UndoRail cannot un-send it. AgentRail guarantees Phase-2 never fires if Phase-1 fails, and honestly marks post-commit undo as `PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL` with manual remediation steps.
- **Synthetic local sandbox by default:** Built-in SaaS adapters and local CoW demo roots operate against local SQLite WAL and an isolated sandbox directory (`synthetic_mock_only: true`, `live_external_systems_contacted: false`). If you attach custom live SaaS adapters, you remain responsible for least-privilege upstream tokens, provider idempotency, and network perimeter controls.
- **Local Merkle tree trust anchor:** Local RFC 6962 roots detect post-hoc log tampering relative to a pinned root digest. Multi-tenant deployments should anchor tree heads externally (HSM/KMS signing, transparency log witness, or immutable object storage).
