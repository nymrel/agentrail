"""Presence Pause/Buzz/Resume Human Approval Gate persisted in SQLite WAL.

Security invariants:
- Unconditionally refuses `auto_approve=True` with HTTP 403 `AUTO_APPROVE_FORBIDDEN`.
- Enforces closed-field ledger rejecting forbidden secret keys (`REDACTED_KEYS`)
  and scans text fields with SecretExfiltrationGuard (zero raw secret echo).
- Binds approvals cryptographically to `(branch_id, plan_digest, preview_sha256, nonce)`.
- Persists durable pending/resolved gates in SQLite WAL across process restarts.
"""

from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
import threading
import time
import uuid
from typing import Any

from .merkle import utc_now_iso
from .policy import SecretExfiltrationGuard

REDACTED_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "otp",
        "totp",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "cookie",
        "cookies",
        "set_cookie",
        "authorization",
        "auth_token",
        "access_token",
        "refresh_token",
        "session_token",
        "bearer",
    }
)

VALID_GATE_MODES: frozenset[str] = frozenset({"approve", "yield", "teach"})


class GateError(Exception):
    """Structured error raised by the Presence Human Approval Gate."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = details or {}


def _check_closed_field_ledger(
    obj: Any,
    secret_guard: SecretExfiltrationGuard,
    path: str = "$",
) -> None:
    """Reject REDACTED_KEYS and raw secret strings before touching the durable gate ledger."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            norm_key = key_str.strip().lower().replace("-", "_")
            if norm_key in REDACTED_KEYS:
                raise GateError(
                    "ERR_FORBIDDEN_GATE_FIELD",
                    f"Closed-field gate ledger rejected forbidden key '{key_str}' at {path}.",
                    status=400,
                    details={"forbidden_key": norm_key, "path": path},
                )
            _check_closed_field_ledger(v, secret_guard, f"{path}.{key_str}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _check_closed_field_ledger(item, secret_guard, f"{path}[{idx}]")
    elif isinstance(obj, str):
        scan = secret_guard.scan(obj)
        if scan.blocked:
            raise GateError(
                "ERR_SECRET_EXFILTRATION_BLOCKED",
                "Gate field rejected because credential material was detected (redacted).",
                status=403,
                details={"findings": scan.findings},
            )


class HumanGateManager:
    """Durable SQLite-backed Presence human-in-the-loop approval gate manager."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        secret_guard: SecretExfiltrationGuard | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._conn = conn
        self.secret_guard = secret_guard or SecretExfiltrationGuard()
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS human_gates (
                gate_id TEXT PRIMARY KEY,
                token TEXT UNIQUE NOT NULL,
                mode TEXT NOT NULL,
                branch_id TEXT NOT NULL,
                plan_digest TEXT NOT NULL,
                preview_sha256 TEXT NOT NULL,
                nonce TEXT NOT NULL,
                usd_delta TEXT NOT NULL,
                summary TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                approver TEXT,
                quote TEXT,
                created_at TEXT NOT NULL,
                expires_at REAL NOT NULL,
                resolved_at TEXT,
                metadata_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_human_gates_branch ON human_gates(branch_id);
            CREATE INDEX IF NOT EXISTS idx_human_gates_token ON human_gates(token);
            """
        )
        self._conn.commit()

    def reset(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM human_gates")
            self._conn.commit()

    def _row_to_dict(self, row: tuple[Any, ...], *, include_token: bool = False) -> dict[str, Any]:
        gate: dict[str, Any] = {
            "gate_id": row[0],
            "mode": row[2],
            "branch_id": row[3],
            "plan_digest": row[4],
            "preview_sha256": row[5],
            "nonce": row[6],
            "usd_delta": row[7],
            "summary": row[8],
            "reason": row[9],
            "status": row[10],
            "approver": row[11],
            "quote": row[12] or "",
            "created_at": row[13],
            "expires_at": row[14],
            "resolved_at": row[15],
            "metadata": json.loads(row[16]) if row[16] else {},
        }
        if include_token:
            gate["token"] = row[1]
            gate["mobile_path"] = f"/h/{row[1]}"
        return gate

    def _expire_if_needed(self, gate: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
        current_ts = time.time() if now is None else now
        if gate["status"] == "PENDING" and current_ts > float(gate["expires_at"]):
            resolved_at = utc_now_iso()
            self._conn.execute(
                "UPDATE human_gates SET status = 'EXPIRED', resolved_at = ? WHERE gate_id = ?",
                (resolved_at, gate["gate_id"]),
            )
            self._conn.commit()
            gate["status"] = "EXPIRED"
            gate["resolved_at"] = resolved_at
        return gate

    def open_gate(
        self,
        *,
        branch_id: str,
        plan_digest: str,
        preview_sha256: str,
        usd_delta: str,
        summary: str,
        reason: str,
        mode: str = "approve",
        ttl_seconds: int = 900,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Open a durable human approval gate bound to exact plan & preview digests."""
        with self._lock:
            if mode not in VALID_GATE_MODES:
                raise GateError(
                    "ERR_INVALID_GATE_MODE",
                    f"Gate mode '{mode}' must be one of {sorted(VALID_GATE_MODES)}.",
                    status=400,
                )
            if ttl_seconds <= 0 or ttl_seconds > 86400:
                raise GateError(
                    "ERR_INVALID_TTL",
                    "Gate ttl_seconds must be between 1 and 86400.",
                    status=400,
                )

            meta = dict(metadata or {})
            _check_closed_field_ledger(
                {"summary": summary, "reason": reason, "metadata": meta},
                self.secret_guard,
            )

            gate_id = f"gate_{uuid.uuid4().hex[:12]}"
            token = secrets.token_urlsafe(18)
            nonce = f"nonce_{secrets.token_hex(12)}"
            created_at = utc_now_iso()
            expires_at = time.time() + float(ttl_seconds)

            self._conn.execute(
                """
                INSERT INTO human_gates (
                    gate_id, token, mode, branch_id, plan_digest, preview_sha256,
                    nonce, usd_delta, summary, reason, status, approver, quote,
                    created_at, expires_at, resolved_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL, '', ?, ?, NULL, ?)
                """,
                (
                    gate_id,
                    token,
                    mode,
                    branch_id,
                    plan_digest,
                    preview_sha256,
                    nonce,
                    str(usd_delta),
                    summary,
                    reason,
                    created_at,
                    expires_at,
                    json.dumps(meta, sort_keys=True),
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM human_gates WHERE gate_id = ?",
                (gate_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row, include_token=True)

    def get_by_id(self, gate_id: str, *, now: float | None = None) -> dict[str, Any]:
        """Return gate state WITHOUT raw bearer token."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM human_gates WHERE gate_id = ?",
                (gate_id,),
            ).fetchone()
            if row is None:
                raise GateError("ERR_GATE_NOT_FOUND", f"Gate '{gate_id}' not found.", status=404)
            return self._expire_if_needed(self._row_to_dict(row, include_token=False), now=now)

    def get_by_token(self, token: str, *, now: float | None = None) -> dict[str, Any]:
        """Resolve gate state by pager token without echoing raw token back."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM human_gates WHERE token = ?",
                (token,),
            ).fetchone()
            if row is None:
                raise GateError("ERR_GATE_NOT_FOUND", "Approval gate token not found.", status=404)
            return self._expire_if_needed(self._row_to_dict(row, include_token=False), now=now)

    def list_gates(self, *, branch_id: str | None = None) -> list[dict[str, Any]]:
        """List gates WITHOUT raw bearer tokens."""
        with self._lock:
            if branch_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM human_gates WHERE branch_id = ? ORDER BY created_at DESC",
                    (branch_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM human_gates ORDER BY created_at DESC"
                ).fetchall()
            return [self._expire_if_needed(self._row_to_dict(r, include_token=False)) for r in rows]

    def invalidate_branch_gates(self, branch_id: str, *, reason: str = "branch_rebased") -> int:
        """Invalidate all PENDING/APPROVED gates for *branch_id* after rebase or restage."""
        with self._lock:
            resolved_at = utc_now_iso()
            cur = self._conn.execute(
                """
                UPDATE human_gates
                SET status = 'INVALIDATED',
                    resolved_at = COALESCE(resolved_at, ?),
                    quote = CASE WHEN quote = '' THEN ? ELSE quote END
                WHERE branch_id = ? AND status IN ('PENDING', 'APPROVED')
                """,
                (resolved_at, f"invalidated:{reason}", branch_id),
            )
            self._conn.commit()
            return int(cur.rowcount)

    def find_valid_approval(
        self,
        branch_id: str,
        plan_digest: str,
        preview_sha256: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Return an unexpired APPROVED gate matching exact (branch_id, plan_digest, preview_sha256)."""
        with self._lock:
            current_ts = time.time() if now is None else float(now)
            row = self._conn.execute(
                """
                SELECT * FROM human_gates
                WHERE branch_id = ?
                  AND status = 'APPROVED'
                  AND plan_digest = ?
                  AND preview_sha256 = ?
                  AND expires_at > ?
                ORDER BY resolved_at DESC
                LIMIT 1
                """,
                (branch_id, plan_digest, preview_sha256, current_ts),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_dict(row, include_token=False)

    def consume_approval(
        self,
        branch_id: str,
        plan_digest: str,
        preview_sha256: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Atomically consume one unexpired APPROVED gate (status -> CONSUMED, single-use)."""
        with self._lock:
            current_ts = time.time() if now is None else float(now)
            row = self._conn.execute(
                """
                SELECT gate_id, nonce FROM human_gates
                WHERE branch_id = ?
                  AND status = 'APPROVED'
                  AND plan_digest = ?
                  AND preview_sha256 = ?
                  AND expires_at > ?
                ORDER BY resolved_at DESC
                LIMIT 1
                """,
                (branch_id, plan_digest, preview_sha256, current_ts),
            ).fetchone()
            if row is None:
                return None
            gate_id, nonce = row[0], row[1]
            consumed_at = utc_now_iso()
            cur = self._conn.execute(
                """
                UPDATE human_gates
                SET status = 'CONSUMED', resolved_at = ?
                WHERE gate_id = ?
                  AND branch_id = ?
                  AND status = 'APPROVED'
                  AND nonce = ?
                  AND plan_digest = ?
                  AND preview_sha256 = ?
                  AND expires_at > ?
                """,
                (consumed_at, gate_id, branch_id, nonce, plan_digest, preview_sha256, current_ts),
            )
            self._conn.commit()
            if cur.rowcount != 1:
                return None
            return self.get_by_id(gate_id)

    def resolve_gate(
        self,
        token: str,
        decision: str,
        approver: str,
        quote: str = "",
        *,
        expected_plan_digest: str | None = None,
        expected_preview_sha256: str | None = None,
        auto_approve: bool = False,
        metadata: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Resolve a pending gate; unconditionally forbids auto_approve=True (403)."""
        with self._lock:
            meta = dict(metadata or {})
            if auto_approve or bool(meta.get("auto_approve", False)):
                raise GateError(
                    "AUTO_APPROVE_FORBIDDEN",
                    "Autonomous auto-approval is unconditionally forbidden; a human operator must approve.",
                    status=403,
                )

            _check_closed_field_ledger(
                {"approver": approver, "quote": quote, "metadata": meta},
                self.secret_guard,
            )

            clean_approver = str(approver or "").strip()
            if not clean_approver:
                raise GateError(
                    "ERR_APPROVER_REQUIRED",
                    "A non-empty human approver identity is required.",
                    status=400,
                )

            norm_decision = str(decision or "").strip().lower()
            if norm_decision in ("approve", "approved"):
                target_status = "APPROVED"
            elif norm_decision in ("reject", "rejected", "deny", "denied"):
                target_status = "REJECTED"
            else:
                raise GateError(
                    "ERR_INVALID_DECISION",
                    f"Decision '{decision}' must be 'approve' or 'reject'.",
                    status=400,
                )

            gate = self.get_by_token(token, now=now)
            if gate["status"] == "EXPIRED":
                raise GateError(
                    "ERR_GATE_EXPIRED",
                    f"Approval gate '{gate['gate_id']}' has expired.",
                    status=410,
                )
            if gate["status"] != "PENDING":
                raise GateError(
                    "ERR_GATE_ALREADY_RESOLVED",
                    f"Approval gate '{gate['gate_id']}' is already '{gate['status']}'.",
                    status=409,
                )

            if not isinstance(expected_plan_digest, str) or not expected_plan_digest.strip():
                raise GateError(
                    "ERR_PLAN_DIGEST_REQUIRED",
                    "expected_plan_digest is required to cryptographically bind approval.",
                    status=400,
                )
            if not isinstance(expected_preview_sha256, str) or not expected_preview_sha256.strip():
                raise GateError(
                    "ERR_PREVIEW_SHA_REQUIRED",
                    "expected_preview_sha256 is required to cryptographically bind approval.",
                    status=400,
                )

            if not hmac.compare_digest(expected_plan_digest.strip(), gate["plan_digest"]):
                raise GateError(
                    "ERR_PLAN_DIGEST_MISMATCH",
                    "Expected plan_digest does not match this approval gate.",
                    status=409,
                    details={
                        "expected_plan_digest": expected_plan_digest.strip(),
                        "gate_plan_digest": gate["plan_digest"],
                    },
                )

            if not hmac.compare_digest(expected_preview_sha256.strip(), gate["preview_sha256"]):
                raise GateError(
                    "ERR_PREVIEW_SHA_MISMATCH",
                    "Expected preview_sha256 does not match this approval gate.",
                    status=409,
                    details={
                        "expected_preview_sha256": expected_preview_sha256.strip(),
                        "gate_preview_sha256": gate["preview_sha256"],
                    },
                )

            resolved_at = utc_now_iso()
            merged_meta = dict(gate.get("metadata") or {})
            merged_meta.update(meta)
            self._conn.execute(
                """
                UPDATE human_gates
                SET status = ?, approver = ?, quote = ?, resolved_at = ?, metadata_json = ?
                WHERE gate_id = ?
                """,
                (
                    target_status,
                    clean_approver,
                    str(quote or ""),
                    resolved_at,
                    json.dumps(merged_meta, sort_keys=True),
                    gate["gate_id"],
                ),
            )
            self._conn.commit()
            return self.get_by_id(gate["gate_id"])
