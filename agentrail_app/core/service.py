"""Unified thread-safe AgentRailService orchestrating all 7 AgentRail primitives.

Backed by SQLite WAL (`agentrail.db`, `PRAGMA journal_mode=WAL; synchronous=FULL;`)
and a persisted RFC 6962 SHA-256 MerkleLog (`merkle_receipts`) where EVERY action
across policy, SaaS staging, local CoW files, human approval gates, commits,
UndoRail rollbacks, and TraceForge fast-path executions emits a canonical
`nymrel.action-receipt.v1` leaf.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
import uuid
from decimal import Decimal
from pathlib import Path
from typing import Any

from .canonical import canonical_json_bytes, sha256_canonical
from .cow_files import CoWFileEngine, CoWFileError, compute_workspace_tree_hash
from .fastpath import FastPathCompiler, FastPathError
from .gate import GateError, HumanGateManager
from .merkle import (
    MerkleLog,
    ReceiptEntry,
    hash_leaf,
    render_verification_badge_svg,
    utc_now_iso,
)
from .policy import PermitContract, PolicyEngine, SecretExfiltrationGuard
from .saas_branch import SYNTHETIC_TAGS, SaaSBranchEngine, SaaSBranchError

AGENTRAIL_VERSION = "1.0.0"
RECEIPT_SCHEMA = "nymrel.action-receipt.v1"
BUNDLE_SCHEMA = "nymrel.agentrail-bundle.v1"


class ServiceError(Exception):
    """Structured domain error surfaced cleanly to HTTP/MCP/CLI layers."""

    def __init__(
        self,
        code: str,
        message: str,
        status: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = int(status)
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "status": self.status,
                "details": self.details,
            }
        }


class AgentRailService:
    """Thread-safe unified core service for Nymrel AgentRail."""

    def __init__(self, data_dir: Path, workspace_dir: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.workspace_dir = Path(workspace_dir) if workspace_dir is not None else (self.data_dir / "workspace")
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "agentrail.db"

        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._closed = False

        self._init_ledger_schema()

        self.secret_guard = SecretExfiltrationGuard()
        self.merkle_log = MerkleLog()
        self._hydrate_merkle_log()

        self.contract = PermitContract(allowed_roots=(str(self.workspace_dir),))
        self.policy_engine = PolicyEngine(self.contract, secret_guard=self.secret_guard)
        self.cow_files = CoWFileEngine(
            self.workspace_dir,
            self.data_dir,
            conn=self._conn,
            secret_guard=self.secret_guard,
        )
        if workspace_dir is None:
            self.cow_files.ensure_sample_workspace()

        self.saas = SaaSBranchEngine(self._conn)
        self.gates = HumanGateManager(self._conn, secret_guard=self.secret_guard)
        self.fastpath = FastPathCompiler(
            conn=self._conn,
            merkle_log=self.merkle_log,
            emit_receipt=self._emit_receipt,
            data_provider=self._fastpath_data_provider,
            secret_guard=self.secret_guard,
        )
        self.startup_recoveries: list[dict[str, Any]] = []
        self._replay_startup_recovery()

    def _replay_startup_recovery(self) -> None:
        """Automatically recover any incomplete WAL crash-recovery journals on boot."""
        recovered = self.cow_files.recover_incomplete_journals()
        for item in recovered:
            receipt_meta = self._emit_receipt(
                action_type="cow.crash_recovery",
                status=item["recovery_state"],
                branch_id=item["ref_id"] if item["kind"].startswith("branch_") else None,
                summary=(
                    f"Recovered interrupted {item['kind']} journal '{item['journal_id']}' "
                    f"(tree_hash_verified={item['tree_hash_verified']})"
                ),
                details=item,
            )
            self.startup_recoveries.append({**item, **receipt_meta})

    def __enter__(self) -> "AgentRailService":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _init_ledger_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS merkle_receipts (
                leaf_index INTEGER PRIMARY KEY,
                receipt_id TEXT UNIQUE NOT NULL,
                leaf_hash TEXT NOT NULL,
                merkle_root TEXT NOT NULL,
                action_type TEXT NOT NULL,
                branch_id TEXT,
                status TEXT NOT NULL,
                canonical_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_merkle_receipts_branch ON merkle_receipts(branch_id);
            CREATE INDEX IF NOT EXISTS idx_merkle_receipts_id ON merkle_receipts(receipt_id);
            """
        )
        self._conn.commit()

    def _hydrate_merkle_log(self) -> None:
        rows = self._conn.execute(
            """
            SELECT receipt_id, leaf_index, leaf_hash, merkle_root, canonical_json, created_at
            FROM merkle_receipts
            ORDER BY leaf_index ASC
            """
        ).fetchall()
        entries = [
            ReceiptEntry(
                receipt_id=r[0],
                leaf_index=int(r[1]),
                leaf_hash=r[2],
                merkle_root=r[3],
                payload=json.loads(r[4]),
                canonical_json=r[4],
                created_at=r[5],
            )
            for r in rows
        ]
        self.merkle_log.load_existing(entries)

    def _emit_receipt(
        self,
        *,
        action_type: str,
        status: str,
        summary: str,
        branch_id: str | None = None,
        policy_digest: str | None = None,
        plan_digest: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a sanitized canonical `nymrel.action-receipt.v1` leaf to MerkleLog + SQLite."""
        with self._lock:
            receipt_id = f"rcpt_{uuid.uuid4().hex[:12]}"
            timestamp = utc_now_iso()
            safe_summary = self.secret_guard.redact_text(summary)
            safe_details = self.secret_guard.redact_payload(details or {})
            payload: dict[str, Any] = {
                "schema": RECEIPT_SCHEMA,
                "receipt_id": receipt_id,
                "timestamp": timestamp,
                "action_type": action_type,
                "branch_id": branch_id,
                "status": status,
                "summary": safe_summary,
                "policy_digest": policy_digest,
                "plan_digest": plan_digest,
                "details": safe_details,
                **SYNTHETIC_TAGS,
            }
            entry = self.merkle_log.append(payload, receipt_id=receipt_id, created_at=timestamp)
            self._conn.execute(
                """
                INSERT INTO merkle_receipts (
                    leaf_index, receipt_id, leaf_hash, merkle_root,
                    action_type, branch_id, status, canonical_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.leaf_index,
                    entry.receipt_id,
                    entry.leaf_hash,
                    entry.merkle_root,
                    action_type,
                    branch_id,
                    status,
                    entry.canonical_json,
                    entry.created_at,
                ),
            )
            self._conn.commit()
            return {
                "receipt_id": entry.receipt_id,
                "leaf_index": entry.leaf_index,
                "leaf_hash": entry.leaf_hash,
                "merkle_root": entry.merkle_root,
            }

    def _fastpath_data_provider(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        """Read-only live lookup against synthetic SQLite SaaS tables for TraceForge DAGs."""
        if tool == "crm.get_account":
            acct_id = str(args["account_id"])
            rec = self.saas.get_live_record("crm", acct_id)
            if rec is not None and not rec["deleted"]:
                data = rec["data"]
                return {
                    "account_id": acct_id,
                    "name": str(data.get("name", "Synthetic Account")),
                    "tier": str(data.get("tier", "standard")),
                    "renewal_risk": str(data.get("renewal_risk", "low")),
                }
            return {
                "account_id": acct_id,
                "name": "Unknown Synthetic Account",
                "tier": "standard",
                "renewal_risk": "unknown",
            }

        if tool == "support.list_open_tickets":
            acct_id = str(args["account_id"])
            limit = int(args.get("limit", 5))
            live = self.saas.list_live_records_by_system("support")
            matches = []
            for tid, entry in sorted(live.items()):
                data = entry["data"]
                if data.get("account_id") == acct_id and data.get("status") != "closed":
                    matches.append(
                        {
                            "ticket_id": tid,
                            "priority": str(data.get("priority", "p3")),
                            "sla_breach_minutes": int(data.get("sla_breach_minutes", 0)),
                        }
                    )
            matches = matches[:limit]
            return {"count": len(matches), "tickets": matches}

        if tool == "billing.get_account_summary":
            acct_id = str(args["account_id"])
            live = self.saas.list_live_records_by_system("billing")
            inv_count = 0
            disputed = Decimal("0.00")
            policy_tier = "standard"
            for _, entry in sorted(live.items()):
                data = entry["data"]
                if data.get("account_id") == acct_id:
                    inv_count += 1
                    if data.get("status") == "disputed":
                        disputed += Decimal(str(data.get("amount_usd", "0.00")))
                    if "sla_policy_tier" in data:
                        policy_tier = str(data["sla_policy_tier"])
            return {
                "invoice_count": inv_count,
                "disputed_usd": f"{disputed:.2f}",
                "sla_policy_tier": policy_tier,
            }

        if tool == "local.compute_sla_triage":
            acct = args["account"]
            tickets = args["tickets"]
            billing = args["billing"]
            max_breach = max(
                (int(t.get("sla_breach_minutes", 0)) for t in tickets.get("tickets", [])),
                default=0,
            )
            disputed_dec = Decimal(str(billing.get("disputed_usd", "0.00")))
            if max_breach >= 60:
                sla_priority = "critical_rescue"
            elif disputed_dec > Decimal("0.00"):
                sla_priority = "billing_hold"
            else:
                sla_priority = "normal"
            return {
                "account_id": str(acct["account_id"]),
                "account_name": str(acct["name"]),
                "tier": str(acct["tier"]),
                "open_ticket_count": int(tickets["count"]),
                "max_sla_breach_minutes": max_breach,
                "disputed_usd": f"{disputed_dec:.2f}",
                "sla_priority": sla_priority,
            }

        raise FastPathError("ERR_UNKNOWN_FASTPATH_TOOL", f"Unknown fast-path tool '{tool}'.", status=400)

    def _compute_combined_preview(self, branch_id: str) -> dict[str, Any]:
        """Compute unified SaaS + local CoW file preview with single deterministic digests."""
        try:
            saas_preview = self.saas.preview(branch_id)
        except SaaSBranchError as exc:
            raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

        try:
            file_preview = self.cow_files.preview_diff(branch_id)
        except CoWFileError as exc:
            raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

        combined_plan_obj = {
            "branch_id": branch_id,
            "saas_plan_digest": saas_preview["plan_digest"],
            "file_base_tree_hash": file_preview["base_tree_hash"],
            "file_ops": self.cow_files.staged_ops(branch_id),
        }
        plan_digest = sha256_canonical(combined_plan_obj)

        combined_preview_obj = {
            "branch_id": branch_id,
            "plan_digest": plan_digest,
            "saas_preview_sha256": saas_preview["preview_sha256"],
            "file_projected_tree_hash": file_preview["projected_tree_hash"],
            "file_diffs": file_preview["diffs"],
            "usd_summary": saas_preview["usd_summary"],
            "drift_class": saas_preview["drift"]["drift_class"],
        }
        preview_sha256 = sha256_canonical(combined_preview_obj)

        approval = self.gates.find_valid_approval(branch_id, plan_digest, preview_sha256)
        requires_approval = bool(saas_preview["requires_human_approval"])
        policy_status = (
            "APPROVED"
            if (requires_approval and approval is not None)
            else ("REQUIRE_HUMAN_APPROVAL" if requires_approval else "ALLOW")
        )

        return {
            "branch_id": branch_id,
            "scenario_id": saas_preview["scenario_id"],
            "status": saas_preview["status"],
            "base_epoch": saas_preview["base_epoch"],
            "fault_mode": saas_preview["fault_mode"],
            "saas": {
                "phase1_count": saas_preview["phase1_count"],
                "phase2_count": saas_preview["phase2_count"],
                "has_irreversible": saas_preview["has_irreversible"],
                "diffs": saas_preview["diffs"],
            },
            "files": file_preview,
            "usd_summary": saas_preview["usd_summary"],
            "drift": saas_preview["drift"],
            "policy_status": policy_status,
            "requires_human_approval": requires_approval,
            "approved_gate_id": approval["gate_id"] if approval else None,
            "plan_digest": plan_digest,
            "preview_sha256": preview_sha256,
            **SYNTHETIC_TAGS,
        }

    # ------------------------------------------------------------------
    # Public unified AgentRailService API
    # ------------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        with self._lock:
            wal_row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            wal_mode = str(wal_row[0]) if wal_row else "unknown"
            return {
                "ok": True,
                "service": "nymrel-agentrail",
                "version": AGENTRAIL_VERSION,
                "wal_mode": wal_mode,
                "merkle_root": self.merkle_log.root(),
                "receipt_count": self.merkle_log.size,
                "checkpoint_count": len(self.cow_files.list_checkpoints()),
                "startup_recoveries": len(self.startup_recoveries),
                **SYNTHETIC_TAGS,
            }

    def state(self) -> dict[str, Any]:
        with self._lock:
            tree_hash, _ = compute_workspace_tree_hash(self.workspace_dir)
            return {
                "health": self.health(),
                "merkle_root": self.merkle_log.root(),
                "receipt_count": self.merkle_log.size,
                "policy": {
                    "contract": self.contract.to_dict(),
                    "cumulative_usd": str(self.policy_engine.cumulative_usd),
                    "consumed_nonce_count": len(self.policy_engine.consumed_nonces),
                },
                "saas_live": self.saas.snapshot_live_systems(),
                "branches": self.saas.list_branches(),
                "workspace": {
                    "tree_hash": tree_hash,
                    "files": self.cow_files.list_workspace_files(),
                    "checkpoints": self.cow_files.list_checkpoints(),
                },
                "gates": self.gates.list_gates(),
                "fastpath_routines": self.fastpath.list_routines(),
                "recent_receipts": self.list_receipts(limit=20)["receipts"],
                **SYNTHETIC_TAGS,
            }

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self.policy_engine.reset_state()
            saas_info = self.saas.reset()
            ws_info = self.cow_files.reset_workspace(seed_samples=True)
            self.gates.reset()
            self.fastpath.reset()
            self._conn.execute("DELETE FROM merkle_receipts")
            self._conn.commit()
            self.merkle_log.clear()

            receipt_meta = self._emit_receipt(
                action_type="system.reset",
                status="RESET_COMPLETE",
                summary="AgentRail synthetic workspace, SaaS tables, gates, and Merkle ledger reset",
                details={
                    "saas_record_count": saas_info["record_count"],
                    "workspace_tree_hash": ws_info["tree_hash"],
                },
            )
            return {
                "ok": True,
                "saas": saas_info,
                "workspace": ws_info,
                **receipt_meta,
                **SYNTHETIC_TAGS,
            }

    def policy_check(self, envelope: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if not isinstance(envelope, dict):
                raise ServiceError("ERR_INVALID_ENVELOPE", "Policy envelope must be a JSON object.", status=400)
            decision = self.policy_engine.evaluate(envelope)
            receipt_meta = self._emit_receipt(
                action_type="policy.check",
                status=decision.decision,
                summary=f"Policy {decision.decision} ({decision.code}) for capability '{decision.capability}'",
                policy_digest=decision.operation_digest,
                details={
                    "decision": decision.decision,
                    "code": decision.code,
                    "capability": decision.capability,
                    "usd_amount": decision.usd_amount,
                    "cumulative_usd": decision.cumulative_usd,
                    "fencing_generation": decision.fencing_generation,
                    "findings": decision.findings,
                },
            )
            return {**decision.to_dict(), **receipt_meta}

    def stage_saas_scenario(
        self,
        scenario_id: str = "sla_renewal_rescue",
        include_irreversible: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            try:
                staged = self.saas.stage_scenario(
                    scenario_id=scenario_id,
                    include_irreversible=include_irreversible,
                )
            except SaaSBranchError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            branch_id = staged["branch_id"]
            preview = self._compute_combined_preview(branch_id)
            receipt_meta = self._emit_receipt(
                action_type="saas.stage",
                status="STAGED",
                branch_id=branch_id,
                plan_digest=preview["plan_digest"],
                summary=f"Staged synthetic SaaS scenario '{scenario_id}' on branch '{branch_id}'",
                details={
                    "scenario_id": scenario_id,
                    "include_irreversible": include_irreversible,
                    "phase1_count": preview["saas"]["phase1_count"],
                    "phase2_count": preview["saas"]["phase2_count"],
                    "usd_summary": preview["usd_summary"],
                    "preview_sha256": preview["preview_sha256"],
                },
            )
            return {**preview, **receipt_meta}

    def stage_file_changes(
        self,
        changes: list[dict[str, Any]],
        branch_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if not isinstance(changes, list) or not changes:
                raise ServiceError("ERR_EMPTY_CHANGES", "changes must be a non-empty list of file operations.", status=400)

            if branch_id is None:
                branch = self.saas.create_branch(scenario_id="local_files_only")
                branch_id = branch["branch_id"]
            elif not self.saas.branch_exists(branch_id):
                raise ServiceError("ERR_BRANCH_NOT_FOUND", f"Branch '{branch_id}' not found.", status=404)

            staged_ops: list[dict[str, Any]] = []
            try:
                for item in changes:
                    if not isinstance(item, dict):
                        raise CoWFileError("ERR_INVALID_FILE_OP", "Each change must be an object.", status=400)
                    op_kind = str(item.get("op", "update")).strip().lower()
                    rel_path = str(item.get("path", item.get("rel_path", ""))).strip()
                    if op_kind in ("create", "update"):
                        content = item.get("content", "")
                        if not isinstance(content, (str, bytes)):
                            raise CoWFileError("ERR_INVALID_CONTENT", "File content must be string or bytes.", status=400)
                        staged_ops.append(
                            self.cow_files.stage_file_write(branch_id, rel_path, content, op_type=op_kind)
                        )
                    elif op_kind == "delete":
                        staged_ops.append(self.cow_files.stage_file_delete(branch_id, rel_path))
                    else:
                        raise CoWFileError("ERR_INVALID_FILE_OP", f"Unsupported file op '{op_kind}'.", status=400)
            except CoWFileError as exc:
                self._emit_receipt(
                    action_type="files.stage",
                    status="DENY",
                    branch_id=branch_id,
                    summary=f"Blocked file staging on '{branch_id}': {exc.code}",
                    details={"code": exc.code, "details": exc.details},
                )
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            # Staging new files mutates the branch plan -> invalidate any prior approval gates
            invalidated = self.gates.invalidate_branch_gates(branch_id, reason="files_staged")
            preview = self._compute_combined_preview(branch_id)
            receipt_meta = self._emit_receipt(
                action_type="files.stage",
                status="STAGED",
                branch_id=branch_id,
                plan_digest=preview["plan_digest"],
                summary=f"Staged {len(staged_ops)} CoW file change(s) on branch '{branch_id}' (0 live writes)",
                details={
                    "staged_file_count": len(staged_ops),
                    "paths": [o["rel_path"] for o in staged_ops],
                    "invalidated_gates": invalidated,
                    "preview_sha256": preview["preview_sha256"],
                },
            )
            return {
                **preview,
                "staged_file_ops": staged_ops,
                "invalidated_gates": invalidated,
                **receipt_meta,
            }

    def preview_diff(self, branch_id: str) -> dict[str, Any]:
        with self._lock:
            return self._compute_combined_preview(branch_id)

    def inject_drift(self, branch_id: str, kind: str = "non_conflicting") -> dict[str, Any]:
        with self._lock:
            try:
                res = self.saas.inject_drift(branch_id, kind=kind)
            except SaaSBranchError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            preview = self._compute_combined_preview(branch_id)
            receipt_meta = self._emit_receipt(
                action_type="branch.drift",
                status=res["drift"]["drift_class"],
                branch_id=branch_id,
                plan_digest=preview["plan_digest"],
                summary=f"Injected '{kind}' drift on '{branch_id}' -> {res['drift']['drift_class']}",
                details={
                    "injected_kind": kind,
                    "mutation": res["mutation"],
                    "drift_class": res["drift"]["drift_class"],
                    "live_epoch": res["live_epoch"],
                },
            )
            return {**res, "preview": preview, **receipt_meta}

    def rebase_branch(self, branch_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                rebased = self.saas.rebase_branch(branch_id)
            except SaaSBranchError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            invalidated_count = self.gates.invalidate_branch_gates(branch_id, reason="branch_rebased")
            preview = self._compute_combined_preview(branch_id)
            receipt_meta = self._emit_receipt(
                action_type="branch.rebase",
                status="REBASED",
                branch_id=branch_id,
                plan_digest=preview["plan_digest"],
                summary=(
                    f"Rebased branch '{branch_id}' to epoch {rebased['rebased_to_epoch']} "
                    f"(invalidated {invalidated_count} prior gate(s))"
                ),
                details={
                    "previous_drift_class": rebased["previous_drift_class"],
                    "new_drift_class": rebased["new_drift_class"],
                    "rebased_to_epoch": rebased["rebased_to_epoch"],
                    "invalidated_gate_count": invalidated_count,
                    "new_plan_digest": preview["plan_digest"],
                    "new_preview_sha256": preview["preview_sha256"],
                },
            )
            return {
                **rebased,
                "invalidated_gate_count": invalidated_count,
                "plan_digest": preview["plan_digest"],
                "preview_sha256": preview["preview_sha256"],
                "preview": preview,
                **receipt_meta,
            }

    def inject_fault(self, branch_id: str, kind: str = "phase1_outage") -> dict[str, Any]:
        with self._lock:
            try:
                res = self.saas.inject_fault(branch_id, kind=kind)
            except SaaSBranchError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            receipt_meta = self._emit_receipt(
                action_type="branch.fault",
                status="FAULT_ARMED",
                branch_id=branch_id,
                summary=f"Armed fault '{kind}' on branch '{branch_id}'",
                details={"fault_mode": res["fault_mode"]},
            )
            return {**res, **receipt_meta}

    def open_human_gate(
        self,
        branch_id: str,
        reason: str = "Phase-2 irreversible action approval",
        *,
        mode: str = "approve",
        ttl_seconds: int = 900,
    ) -> dict[str, Any]:
        with self._lock:
            preview = self._compute_combined_preview(branch_id)
            summary = (
                f"Branch {branch_id} ({preview['scenario_id']}): "
                f"{preview['saas']['phase1_count']} reversible, "
                f"{preview['saas']['phase2_count']} irreversible, "
                f"{preview['files']['staged_count']} file(s), "
                f"net USD {preview['usd_summary']['net_delta_usd']}"
            )
            try:
                gate = self.gates.open_gate(
                    branch_id=branch_id,
                    plan_digest=preview["plan_digest"],
                    preview_sha256=preview["preview_sha256"],
                    usd_delta=preview["usd_summary"]["net_delta_usd"],
                    summary=summary,
                    reason=reason,
                    mode=mode,
                    ttl_seconds=ttl_seconds,
                )
            except GateError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            receipt_meta = self._emit_receipt(
                action_type="gate.open",
                status="PENDING",
                branch_id=branch_id,
                plan_digest=gate["plan_digest"],
                summary=f"Opened human approval gate '{gate['gate_id']}' for branch '{branch_id}'",
                details={
                    "gate_id": gate["gate_id"],
                    "mode": gate["mode"],
                    "nonce": gate["nonce"],
                    "preview_sha256": gate["preview_sha256"],
                    "usd_delta": gate["usd_delta"],
                },
            )
            return {**gate, **receipt_meta}

    def get_gate_by_token(self, token: str) -> dict[str, Any]:
        with self._lock:
            try:
                gate = self.gates.get_by_token(token)
            except GateError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            preview = None
            if self.saas.branch_exists(gate["branch_id"]):
                preview = self._compute_combined_preview(gate["branch_id"])
            return {**gate, "preview": preview}

    def resolve_human_gate(
        self,
        token: str,
        decision: str,
        approver: str,
        quote: str = "",
        expected_plan_digest: str | None = None,
        expected_preview_sha256: str | None = None,
        auto_approve: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            try:
                gate = self.gates.resolve_gate(
                    token=token,
                    decision=decision,
                    approver=approver,
                    quote=quote,
                    expected_plan_digest=expected_plan_digest,
                    expected_preview_sha256=expected_preview_sha256,
                    auto_approve=auto_approve,
                )
            except GateError as exc:
                self._emit_receipt(
                    action_type="gate.resolve",
                    status="DENY",
                    summary=f"Gate resolution blocked: {exc.code}",
                    details={"code": exc.code, "auto_approve_attempted": bool(auto_approve)},
                )
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            receipt_meta = self._emit_receipt(
                action_type="gate.resolve",
                status=gate["status"],
                branch_id=gate["branch_id"],
                plan_digest=gate["plan_digest"],
                summary=f"Human gate '{gate['gate_id']}' {gate['status']} by {gate['approver']}",
                details={
                    "gate_id": gate["gate_id"],
                    "status": gate["status"],
                    "approver": gate["approver"],
                    "nonce": gate["nonce"],
                    "preview_sha256": gate["preview_sha256"],
                },
            )
            return {**gate, **receipt_meta}

    def commit_branch(self, branch_id: str) -> dict[str, Any]:
        with self._lock:
            preview = self._compute_combined_preview(branch_id)
            drift = preview["drift"]
            if not drift["safe_to_commit"]:
                self._emit_receipt(
                    action_type="branch.commit",
                    status="DENY",
                    branch_id=branch_id,
                    plan_digest=preview["plan_digest"],
                    summary=f"Commit aborted on '{branch_id}' due to {drift['drift_class']}",
                    details={"code": "ERR_DRIFT_CONFLICT", "drift_class": drift["drift_class"]},
                )
                raise ServiceError(
                    "ERR_DRIFT_CONFLICT",
                    f"Commit blocked by CAS drift guard ({drift['drift_class']}); rebase required.",
                    status=409,
                    details={"drift": drift},
                )

            approved_gate_id: str | None = None
            if preview["requires_human_approval"]:
                consumed = self.gates.consume_approval(
                    branch_id,
                    preview["plan_digest"],
                    preview["preview_sha256"],
                )
                if consumed is None:
                    self._emit_receipt(
                        action_type="branch.commit",
                        status="DENY",
                        branch_id=branch_id,
                        plan_digest=preview["plan_digest"],
                        summary=f"Commit blocked on '{branch_id}': missing or already-consumed human approval",
                        details={
                            "code": "ERR_HUMAN_APPROVAL_REQUIRED",
                            "plan_digest": preview["plan_digest"],
                            "preview_sha256": preview["preview_sha256"],
                        },
                    )
                    raise ServiceError(
                        "ERR_HUMAN_APPROVAL_REQUIRED",
                        "Branch requires a fresh, unconsumed human approval matching the exact plan & preview digests.",
                        status=403,
                        details={
                            "plan_digest": preview["plan_digest"],
                            "preview_sha256": preview["preview_sha256"],
                        },
                    )
                approved_gate_id = consumed["gate_id"]

            # Phase 1: Reversible SaaS mutations (with auto-undo on mid-commit fault)
            try:
                p1 = self.saas.commit_phase1(branch_id)
            except SaaSBranchError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            if not p1["ok"]:
                receipt_meta = self._emit_receipt(
                    action_type="branch.commit",
                    status="ROLLED_BACK_ON_FAULT",
                    branch_id=branch_id,
                    plan_digest=preview["plan_digest"],
                    summary=f"Mid-commit fault on '{branch_id}': auto-UndoRail reverted Phase 1, Phase 2 never fired",
                    details={
                        "fault_reason": p1["fault_reason"],
                        "reverted_phase1_count": len(p1["reverted_phase1"]),
                        "phase2_fired": False,
                        "files_untouched": True,
                    },
                )
                return {
                    **p1,
                    "files": {"committed": False, "files_changed": 0},
                    "plan_digest": preview["plan_digest"],
                    "preview_sha256": preview["preview_sha256"],
                    **receipt_meta,
                }

            applied_phase1 = p1["applied_phase1"]

            # Phase 1b: Atomic local Sandstorm CoW file commit (rollback SaaS Phase 1 if file commit fails)
            try:
                file_commit = self.cow_files.commit(branch_id)
            except CoWFileError as exc:
                abort_info = self.saas.abort_after_phase1(
                    branch_id, applied_phase1, f"CoW file commit failed: {exc.message}"
                )
                self._emit_receipt(
                    action_type="branch.commit",
                    status="ROLLED_BACK_ON_FAULT",
                    branch_id=branch_id,
                    plan_digest=preview["plan_digest"],
                    summary=f"Local CoW file commit failed on '{branch_id}'; SaaS Phase 1 auto-reverted",
                    details={"code": exc.code, "abort_info": abort_info},
                )
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            # Phase 2: Irreversible idempotency-keyed SaaS mutations (ONLY after Phase 1 + files succeeded!)
            try:
                p2 = self.saas.commit_phase2(branch_id, applied_phase1)
            except SaaSBranchError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            receipt_meta = self._emit_receipt(
                action_type="branch.commit",
                status="COMMITTED",
                branch_id=branch_id,
                plan_digest=preview["plan_digest"],
                summary=(
                    f"Committed branch '{branch_id}' "
                    f"(P1={p2['phase1_committed_count']}, P2={p2['phase2_committed_count']}, "
                    f"files={file_commit['files_changed']})"
                ),
                details={
                    "approved_gate_id": approved_gate_id,
                    "phase1_committed_count": p2["phase1_committed_count"],
                    "phase2_committed_count": p2["phase2_committed_count"],
                    "phase2_fired": p2["phase2_fired"],
                    "files_changed": file_commit["files_changed"],
                    "post_tree_hash": file_commit["post_tree_hash"],
                    "preview_sha256": preview["preview_sha256"],
                },
            )
            return {
                "branch_id": branch_id,
                "status": "COMMITTED",
                "approved_gate_id": approved_gate_id,
                "plan_digest": preview["plan_digest"],
                "preview_sha256": preview["preview_sha256"],
                "saas": p2,
                "files": file_commit,
                **receipt_meta,
                **SYNTHETIC_TAGS,
            }

    def undo_branch(self, branch_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                saas_undo = self.saas.undo_branch(branch_id)
            except SaaSBranchError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            file_undo: dict[str, Any] = {
                "branch_id": branch_id,
                "rolled_back": False,
                "reason": "no_committed_file_changes",
            }
            if self.cow_files.has_commit(branch_id):
                try:
                    file_undo = self.cow_files.rollback(branch_id)
                except CoWFileError as exc:
                    raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            undo_status = saas_undo["undo_status"]
            receipt_meta = self._emit_receipt(
                action_type="branch.undo",
                status=undo_status,
                branch_id=branch_id,
                summary=(
                    f"1-click UndoRail on '{branch_id}': {undo_status} "
                    f"(reverted={saas_undo['reverted_count']}, "
                    f"residuals={saas_undo['irreversible_residual_count']}, "
                    f"files_restored={bool(file_undo.get('rolled_back'))})"
                ),
                details={
                    "undo_status": undo_status,
                    "reverted_count": saas_undo["reverted_count"],
                    "irreversible_residual_count": saas_undo["irreversible_residual_count"],
                    "file_tree_hash_verified": file_undo.get("tree_hash_verified"),
                },
            )
            return {
                "branch_id": branch_id,
                "undo_status": undo_status,
                "saas": saas_undo,
                "files": file_undo,
                **receipt_meta,
                **SYNTHETIC_TAGS,
            }

    # ------------------------------------------------------------------
    # Transactional Workspace Checkpoints & Crash-Recovery Replay
    # ------------------------------------------------------------------

    def create_checkpoint(self, label: str = "") -> dict[str, Any]:
        with self._lock:
            try:
                chk = self.cow_files.create_checkpoint(label=label)
            except CoWFileError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            receipt_meta = self._emit_receipt(
                action_type="checkpoint.create",
                status="CAPTURED",
                summary=(
                    f"Captured workspace checkpoint '{chk['checkpoint_id']}' "
                    f"({chk['file_count']} files, tree={chk['tree_hash'][:16]}...)"
                ),
                details={
                    "checkpoint_id": chk["checkpoint_id"],
                    "label": chk["label"],
                    "tree_hash": chk["tree_hash"],
                    "file_count": chk["file_count"],
                    "total_bytes": chk["total_bytes"],
                    "new_blobs_written": chk["new_blobs_written"],
                    "reused_blobs": chk["reused_blobs"],
                },
            )
            return {**chk, **receipt_meta}

    def list_checkpoints(self) -> dict[str, Any]:
        with self._lock:
            items = self.cow_files.list_checkpoints()
            return {"count": len(items), "checkpoints": items}

    def preview_checkpoint_diff(self, checkpoint_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                return self.cow_files.preview_checkpoint_diff(checkpoint_id)
            except CoWFileError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

    def restore_checkpoint(self, checkpoint_id: str, *, dry_run: bool = False) -> dict[str, Any]:
        with self._lock:
            try:
                res = self.cow_files.restore_checkpoint(checkpoint_id, dry_run=dry_run)
            except CoWFileError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            if dry_run:
                return res

            receipt_meta = self._emit_receipt(
                action_type="checkpoint.rollback",
                status="ROLLED_BACK" if res["tree_hash_verified"] else "FAILED",
                summary=(
                    f"Rolled back workspace to checkpoint '{checkpoint_id}' "
                    f"(restored={len(res['restored_files'])}, deleted={len(res['deleted_extra'])}, "
                    f"verified={res['tree_hash_verified']})"
                ),
                details={
                    "checkpoint_id": checkpoint_id,
                    "journal_id": res["journal_id"],
                    "pre_rollback_tree_hash": res["pre_rollback_tree_hash"],
                    "restored_tree_hash": res["restored_tree_hash"],
                    "expected_tree_hash": res["expected_tree_hash"],
                    "tree_hash_verified": res["tree_hash_verified"],
                    "restored_count": len(res["restored_files"]),
                    "deleted_extra_count": len(res["deleted_extra"]),
                },
            )
            return {**res, **receipt_meta}

    def recover_journals(self) -> dict[str, Any]:
        with self._lock:
            try:
                recovered = self.cow_files.recover_incomplete_journals()
            except CoWFileError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

            receipted: list[dict[str, Any]] = []
            for item in recovered:
                receipt_meta = self._emit_receipt(
                    action_type="cow.crash_recovery",
                    status=item["recovery_state"],
                    branch_id=item["ref_id"] if item["kind"].startswith("branch_") else None,
                    summary=(
                        f"Replayed interrupted {item['kind']} journal '{item['journal_id']}' "
                        f"(verified={item['tree_hash_verified']})"
                    ),
                    details=item,
                )
                receipted.append({**item, **receipt_meta})
            return {
                "recovered_count": len(receipted),
                "recovered": receipted,
                "startup_recoveries": list(self.startup_recoveries),
                "active_journals": self.cow_files.list_journals(active_only=True),
            }

    def compile_and_race_fastpath(self, preset_id: str = "saas_ops_triage") -> dict[str, Any]:
        with self._lock:
            try:
                return self.fastpath.compile_and_race_preset(preset_id=preset_id)
            except FastPathError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

    def execute_fastpath(
        self,
        routine_id: str,
        inputs: dict[str, Any] | None = None,
        drift_mode: str = "none",
    ) -> dict[str, Any]:
        with self._lock:
            try:
                return self.fastpath.execute(routine_id, inputs=inputs, drift_mode=drift_mode)
            except FastPathError as exc:
                raise ServiceError(exc.code, exc.message, status=exc.status, details=exc.details) from exc

    def list_receipts(self, limit: int = 50) -> dict[str, Any]:
        with self._lock:
            safe_limit = max(1, min(int(limit), 500))
            all_entries = self.merkle_log.entries()
            recent = list(reversed(all_entries))[:safe_limit]
            return {
                "merkle_root": self.merkle_log.root(),
                "total_count": len(all_entries),
                "receipts": [e.to_dict() for e in recent],
                **SYNTHETIC_TAGS,
            }

    def get_merkle_proof(self, receipt_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self.merkle_log.get(receipt_id)
            if entry is None:
                raise ServiceError("ERR_RECEIPT_NOT_FOUND", f"Receipt '{receipt_id}' not found.", status=404)
            current_root = self.merkle_log.root()
            proof = self.merkle_log.inclusion_proof(entry.leaf_index)
            verified = MerkleLog.verify_inclusion_proof(
                entry.canonical_json.encode("utf-8"),
                proof,
                current_root,
            )
            badge_status = "trusted" if verified else "invalid"
            summary = str(entry.payload.get("summary", entry.payload.get("action_type", "ActionReceipt")))
            svg_badge = render_verification_badge_svg(
                entry.receipt_id,
                current_root,
                badge_status,
                summary,
            )
            return {
                "receipt_id": entry.receipt_id,
                "leaf_index": entry.leaf_index,
                "leaf_hash": entry.leaf_hash,
                "merkle_root": current_root,
                "receipt_merkle_root": entry.merkle_root,
                "receipt": copy.deepcopy(entry.payload),
                "inclusion_proof": proof,
                "verified": verified,
                "badge_status": badge_status,
                "svg_badge": svg_badge,
            }

    def verify_merkle_proof(
        self,
        receipt: dict[str, Any],
        proof: list[dict[str, str]],
        expected_root: str,
    ) -> dict[str, Any]:
        if not isinstance(receipt, dict):
            raise ServiceError("ERR_INVALID_RECEIPT", "receipt must be a JSON object.", status=400)
        try:
            raw_bytes = canonical_json_bytes(receipt)
        except (TypeError, ValueError) as exc:
            raise ServiceError("ERR_CANONICALIZATION_FAILED", str(exc), status=400) from exc

        verified = MerkleLog.verify_inclusion_proof(raw_bytes, proof, expected_root)
        status = "trusted" if verified else "invalid"
        receipt_id = str(receipt.get("receipt_id", "unlabeled_receipt"))
        summary = str(receipt.get("summary", "Offline RFC 6962 Proof Check"))
        svg_badge = render_verification_badge_svg(receipt_id, expected_root, status, summary)
        return {
            "verified": verified,
            "status": status,
            "leaf_hash": hash_leaf(raw_bytes).hex(),
            "expected_root": expected_root,
            "proof_length": len(proof) if isinstance(proof, list) else 0,
            "svg_badge": svg_badge,
        }

    def export_bundle(self, branch_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            current_root = self.merkle_log.root()
            entries = self.merkle_log.entries()
            if branch_id is not None:
                selected = [e for e in entries if e.payload.get("branch_id") == branch_id]
                branch_preview = self._compute_combined_preview(branch_id)
                gates = self.gates.list_gates(branch_id=branch_id)
            else:
                selected = entries
                branch_preview = None
                gates = self.gates.list_gates()

            proven_receipts = []
            for entry in selected:
                proof = self.merkle_log.inclusion_proof(entry.leaf_index)
                proven_receipts.append(
                    {
                        "receipt_id": entry.receipt_id,
                        "leaf_index": entry.leaf_index,
                        "leaf_hash": entry.leaf_hash,
                        "receipt": copy.deepcopy(entry.payload),
                        "inclusion_proof": proof,
                        "verified": MerkleLog.verify_inclusion_proof(
                            entry.canonical_json.encode("utf-8"),
                            proof,
                            current_root,
                        ),
                    }
                )

            tree_hash, _ = compute_workspace_tree_hash(self.workspace_dir)
            body = {
                "schema": BUNDLE_SCHEMA,
                "exported_at": utc_now_iso(),
                "version": AGENTRAIL_VERSION,
                "branch_id": branch_id,
                "merkle_root": current_root,
                "total_ledger_receipts": len(entries),
                "included_receipts_count": len(proven_receipts),
                "workspace_tree_hash": tree_hash,
                "policy_contract": self.contract.to_dict(),
                "branch_preview": branch_preview,
                "gates": gates,
                "receipts": proven_receipts,
                **SYNTHETIC_TAGS,
            }
            bundle_sha256 = sha256_canonical(body)
            return {**body, "bundle_sha256": bundle_sha256}

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
