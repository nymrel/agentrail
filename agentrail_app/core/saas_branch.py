"""ShadowBranch + UndoRail Multi-SaaS Copy-on-Write Transaction Engine.

Provides 5 synthetic SQLite-backed business systems (`crm`, `billing`, `support`,
`ops`, `comms`) explicitly marked `synthetic_mock_only: true` and
`live_external_systems_contacted: false`, featuring:
- Copy-on-Write staging with Read-Your-Writes (RYW) and savepoints
- Exact Decimal USD financial delta summaries
- 5-class upstream drift detection:
  CLEAN | NON_CONFLICTING_DRIFT | CONFLICTING_DRIFT | READ_PRECONDITION_DRIFT | DELETED_UPSTREAM
- Safe 3-way rebase that recomputes deterministic digests & invalidates prior approvals
- Two-phase CAS commit:
  - Phase 1 (reversible/compensatable) with mid-commit fault injection triggering
    automatic reverse-order UndoRail so Phase 2 NEVER fires
  - Phase 2 (irreversible, idempotency-keyed)
- Post-commit 1-click UndoRail honestly reporting PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL
"""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
import uuid
from decimal import Decimal
from typing import Any

from .canonical import sha256_canonical
from .merkle import utc_now_iso

SYNTHETIC_SYSTEMS: tuple[str, ...] = ("crm", "billing", "support", "ops", "comms")

SYNTHETIC_TAGS: dict[str, bool] = {
    "synthetic_mock_only": True,
    "live_external_systems_contacted": False,
}

DRIFT_CLEAN = "CLEAN"
DRIFT_NON_CONFLICTING = "NON_CONFLICTING_DRIFT"
DRIFT_CONFLICTING = "CONFLICTING_DRIFT"
DRIFT_READ_PRECONDITION = "READ_PRECONDITION_DRIFT"
DRIFT_DELETED_UPSTREAM = "DELETED_UPSTREAM"


class SaaSBranchError(Exception):
    """Structured error raised by the ShadowBranch / UndoRail engine."""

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


_INITIAL_SAAS_RECORDS: list[tuple[str, str, dict[str, Any]]] = [
    (
        "crm",
        "acct_acme_001",
        {
            "name": "Acme Synthetic Corp",
            "tier": "enterprise",
            "arr_usd": "180000.00",
            "renewal_risk": "high",
            "credit_applied_usd": "0.00",
            "owner": "casey_csm",
        },
    ),
    (
        "crm",
        "acct_helios_002",
        {
            "name": "Helios Logistics Ltd",
            "tier": "growth",
            "arr_usd": "64000.00",
            "account_status": "active",
            "risk_flag": "dispute_open",
            "owner": "jordan_am",
        },
    ),
    (
        "crm",
        "acct_northwind_003",
        {
            "name": "Northwind Cloud Labs",
            "tier": "enterprise",
            "arr_usd": "120000.00",
            "renewal_risk": "low",
            "owner": "taylor_csm",
        },
    ),
    (
        "billing",
        "inv_8801",
        {
            "account_id": "acct_acme_001",
            "amount_usd": "15000.00",
            "balance_usd": "0.00",
            "status": "paid",
            "sla_policy_tier": "enterprise_99_95",
        },
    ),
    (
        "billing",
        "inv_8842",
        {
            "account_id": "acct_helios_002",
            "amount_usd": "1250.00",
            "hold_usd": "0.00",
            "status": "disputed",
            "dispute_reason": "unrecognized_overage",
        },
    ),
    (
        "support",
        "tkt_4012",
        {
            "account_id": "acct_acme_001",
            "subject": "API gateway elevated latency during peak window",
            "status": "escalated",
            "priority": "p1_breach",
            "sla_breach_minutes": 94,
            "assignee": "unassigned",
        },
    ),
    (
        "support",
        "tkt_4088",
        {
            "account_id": "acct_helios_002",
            "subject": "Invoice inv_8842 chargeback inquiry",
            "status": "open",
            "priority": "p2_billing",
            "owner": "billing_queue",
        },
    ),
    (
        "ops",
        "ops_guard_100",
        {
            "account_id": "acct_northwind_003",
            "mode": "nominal",
            "region": "us-west-synthetic",
        },
    ),
    (
        "comms",
        "msg_seed_001",
        {
            "account_id": "acct_northwind_003",
            "recipient": "ops-alerts@northwind-synthetic.example",
            "subject": "Monthly synthetic uptime digest",
            "status": "delivered",
            "irreversible": True,
        },
    ),
]


class SaaSBranchEngine:
    """SQLite-backed multi-SaaS CoW branch, drift, rebase, 2-phase commit, and UndoRail engine."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._lock = threading.RLock()
        self._conn = conn
        self._init_schema()
        self._seed_if_empty()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS saas_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS saas_records (
                system TEXT NOT NULL,
                record_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0,
                data_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (system, record_id)
            );
            CREATE TABLE IF NOT EXISTS saas_branches (
                branch_id TEXT PRIMARY KEY,
                scenario_id TEXT NOT NULL,
                status TEXT NOT NULL,
                base_epoch INTEGER NOT NULL,
                base_snapshots_json TEXT NOT NULL,
                read_set_json TEXT NOT NULL,
                fault_mode TEXT,
                commit_record_json TEXT,
                savepoints_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS saas_staged_ops (
                op_id TEXT PRIMARY KEY,
                branch_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                system TEXT NOT NULL,
                record_id TEXT NOT NULL,
                op_type TEXT NOT NULL,
                phase INTEGER NOT NULL,
                reversible INTEGER NOT NULL,
                patch_json TEXT NOT NULL,
                usd_delta TEXT NOT NULL,
                idempotency_key TEXT,
                description TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_saas_ops_branch ON saas_staged_ops(branch_id, seq);
            CREATE TABLE IF NOT EXISTS saas_idempotency (
                idempotency_key TEXT PRIMARY KEY,
                branch_id TEXT NOT NULL,
                system TEXT NOT NULL,
                record_id TEXT NOT NULL,
                executed_at TEXT NOT NULL,
                result_json TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def _seed_if_empty(self) -> None:
        row = self._conn.execute("SELECT COUNT(*) FROM saas_records").fetchone()
        if row and int(row[0]) > 0:
            return
        self.reset()

    def reset(self) -> dict[str, Any]:
        """Reset all 5 synthetic SaaS systems, branches, staged ops, and idempotency keys."""
        with self._lock:
            self._conn.executescript(
                """
                DELETE FROM saas_idempotency;
                DELETE FROM saas_staged_ops;
                DELETE FROM saas_branches;
                DELETE FROM saas_records;
                DELETE FROM saas_meta;
                """
            )
            now = utc_now_iso()
            self._conn.execute("INSERT INTO saas_meta (key, value) VALUES ('live_epoch', '1')")
            for system, record_id, data in _INITIAL_SAAS_RECORDS:
                self._conn.execute(
                    """
                    INSERT INTO saas_records (system, record_id, version, deleted, data_json, updated_at)
                    VALUES (?, ?, 1, 0, ?, ?)
                    """,
                    (system, record_id, json.dumps(data, sort_keys=True), now),
                )
            self._conn.commit()
            return {"live_epoch": 1, "record_count": len(_INITIAL_SAAS_RECORDS), **SYNTHETIC_TAGS}

    def _get_live_epoch(self) -> int:
        row = self._conn.execute("SELECT value FROM saas_meta WHERE key = 'live_epoch'").fetchone()
        return int(row[0]) if row else 1

    def _bump_live_epoch(self) -> int:
        new_epoch = self._get_live_epoch() + 1
        self._conn.execute(
            "INSERT OR REPLACE INTO saas_meta (key, value) VALUES ('live_epoch', ?)",
            (str(new_epoch),),
        )
        return new_epoch

    def get_live_record(self, system: str, record_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT system, record_id, version, deleted, data_json, updated_at "
                "FROM saas_records WHERE system = ? AND record_id = ?",
                (system, record_id),
            ).fetchone()
            if row is None:
                return None
            return {
                "system": row[0],
                "record_id": row[1],
                "version": int(row[2]),
                "deleted": bool(row[3]),
                "data": json.loads(row[4]),
                "updated_at": row[5],
            }

    def list_live_records_by_system(self, system: str) -> dict[str, dict[str, Any]]:
        """Return live non-deleted records for a single synthetic system."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT record_id, version, data_json, updated_at "
                "FROM saas_records WHERE system = ? AND deleted = 0 ORDER BY record_id",
                (system,),
            ).fetchall()
            return {
                r[0]: {
                    "version": int(r[1]),
                    "data": json.loads(r[2]),
                    "updated_at": r[3],
                }
                for r in rows
            }

    def snapshot_live_systems(self) -> dict[str, Any]:
        """Return full live state across all 5 synthetic SaaS systems."""
        with self._lock:
            systems: dict[str, dict[str, Any]] = {s: {} for s in SYNTHETIC_SYSTEMS}
            rows = self._conn.execute(
                "SELECT system, record_id, version, deleted, data_json, updated_at "
                "FROM saas_records ORDER BY system, record_id"
            ).fetchall()
            for r in rows:
                if bool(r[3]):
                    continue
                systems.setdefault(r[0], {})[r[1]] = {
                    "version": int(r[2]),
                    "data": json.loads(r[4]),
                    "updated_at": r[5],
                }
            return {
                "live_epoch": self._get_live_epoch(),
                "systems": systems,
                **SYNTHETIC_TAGS,
            }

    def _load_branch(self, branch_id: str) -> dict[str, Any]:
        row = self._conn.execute(
            """
            SELECT branch_id, scenario_id, status, base_epoch, base_snapshots_json,
                   read_set_json, fault_mode, commit_record_json, savepoints_json,
                   created_at, updated_at
            FROM saas_branches WHERE branch_id = ?
            """,
            (branch_id,),
        ).fetchone()
        if row is None:
            raise SaaSBranchError("ERR_BRANCH_NOT_FOUND", f"Branch '{branch_id}' not found.", status=404)
        return {
            "branch_id": row[0],
            "scenario_id": row[1],
            "status": row[2],
            "base_epoch": int(row[3]),
            "base_snapshots": json.loads(row[4]),
            "read_set": json.loads(row[5]),
            "fault_mode": row[6],
            "commit_record": json.loads(row[7]) if row[7] else None,
            "savepoints": json.loads(row[8]),
            "created_at": row[9],
            "updated_at": row[10],
        }

    def _save_branch(self, branch: dict[str, Any]) -> None:
        branch["updated_at"] = utc_now_iso()
        self._conn.execute(
            """
            INSERT OR REPLACE INTO saas_branches (
                branch_id, scenario_id, status, base_epoch, base_snapshots_json,
                read_set_json, fault_mode, commit_record_json, savepoints_json,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                branch["branch_id"],
                branch["scenario_id"],
                branch["status"],
                branch["base_epoch"],
                json.dumps(branch["base_snapshots"], sort_keys=True),
                json.dumps(branch["read_set"], sort_keys=True),
                branch["fault_mode"],
                json.dumps(branch["commit_record"], sort_keys=True)
                if branch["commit_record"] is not None
                else None,
                json.dumps(branch["savepoints"], sort_keys=True),
                branch["created_at"],
                branch["updated_at"],
            ),
        )
        self._conn.commit()

    def _load_ops(self, branch_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT op_id, branch_id, seq, system, record_id, op_type, phase,
                   reversible, patch_json, usd_delta, idempotency_key, description
            FROM saas_staged_ops
            WHERE branch_id = ?
            ORDER BY seq ASC
            """,
            (branch_id,),
        ).fetchall()
        return [
            {
                "op_id": r[0],
                "branch_id": r[1],
                "seq": int(r[2]),
                "system": r[3],
                "record_id": r[4],
                "op_type": r[5],
                "phase": int(r[6]),
                "reversible": bool(r[7]),
                "patch": json.loads(r[8]),
                "usd_delta": r[9],
                "idempotency_key": r[10],
                "description": r[11],
            }
            for r in rows
        ]

    def create_branch(self, scenario_id: str = "custom", *, branch_id: str | None = None) -> dict[str, Any]:
        """Create a new CoW shadow branch anchored at the current live epoch."""
        with self._lock:
            bid = branch_id or f"br_{uuid.uuid4().hex[:10]}"
            now = utc_now_iso()
            branch = {
                "branch_id": bid,
                "scenario_id": scenario_id,
                "status": "OPEN",
                "base_epoch": self._get_live_epoch(),
                "base_snapshots": {},
                "read_set": {},
                "fault_mode": None,
                "commit_record": None,
                "savepoints": {},
                "created_at": now,
                "updated_at": now,
            }
            self._save_branch(branch)
            return branch

    def branch_exists(self, branch_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM saas_branches WHERE branch_id = ?", (branch_id,)
            ).fetchone()
            return row is not None

    def list_branches(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT branch_id FROM saas_branches ORDER BY created_at DESC"
            ).fetchall()
            out = []
            for (bid,) in rows:
                b = self._load_branch(bid)
                ops = self._load_ops(bid)
                out.append(
                    {
                        "branch_id": b["branch_id"],
                        "scenario_id": b["scenario_id"],
                        "status": b["status"],
                        "base_epoch": b["base_epoch"],
                        "op_count": len(ops),
                        "has_irreversible": any(not o["reversible"] for o in ops),
                        "fault_mode": b["fault_mode"],
                        "created_at": b["created_at"],
                        "updated_at": b["updated_at"],
                    }
                )
            return out

    @staticmethod
    def _record_key(system: str, record_id: str) -> str:
        return f"{system}:{record_id}"

    def _capture_base_snapshot(self, branch: dict[str, Any], system: str, record_id: str) -> dict[str, Any] | None:
        key = self._record_key(system, record_id)
        if key not in branch["base_snapshots"]:
            live = self.get_live_record(system, record_id)
            branch["base_snapshots"][key] = (
                {
                    "exists": not live["deleted"],
                    "version": live["version"],
                    "deleted": live["deleted"],
                    "data": copy.deepcopy(live["data"]),
                }
                if live is not None
                else {"exists": False, "version": 0, "deleted": False, "data": {}}
            )
            self._save_branch(branch)
        return branch["base_snapshots"][key]

    def read_record(
        self,
        branch_id: str,
        system: str,
        record_id: str,
        *,
        precondition_fields: list[str] | None = None,
    ) -> dict[str, Any] | None:
        """Read-Your-Writes (RYW) lookup on *branch_id* while recording read preconditions."""
        with self._lock:
            branch = self._load_branch(branch_id)
            base = self._capture_base_snapshot(branch, system, record_id)
            key = self._record_key(system, record_id)

            # Record read precondition snapshot for drift detection
            if key not in branch["read_set"]:
                watched: dict[str, Any] = {}
                base_data = base["data"] if base and base["exists"] else {}
                if precondition_fields:
                    for field_name in precondition_fields:
                        if field_name in base_data:
                            watched[field_name] = copy.deepcopy(base_data[field_name])
                else:
                    watched = copy.deepcopy(base_data)
                branch["read_set"][key] = {
                    "version": base["version"] if base else 0,
                    "exists": bool(base["exists"]) if base else False,
                    "fields": watched,
                }
                self._save_branch(branch)

            # Overlay staged writes for Read-Your-Writes
            current_exists = bool(base["exists"]) if base else False
            current_data = copy.deepcopy(base["data"]) if (base and base["exists"]) else {}
            for op in self._load_ops(branch_id):
                if op["system"] == system and op["record_id"] == record_id:
                    if op["op_type"] == "create":
                        current_exists = True
                        current_data = copy.deepcopy(op["patch"])
                    elif op["op_type"] == "update":
                        current_exists = True
                        current_data.update(copy.deepcopy(op["patch"]))
                    elif op["op_type"] == "delete":
                        current_exists = False
                        current_data = {}

            if not current_exists:
                return None
            return {
                "system": system,
                "record_id": record_id,
                "data": current_data,
                "source": "shadow_branch_ryw",
            }

    def stage_write(
        self,
        branch_id: str,
        system: str,
        record_id: str,
        op_type: str,
        patch: dict[str, Any],
        *,
        reversible: bool = True,
        usd_delta: Decimal | str = Decimal("0.00"),
        idempotency_key: str | None = None,
        description: str = "",
    ) -> dict[str, Any]:
        """Stage a CoW SaaS operation on *branch_id* without mutating live records."""
        with self._lock:
            if system not in SYNTHETIC_SYSTEMS:
                raise SaaSBranchError("ERR_UNKNOWN_SYSTEM", f"Unknown SaaS system '{system}'.", status=400)
            if op_type not in ("create", "update", "delete"):
                raise SaaSBranchError("ERR_INVALID_OP", f"Invalid op_type '{op_type}'.", status=400)

            branch = self._load_branch(branch_id)
            if branch["status"] not in ("OPEN", "REBASED"):
                raise SaaSBranchError(
                    "ERR_BRANCH_NOT_MUTABLE",
                    f"Branch '{branch_id}' has status '{branch['status']}' and cannot accept new writes.",
                    status=409,
                )

            self._capture_base_snapshot(branch, system, record_id)
            existing_ops = self._load_ops(branch_id)
            seq = len(existing_ops) + 1
            phase = 1 if reversible else 2
            idem = idempotency_key or (f"idem_{branch_id}_{system}_{record_id}_{seq}" if phase == 2 else None)
            usd_dec = Decimal(str(usd_delta))
            op_id = f"op_{uuid.uuid4().hex[:10]}"

            self._conn.execute(
                """
                INSERT INTO saas_staged_ops (
                    op_id, branch_id, seq, system, record_id, op_type, phase,
                    reversible, patch_json, usd_delta, idempotency_key, description
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    op_id,
                    branch_id,
                    seq,
                    system,
                    record_id,
                    op_type,
                    phase,
                    1 if reversible else 0,
                    json.dumps(patch, sort_keys=True),
                    f"{usd_dec:.2f}",
                    idem,
                    description or f"{op_type} {system}.{record_id}",
                ),
            )
            self._conn.commit()
            return {
                "op_id": op_id,
                "seq": seq,
                "system": system,
                "record_id": record_id,
                "op_type": op_type,
                "phase": phase,
                "reversible": reversible,
                "patch": patch,
                "usd_delta": f"{usd_dec:.2f}",
                "idempotency_key": idem,
                "description": description,
            }

    def create_savepoint(self, branch_id: str, name: str) -> dict[str, Any]:
        """Capture a named savepoint over the branch's currently staged operations."""
        with self._lock:
            branch = self._load_branch(branch_id)
            ops = self._load_ops(branch_id)
            branch["savepoints"][name] = {
                "op_count": len(ops),
                "created_at": utc_now_iso(),
            }
            self._save_branch(branch)
            return {"branch_id": branch_id, "savepoint": name, "op_count": len(ops)}

    def rollback_to_savepoint(self, branch_id: str, name: str) -> dict[str, Any]:
        """Discard all staged operations added after savepoint *name*."""
        with self._lock:
            branch = self._load_branch(branch_id)
            sp = branch["savepoints"].get(name)
            if sp is None:
                raise SaaSBranchError(
                    "ERR_SAVEPOINT_NOT_FOUND",
                    f"Savepoint '{name}' not found on branch '{branch_id}'.",
                    status=404,
                )
            keep_seq = int(sp["op_count"])
            cur = self._conn.execute(
                "DELETE FROM saas_staged_ops WHERE branch_id = ? AND seq > ?",
                (branch_id, keep_seq),
            )
            self._conn.commit()
            return {
                "branch_id": branch_id,
                "savepoint": name,
                "discarded_ops": int(cur.rowcount),
                "remaining_ops": keep_seq,
            }

    def stage_scenario(
        self,
        scenario_id: str = "sla_renewal_rescue",
        *,
        include_irreversible: bool = True,
    ) -> dict[str, Any]:
        """Stage one of the 2 built-in sterile synthetic multi-SaaS scenarios."""
        with self._lock:
            if scenario_id not in ("sla_renewal_rescue", "chargeback_freeze_hold"):
                raise SaaSBranchError(
                    "ERR_UNKNOWN_SCENARIO",
                    f"Unsupported scenario '{scenario_id}'. Choose 'sla_renewal_rescue' or 'chargeback_freeze_hold'.",
                    status=400,
                )

            branch = self.create_branch(scenario_id=scenario_id)
            bid = branch["branch_id"]

            if scenario_id == "sla_renewal_rescue":
                # Read preconditions (invoice policy & account tier)
                self.read_record(
                    bid,
                    "billing",
                    "inv_8801",
                    precondition_fields=["sla_policy_tier", "status"],
                )
                self.read_record(
                    bid,
                    "crm",
                    "acct_acme_001",
                    precondition_fields=["tier"],
                )
                self.read_record(
                    bid,
                    "support",
                    "tkt_4012",
                    precondition_fields=["sla_breach_minutes"],
                )

                # Phase 1: reversible/compensatable SaaS writes
                self.stage_write(
                    bid,
                    "support",
                    "tkt_4012",
                    "update",
                    {"status": "remediated", "priority": "p1_resolved", "assignee": "operator_alex"},
                    reversible=True,
                    usd_delta=Decimal("0.00"),
                    description="Resolve SLA breach ticket tkt_4012",
                )
                self.stage_write(
                    bid,
                    "billing",
                    f"cred_{bid[-6:]}",
                    "create",
                    {
                        "account_id": "acct_acme_001",
                        "amount_usd": "-450.00",
                        "status": "issued_credit",
                        "reason": "94m API SLA credit",
                    },
                    reversible=True,
                    usd_delta=Decimal("-450.00"),
                    description="Issue $450.00 SLA credit memo for Acme Synthetic Corp",
                )
                self.stage_write(
                    bid,
                    "crm",
                    "acct_acme_001",
                    "update",
                    {"renewal_risk": "stabilized", "credit_applied_usd": "450.00"},
                    reversible=True,
                    usd_delta=Decimal("0.00"),
                    description="Update CRM renewal risk after SLA credit",
                )
                self.stage_write(
                    bid,
                    "ops",
                    f"ops_pm_{bid[-6:]}",
                    "create",
                    {
                        "account_id": "acct_acme_001",
                        "task": "publish_synthetic_postmortem",
                        "status": "scheduled",
                        "owner": "sre_bot",
                    },
                    reversible=True,
                    usd_delta=Decimal("0.00"),
                    description="Schedule engineering postmortem task",
                )

                # Phase 2: irreversible outbound customer notice
                if include_irreversible:
                    self.stage_write(
                        bid,
                        "comms",
                        f"msg_sla_{bid[-6:]}",
                        "create",
                        {
                            "account_id": "acct_acme_001",
                            "recipient": "billing-ops@acme-synthetic.example",
                            "subject": "SLA Credit Applied ($450.00) for Incident tkt_4012",
                            "status": "sent",
                            "irreversible": True,
                        },
                        reversible=False,
                        usd_delta=Decimal("0.00"),
                        idempotency_key=f"idem_sla_notice_{bid}",
                        description="Send external SLA credit email to Acme Synthetic Corp (irreversible)",
                    )

            else:  # chargeback_freeze_hold
                self.read_record(
                    bid,
                    "crm",
                    "acct_helios_002",
                    precondition_fields=["tier", "account_status"],
                )
                self.read_record(
                    bid,
                    "billing",
                    "inv_8842",
                    precondition_fields=["amount_usd", "dispute_reason"],
                )

                self.stage_write(
                    bid,
                    "billing",
                    "inv_8842",
                    "update",
                    {"status": "hold_pending_evidence", "hold_usd": "1250.00"},
                    reversible=True,
                    usd_delta=Decimal("-1250.00"),
                    description="Place $1,250.00 chargeback hold on inv_8842",
                )
                self.stage_write(
                    bid,
                    "ops",
                    f"ops_hold_{bid[-6:]}",
                    "create",
                    {
                        "account_id": "acct_helios_002",
                        "mode": "rate_limited",
                        "reason": "chargeback_review",
                    },
                    reversible=True,
                    usd_delta=Decimal("0.00"),
                    description="Apply temporary API rate-limit guard for Helios Logistics Ltd",
                )
                self.stage_write(
                    bid,
                    "support",
                    "tkt_4088",
                    "update",
                    {"status": "evidence_collecting", "owner": "risk_desk"},
                    reversible=True,
                    usd_delta=Decimal("0.00"),
                    description="Assign chargeback ticket tkt_4088 to risk_desk",
                )

                if include_irreversible:
                    self.stage_write(
                        bid,
                        "comms",
                        f"msg_disp_{bid[-6:]}",
                        "create",
                        {
                            "account_id": "acct_helios_002",
                            "recipient": "finance@helios-synthetic.example",
                            "subject": "Temporary Chargeback Hold Notice ($1,250.00) on inv_8842",
                            "status": "sent",
                            "irreversible": True,
                        },
                        reversible=False,
                        usd_delta=Decimal("0.00"),
                        idempotency_key=f"idem_chargeback_notice_{bid}",
                        description="Send external chargeback freeze notice to Helios Logistics Ltd (irreversible)",
                    )

            return self.preview(bid)

    def detect_drift(self, branch_id: str) -> dict[str, Any]:
        """Classify upstream live mutations into 5 strict drift classes."""
        with self._lock:
            branch = self._load_branch(branch_id)
            ops = self._load_ops(branch_id)
            base_snapshots = branch["base_snapshots"]
            read_set = branch["read_set"]
            live_epoch = self._get_live_epoch()

            deleted_conflicts: list[dict[str, Any]] = []
            field_conflicts: list[dict[str, Any]] = []
            precondition_drifts: list[dict[str, Any]] = []
            non_conflicting_changes: list[dict[str, Any]] = []

            # 1 & 2. Check written records for DELETED_UPSTREAM and CONFLICTING_DRIFT
            for op in ops:
                key = self._record_key(op["system"], op["record_id"])
                base = base_snapshots.get(key) or {"exists": False, "version": 0, "deleted": False, "data": {}}
                live = self.get_live_record(op["system"], op["record_id"])

                if op["op_type"] in ("update", "delete") and base["exists"]:
                    if live is None or live["deleted"]:
                        deleted_conflicts.append(
                            {
                                "system": op["system"],
                                "record_id": op["record_id"],
                                "reason": "Target record deleted upstream after branch snapshot.",
                            }
                        )
                        continue

                if live is not None and live["version"] != base["version"]:
                    if op["op_type"] == "create" and not live["deleted"]:
                        field_conflicts.append(
                            {
                                "system": op["system"],
                                "record_id": op["record_id"],
                                "fields": sorted(op["patch"].keys()),
                                "reason": "Record created upstream with same ID.",
                            }
                        )
                    elif op["op_type"] == "update":
                        base_data = base["data"]
                        live_data = live["data"]
                        overlapping: list[str] = []
                        disjoint: list[str] = []
                        all_changed = [
                            k
                            for k in set(base_data.keys()) | set(live_data.keys())
                            if base_data.get(k) != live_data.get(k)
                        ]
                        for field_name in all_changed:
                            if field_name in op["patch"]:
                                overlapping.append(field_name)
                            else:
                                disjoint.append(field_name)
                        if overlapping:
                            field_conflicts.append(
                                {
                                    "system": op["system"],
                                    "record_id": op["record_id"],
                                    "fields": sorted(overlapping),
                                    "reason": "Overlapping fields mutated upstream.",
                                }
                            )
                        elif disjoint:
                            non_conflicting_changes.append(
                                {
                                    "system": op["system"],
                                    "record_id": op["record_id"],
                                    "fields": sorted(disjoint),
                                    "reason": "Disjoint fields updated upstream.",
                                }
                            )

            # 3. Check read preconditions for READ_PRECONDITION_DRIFT
            for key, read_info in read_set.items():
                system, record_id = key.split(":", 1)
                live = self.get_live_record(system, record_id)
                watched_fields = read_info.get("fields", {})
                if read_info.get("exists") and (live is None or live["deleted"]):
                    precondition_drifts.append(
                        {
                            "system": system,
                            "record_id": record_id,
                            "changed_fields": sorted(watched_fields.keys()),
                            "reason": "Read precondition record removed upstream.",
                        }
                    )
                    continue
                if live is not None:
                    changed = [
                        f
                        for f, expected_val in watched_fields.items()
                        if live["data"].get(f) != expected_val
                    ]
                    if changed:
                        precondition_drifts.append(
                            {
                                "system": system,
                                "record_id": record_id,
                                "changed_fields": sorted(changed),
                                "reason": "Read precondition fields changed upstream.",
                            }
                        )

            # Determine highest-severity drift class
            if deleted_conflicts:
                drift_class = DRIFT_DELETED_UPSTREAM
                safe_to_commit = False
                rebase_required = True
            elif field_conflicts:
                drift_class = DRIFT_CONFLICTING
                safe_to_commit = False
                rebase_required = True
            elif precondition_drifts:
                drift_class = DRIFT_READ_PRECONDITION
                safe_to_commit = False
                rebase_required = True
            elif non_conflicting_changes or live_epoch > branch["base_epoch"]:
                drift_class = DRIFT_NON_CONFLICTING
                safe_to_commit = True
                rebase_required = False
            else:
                drift_class = DRIFT_CLEAN
                safe_to_commit = True
                rebase_required = False

            return {
                "branch_id": branch_id,
                "drift_class": drift_class,
                "safe_to_commit": safe_to_commit,
                "rebase_required": rebase_required,
                "branch_base_epoch": branch["base_epoch"],
                "live_epoch": live_epoch,
                "deleted_conflicts": deleted_conflicts,
                "field_conflicts": field_conflicts,
                "precondition_drifts": precondition_drifts,
                "non_conflicting_changes": non_conflicting_changes,
            }

    def inject_drift(self, branch_id: str, kind: str = "non_conflicting") -> dict[str, Any]:
        """Inject synthetic upstream drift into live SaaS state to test rebase & CAS safety."""
        with self._lock:
            branch = self._load_branch(branch_id)
            ops = self._load_ops(branch_id)
            now = utc_now_iso()
            valid_kinds = ("non_conflicting", "conflicting", "read_precondition", "deleted_upstream")
            if kind not in valid_kinds:
                raise SaaSBranchError(
                    "ERR_INVALID_DRIFT_KIND",
                    f"Drift kind '{kind}' must be one of {valid_kinds}.",
                    status=400,
                )

            mutation_desc = ""
            if kind == "non_conflicting":
                # Update an unrelated account record so live epoch advances without conflict
                rec = self.get_live_record("crm", "acct_northwind_003")
                data = copy.deepcopy(rec["data"]) if rec else {"name": "Northwind Cloud Labs"}
                data["last_health_check"] = now
                new_ver = (rec["version"] if rec else 0) + 1
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO saas_records (system, record_id, version, deleted, data_json, updated_at)
                    VALUES ('crm', 'acct_northwind_003', ?, 0, ?, ?)
                    """,
                    (new_ver, json.dumps(data, sort_keys=True), now),
                )
                mutation_desc = "Updated unrelated crm.acct_northwind_003.last_health_check"

            elif kind == "conflicting":
                target_op = next((o for o in ops if o["op_type"] == "update"), None)
                if target_op is None:
                    raise SaaSBranchError(
                        "ERR_NO_UPDATE_TARGET",
                        "Branch has no staged update op to inject conflicting drift against.",
                        status=400,
                    )
                rec = self.get_live_record(target_op["system"], target_op["record_id"])
                assert rec is not None
                data = copy.deepcopy(rec["data"])
                conflict_field = sorted(target_op["patch"].keys())[0]
                data[conflict_field] = f"upstream_override_{uuid.uuid4().hex[:6]}"
                self._conn.execute(
                    """
                    UPDATE saas_records SET version = version + 1, data_json = ?, updated_at = ?
                    WHERE system = ? AND record_id = ?
                    """,
                    (json.dumps(data, sort_keys=True), now, target_op["system"], target_op["record_id"]),
                )
                mutation_desc = (
                    f"Mutated overlapping field {target_op['system']}.{target_op['record_id']}.{conflict_field}"
                )

            elif kind == "read_precondition":
                if not branch["read_set"]:
                    raise SaaSBranchError(
                        "ERR_NO_READ_PRECONDITION",
                        "Branch has no recorded read preconditions.",
                        status=400,
                    )
                first_key = sorted(branch["read_set"].keys())[0]
                system, record_id = first_key.split(":", 1)
                watched = branch["read_set"][first_key]["fields"]
                field_name = sorted(watched.keys())[0] if watched else "status"
                rec = self.get_live_record(system, record_id)
                assert rec is not None
                data = copy.deepcopy(rec["data"])
                data[field_name] = f"upstream_precondition_changed_{uuid.uuid4().hex[:6]}"
                self._conn.execute(
                    """
                    UPDATE saas_records SET version = version + 1, data_json = ?, updated_at = ?
                    WHERE system = ? AND record_id = ?
                    """,
                    (json.dumps(data, sort_keys=True), now, system, record_id),
                )
                mutation_desc = f"Changed read precondition {system}.{record_id}.{field_name}"

            elif kind == "deleted_upstream":
                target_op = next((o for o in ops if o["op_type"] in ("update", "delete")), None)
                if target_op is None:
                    raise SaaSBranchError(
                        "ERR_NO_UPDATE_TARGET",
                        "Branch has no staged update/delete op to mark deleted upstream.",
                        status=400,
                    )
                self._conn.execute(
                    """
                    UPDATE saas_records SET version = version + 1, deleted = 1, updated_at = ?
                    WHERE system = ? AND record_id = ?
                    """,
                    (now, target_op["system"], target_op["record_id"]),
                )
                mutation_desc = f"Deleted upstream record {target_op['system']}.{target_op['record_id']}"

            new_epoch = self._bump_live_epoch()
            self._conn.commit()
            drift = self.detect_drift(branch_id)
            return {
                "branch_id": branch_id,
                "injected_kind": kind,
                "mutation": mutation_desc,
                "live_epoch": new_epoch,
                "drift": drift,
                **SYNTHETIC_TAGS,
            }

    def rebase_branch(self, branch_id: str) -> dict[str, Any]:
        """Safe 3-way rebase advancing branch base snapshots to live HEAD."""
        with self._lock:
            branch = self._load_branch(branch_id)
            if branch["status"] not in ("OPEN", "REBASED"):
                raise SaaSBranchError(
                    "ERR_BRANCH_NOT_MUTABLE",
                    f"Cannot rebase branch '{branch_id}' with status '{branch['status']}'.",
                    status=409,
                )

            before_drift = self.detect_drift(branch_id)
            if before_drift["drift_class"] == DRIFT_DELETED_UPSTREAM:
                raise SaaSBranchError(
                    "ERR_REBASE_DELETED_UPSTREAM",
                    "Cannot auto-rebase onto a record deleted upstream; manual recreation required.",
                    status=409,
                    details={"drift": before_drift},
                )

            # Refresh base_snapshots and read_set to current live versions (3-way rebase)
            new_base_snapshots: dict[str, Any] = {}
            for key in sorted(branch["base_snapshots"].keys()):
                system, record_id = key.split(":", 1)
                live = self.get_live_record(system, record_id)
                new_base_snapshots[key] = (
                    {
                        "exists": not live["deleted"],
                        "version": live["version"],
                        "deleted": live["deleted"],
                        "data": copy.deepcopy(live["data"]),
                    }
                    if live is not None
                    else {"exists": False, "version": 0, "deleted": False, "data": {}}
                )

            new_read_set: dict[str, Any] = {}
            for key, old_read in sorted(branch["read_set"].items()):
                system, record_id = key.split(":", 1)
                live = self.get_live_record(system, record_id)
                watched_names = list(old_read.get("fields", {}).keys())
                refreshed_fields = {
                    f: copy.deepcopy(live["data"].get(f))
                    for f in watched_names
                    if live is not None and not live["deleted"] and f in live["data"]
                }
                new_read_set[key] = {
                    "version": live["version"] if live else 0,
                    "exists": bool(live and not live["deleted"]),
                    "fields": refreshed_fields,
                }

            branch["base_epoch"] = self._get_live_epoch()
            branch["base_snapshots"] = new_base_snapshots
            branch["read_set"] = new_read_set
            branch["status"] = "REBASED"
            self._save_branch(branch)

            after_drift = self.detect_drift(branch_id)
            return {
                "branch_id": branch_id,
                "previous_drift_class": before_drift["drift_class"],
                "new_drift_class": after_drift["drift_class"],
                "rebased_to_epoch": branch["base_epoch"],
                "prior_approvals_invalidated": True,
                **SYNTHETIC_TAGS,
            }

    def inject_fault(self, branch_id: str, kind: str = "phase1_outage") -> dict[str, Any]:
        """Arm a deterministic mid-commit fault for verifying automatic UndoRail rollback."""
        with self._lock:
            valid_faults = ("phase1_outage", "none")
            if kind not in valid_faults:
                raise SaaSBranchError(
                    "ERR_INVALID_FAULT_KIND",
                    f"Fault kind '{kind}' must be one of {valid_faults}.",
                    status=400,
                )
            branch = self._load_branch(branch_id)
            branch["fault_mode"] = None if kind == "none" else kind
            self._save_branch(branch)
            return {
                "branch_id": branch_id,
                "fault_mode": branch["fault_mode"],
                **SYNTHETIC_TAGS,
            }

    def preview(self, branch_id: str) -> dict[str, Any]:
        """Return CoW SaaS diff, USD financial summary, drift status, and deterministic digests."""
        with self._lock:
            branch = self._load_branch(branch_id)
            ops = self._load_ops(branch_id)
            drift = self.detect_drift(branch_id)

            net_usd = Decimal("0.00")
            gross_exposure_usd = Decimal("0.00")
            phase1_ops: list[dict[str, Any]] = []
            phase2_ops: list[dict[str, Any]] = []
            diffs: list[dict[str, Any]] = []

            for op in ops:
                delta = Decimal(op["usd_delta"])
                net_usd += delta
                gross_exposure_usd += abs(delta)
                key = self._record_key(op["system"], op["record_id"])
                base = branch["base_snapshots"].get(key) or {"exists": False, "data": {}}
                before_data = base["data"] if base["exists"] else None
                if op["op_type"] == "create":
                    after_data = copy.deepcopy(op["patch"])
                elif op["op_type"] == "update":
                    after_data = copy.deepcopy(before_data or {})
                    after_data.update(copy.deepcopy(op["patch"]))
                else:
                    after_data = None

                entry = {
                    "op_id": op["op_id"],
                    "seq": op["seq"],
                    "system": op["system"],
                    "record_id": op["record_id"],
                    "op_type": op["op_type"],
                    "phase": op["phase"],
                    "reversible": op["reversible"],
                    "usd_delta": op["usd_delta"],
                    "idempotency_key": op["idempotency_key"],
                    "description": op["description"],
                    "before": before_data,
                    "after": after_data,
                }
                diffs.append(entry)
                if op["phase"] == 1:
                    phase1_ops.append(entry)
                else:
                    phase2_ops.append(entry)

            base_versions = {
                k: v["version"] for k, v in sorted(branch["base_snapshots"].items())
            }
            plan_payload = {
                "branch_id": branch_id,
                "scenario_id": branch["scenario_id"],
                "base_epoch": branch["base_epoch"],
                "base_versions": base_versions,
                "ops": [
                    {
                        "seq": o["seq"],
                        "system": o["system"],
                        "record_id": o["record_id"],
                        "op_type": o["op_type"],
                        "phase": o["phase"],
                        "reversible": o["reversible"],
                        "patch": o["patch"],
                        "usd_delta": o["usd_delta"],
                        "idempotency_key": o["idempotency_key"],
                    }
                    for o in ops
                ],
            }
            plan_digest = sha256_canonical(plan_payload)
            preview_payload = {
                "branch_id": branch_id,
                "plan_digest": plan_digest,
                "net_usd_delta": f"{net_usd:.2f}",
                "gross_usd_exposure": f"{gross_exposure_usd:.2f}",
                "drift_class": drift["drift_class"],
                "diffs": diffs,
            }
            preview_sha256 = sha256_canonical(preview_payload)

            return {
                "branch_id": branch_id,
                "scenario_id": branch["scenario_id"],
                "status": branch["status"],
                "base_epoch": branch["base_epoch"],
                "base_versions": base_versions,
                "fault_mode": branch["fault_mode"],
                "phase1_count": len(phase1_ops),
                "phase2_count": len(phase2_ops),
                "has_irreversible": len(phase2_ops) > 0,
                "requires_human_approval": len(phase2_ops) > 0 or gross_exposure_usd >= Decimal("1000.00"),
                "usd_summary": {
                    "net_delta_usd": f"{net_usd:.2f}",
                    "gross_exposure_usd": f"{gross_exposure_usd:.2f}",
                },
                "drift": drift,
                "diffs": diffs,
                "plan_digest": plan_digest,
                "preview_sha256": preview_sha256,
                **SYNTHETIC_TAGS,
            }

    def _compensate_phase1_records(self, applied_phase1: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Reverse-order UndoRail compensation for applied Phase-1 records."""
        reverted: list[dict[str, Any]] = []
        now = utc_now_iso()
        for entry in reversed(applied_phase1):
            system = entry["system"]
            record_id = entry["record_id"]
            pre = entry["pre_image"]
            if pre is None:
                # Was newly created -> delete cleanly
                self._conn.execute(
                    "DELETE FROM saas_records WHERE system = ? AND record_id = ?",
                    (system, record_id),
                )
            else:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO saas_records
                        (system, record_id, version, deleted, data_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        system,
                        record_id,
                        int(pre["version"]),
                        1 if pre["deleted"] else 0,
                        json.dumps(pre["data"], sort_keys=True),
                        now,
                    ),
                )
            reverted.append(
                {
                    "system": system,
                    "record_id": record_id,
                    "op_type": entry["op_type"],
                    "compensated_to_version": pre["version"] if pre else 0,
                }
            )
        self._bump_live_epoch()
        self._conn.commit()
        return reverted

    def commit_phase1(self, branch_id: str) -> dict[str, Any]:
        """Run CAS drift check + Phase-1 reversible SaaS writes with auto-undo on mid-commit fault."""
        with self._lock:
            branch = self._load_branch(branch_id)
            if branch["status"] not in ("OPEN", "REBASED"):
                raise SaaSBranchError(
                    "ERR_BRANCH_ALREADY_FINALIZED",
                    f"Branch '{branch_id}' has status '{branch['status']}' and cannot commit again.",
                    status=409,
                )

            drift = self.detect_drift(branch_id)
            if not drift["safe_to_commit"]:
                raise SaaSBranchError(
                    "ERR_DRIFT_CONFLICT",
                    f"Commit aborted by CAS guard due to upstream {drift['drift_class']}.",
                    status=409,
                    details={"drift": drift},
                )

            ops = self._load_ops(branch_id)
            phase1_ops = [o for o in ops if o["phase"] == 1]
            applied_phase1: list[dict[str, Any]] = []
            fault_mode = branch.get("fault_mode")
            now = utc_now_iso()

            try:
                for idx, op in enumerate(phase1_ops):
                    # Fault injection halfway through Phase 1 (after >= 1 op applied)
                    if fault_mode == "phase1_outage" and idx >= max(1, len(phase1_ops) // 2):
                        raise RuntimeError(
                            f"Injected Phase-1 upstream outage during {op['system']}.{op['record_id']}"
                        )

                    live = self.get_live_record(op["system"], op["record_id"])
                    pre_image = copy.deepcopy(live) if live is not None else None

                    if op["op_type"] == "create":
                        new_ver = (live["version"] if live else 0) + 1
                        self._conn.execute(
                            """
                            INSERT OR REPLACE INTO saas_records
                                (system, record_id, version, deleted, data_json, updated_at)
                            VALUES (?, ?, ?, 0, ?, ?)
                            """,
                            (
                                op["system"],
                                op["record_id"],
                                new_ver,
                                json.dumps(op["patch"], sort_keys=True),
                                now,
                            ),
                        )
                    elif op["op_type"] == "update":
                        if live is None or live["deleted"]:
                            raise RuntimeError(
                                f"Target {op['system']}.{op['record_id']} missing during CAS Phase 1"
                            )
                        merged = copy.deepcopy(live["data"])
                        merged.update(copy.deepcopy(op["patch"]))
                        self._conn.execute(
                            """
                            UPDATE saas_records
                            SET version = version + 1, data_json = ?, updated_at = ?
                            WHERE system = ? AND record_id = ?
                            """,
                            (json.dumps(merged, sort_keys=True), now, op["system"], op["record_id"]),
                        )
                    elif op["op_type"] == "delete":
                        if live is not None and not live["deleted"]:
                            self._conn.execute(
                                """
                                UPDATE saas_records
                                SET version = version + 1, deleted = 1, updated_at = ?
                                WHERE system = ? AND record_id = ?
                                """,
                                (now, op["system"], op["record_id"]),
                            )

                    applied_phase1.append(
                        {
                            "op_id": op["op_id"],
                            "system": op["system"],
                            "record_id": op["record_id"],
                            "op_type": op["op_type"],
                            "usd_delta": op["usd_delta"],
                            "description": op["description"],
                            "pre_image": pre_image,
                        }
                    )

                self._bump_live_epoch()
                self._conn.commit()
            except Exception as exc:
                reverted = self._compensate_phase1_records(applied_phase1)
                branch["status"] = "ROLLED_BACK_ON_FAULT"
                branch["fault_mode"] = None
                branch["commit_record"] = {
                    "rolled_back_on_fault": True,
                    "fault_reason": str(exc),
                    "auto_reverted_phase1": reverted,
                    "phase2_executed": [],
                    "phase2_fired": False,
                }
                self._save_branch(branch)
                return {
                    "branch_id": branch_id,
                    "ok": False,
                    "status": "ROLLED_BACK_ON_FAULT",
                    "fault_reason": str(exc),
                    "auto_undo_triggered": True,
                    "reverted_phase1": reverted,
                    "phase2_fired": False,
                    "phase2_executed": [],
                    **SYNTHETIC_TAGS,
                }

            return {
                "branch_id": branch_id,
                "ok": True,
                "applied_phase1": applied_phase1,
                **SYNTHETIC_TAGS,
            }

    def abort_after_phase1(self, branch_id: str, applied_phase1: list[dict[str, Any]], reason: str) -> dict[str, Any]:
        """Compensate already-applied Phase 1 SaaS writes if a downstream commit step fails."""
        with self._lock:
            reverted = self._compensate_phase1_records(applied_phase1)
            branch = self._load_branch(branch_id)
            branch["status"] = "ROLLED_BACK_ON_FAULT"
            branch["commit_record"] = {
                "rolled_back_on_fault": True,
                "fault_reason": reason,
                "auto_reverted_phase1": reverted,
                "phase2_executed": [],
                "phase2_fired": False,
            }
            self._save_branch(branch)
            return {
                "branch_id": branch_id,
                "status": "ROLLED_BACK_ON_FAULT",
                "auto_undo_triggered": True,
                "reverted_phase1": reverted,
                "phase2_fired": False,
                **SYNTHETIC_TAGS,
            }

    def commit_phase2(self, branch_id: str, applied_phase1: list[dict[str, Any]]) -> dict[str, Any]:
        """Execute Phase-2 irreversible idempotency-keyed actions and finalize the branch."""
        with self._lock:
            branch = self._load_branch(branch_id)
            ops = self._load_ops(branch_id)
            phase2_ops = [o for o in ops if o["phase"] == 2]
            executed_phase2: list[dict[str, Any]] = []
            now = utc_now_iso()

            for op in phase2_ops:
                idem = op["idempotency_key"] or f"idem_{branch_id}_{op['op_id']}"
                existing = self._conn.execute(
                    "SELECT result_json FROM saas_idempotency WHERE idempotency_key = ?",
                    (idem,),
                ).fetchone()
                if existing is not None:
                    res = json.loads(existing[0])
                    res["idempotent_replay"] = True
                    executed_phase2.append(res)
                    continue

                live = self.get_live_record(op["system"], op["record_id"])
                new_ver = (live["version"] if live else 0) + 1
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO saas_records
                        (system, record_id, version, deleted, data_json, updated_at)
                    VALUES (?, ?, ?, 0, ?, ?)
                    """,
                    (
                        op["system"],
                        op["record_id"],
                        new_ver,
                        json.dumps(op["patch"], sort_keys=True),
                        now,
                    ),
                )
                result = {
                    "op_id": op["op_id"],
                    "system": op["system"],
                    "record_id": op["record_id"],
                    "op_type": op["op_type"],
                    "idempotency_key": idem,
                    "irreversible": True,
                    "description": op["description"],
                    "executed_at": now,
                    "idempotent_replay": False,
                }
                self._conn.execute(
                    """
                    INSERT INTO saas_idempotency (idempotency_key, branch_id, system, record_id, executed_at, result_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (idem, branch_id, op["system"], op["record_id"], now, json.dumps(result, sort_keys=True)),
                )
                executed_phase2.append(result)

            if phase2_ops:
                self._bump_live_epoch()
            self._conn.commit()

            branch["status"] = "COMMITTED"
            branch["commit_record"] = {
                "committed_at": now,
                "applied_phase1": applied_phase1,
                "executed_phase2": executed_phase2,
                "phase2_fired": len(executed_phase2) > 0,
                "undone": False,
            }
            self._save_branch(branch)
            return {
                "branch_id": branch_id,
                "status": "COMMITTED",
                "phase1_committed_count": len(applied_phase1),
                "phase2_committed_count": len(executed_phase2),
                "phase2_fired": len(executed_phase2) > 0,
                "phase2_executed": executed_phase2,
                **SYNTHETIC_TAGS,
            }

    def undo_branch(self, branch_id: str) -> dict[str, Any]:
        """Post-commit 1-click UndoRail honestly reporting any irreversible Phase-2 residuals."""
        with self._lock:
            branch = self._load_branch(branch_id)
            if branch["status"] != "COMMITTED":
                raise SaaSBranchError(
                    "ERR_BRANCH_NOT_COMMITTED",
                    f"Branch '{branch_id}' has status '{branch['status']}'; only COMMITTED branches can be undone.",
                    status=409,
                )

            rec = branch.get("commit_record") or {}
            if rec.get("undone"):
                raise SaaSBranchError(
                    "ERR_ALREADY_UNDONE",
                    f"Branch '{branch_id}' has already been undone.",
                    status=409,
                )

            applied_phase1 = rec.get("applied_phase1", [])
            executed_phase2 = rec.get("executed_phase2", [])

            reverted_ops = self._compensate_phase1_records(applied_phase1) if applied_phase1 else []

            irreversible_residuals = [
                {
                    "system": p2["system"],
                    "record_id": p2["record_id"],
                    "idempotency_key": p2["idempotency_key"],
                    "description": p2["description"],
                    "reason": "External communication already dispatched; cannot be recalled.",
                    "recommended_compensation": (
                        f"Send a human-approved follow-up correction notice referencing {p2['record_id']}."
                    ),
                }
                for p2 in executed_phase2
            ]

            undo_status = (
                "PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL"
                if irreversible_residuals
                else "FULL_UNDO_COMPLETE"
            )
            rec["undone"] = True
            rec["undone_at"] = utc_now_iso()
            rec["undo_status"] = undo_status
            branch["status"] = undo_status
            branch["commit_record"] = rec
            self._save_branch(branch)

            return {
                "branch_id": branch_id,
                "undo_status": undo_status,
                "reverted_count": len(reverted_ops),
                "reverted_ops": reverted_ops,
                "irreversible_residual_count": len(irreversible_residuals),
                "irreversible_residuals": irreversible_residuals,
                **SYNTHETIC_TAGS,
            }
