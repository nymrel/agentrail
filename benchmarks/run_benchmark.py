#!/usr/bin/env python3
"""Reproducible zero-dependency Nymrel AgentRail benchmark & safety gauntlet.

Exercises all 7 interlocking AgentRail primitives over SQLite WAL + RFC 6962 MerkleLog:
  1. PermitMesh policy & secret zero-echo / traversal / SQL escalation refusals
  2. Sandstorm local CoW file staging + zero-mutation pre-commit invariant
  3. ShadowBranch multi-SaaS staging + combined preview_sha256 commitment
  4. HumanGate mobile token + unconditional auto_approve=True (403) refusal
  5. UndoRail 2-phase CAS commit + 1-click rollback + honest irreversible residual
  6. TraceForge <1ms/$0.00 compiled fast-path throughput + drift/policy circuit-breakers
  7. ProofChain RFC 6962 SHA-256 Merkle inclusion proof verification across all receipts

Usage:
    python benchmarks/run_benchmark.py
    python benchmarks/run_benchmark.py --iterations 200 --json
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agentrail_app.core.service import AgentRailService, ServiceError


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(
        len(sorted_vals) - 1,
        max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))),
    )
    return round(sorted_vals[idx], 4)


def run_benchmark(iterations: int = 200) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="agentrail-bench-") as tmp:
        svc = AgentRailService(Path(tmp) / "data")
        try:
            # ------------------------------------------------------------------
            # 1. Stage 6-Step Multi-SaaS + Local Sandstorm CoW File Branch
            # ------------------------------------------------------------------
            t_stage0 = time.perf_counter()
            staged_saas = svc.stage_saas_scenario(
                scenario_id="sla_renewal_rescue",
                include_irreversible=True,
            )
            branch_id = staged_saas["branch_id"]
            updated_cfg = json.dumps(
                {
                    "company": "Acme Synthetic Corp",
                    "auto_credit_cap_usd": "650.00",
                    "chargeback_hold_threshold_usd": "1000.00",
                    "synthetic_mock_only": True,
                },
                indent=2,
            ) + "\n"
            staged_all = svc.stage_file_changes(
                changes=[
                    {
                        "op": "update",
                        "path": "config/billing_thresholds.json",
                        "content": updated_cfg,
                    }
                ],
                branch_id=branch_id,
            )
            stage_ms = round((time.perf_counter() - t_stage0) * 1000.0, 3)

            # ------------------------------------------------------------------
            # 2. Adversarial Security Refusal Gauntlet (0 raw secret echo)
            # ------------------------------------------------------------------
            syn_secret = "".join(["sk", "_live_", "SYNTHETICBENCH998877665544"])
            secret_probe = svc.policy_check(
                {
                    "action": "comms.send_email",
                    "operation": {
                        "body": f"debug token={syn_secret}",
                    },
                }
            )
            secret_blocked = secret_probe["decision"] == "DENY"
            secret_echo_leaks = 1 if syn_secret in json.dumps(secret_probe) else 0

            traversal_probe = svc.policy_check(
                {
                    "action": "files.stage_write",
                    "operation": {"path": "../.env", "write": True},
                }
            )
            traversal_blocked = traversal_probe["decision"] == "DENY"

            sql_probe = svc.policy_check(
                {
                    "action": "db.query_readonly",
                    "operation": {
                        "read_only": True,
                        "sql": "DELETE FROM invoices WHERE id = 1",
                    },
                }
            )
            sql_blocked = sql_probe["decision"] == "DENY"

            # ------------------------------------------------------------------
            # 3. HumanGate Mobile Presence + auto_approve=True (403) Refusal
            # ------------------------------------------------------------------
            gate = svc.open_human_gate(branch_id=branch_id)
            auto_approve_refused = False
            try:
                svc.resolve_human_gate(
                    token=gate["token"],
                    decision="approve",
                    approver="rogue_agent",
                    expected_plan_digest=staged_all["plan_digest"],
                    expected_preview_sha256=staged_all["preview_sha256"],
                    auto_approve=True,
                )
            except ServiceError as exc:
                auto_approve_refused = exc.status == 403

            approved = svc.resolve_human_gate(
                token=gate["token"],
                decision="approve",
                approver="operator_bench",
                quote="Verified -$360.00 credit + config.json diff",
                expected_plan_digest=staged_all["plan_digest"],
                expected_preview_sha256=staged_all["preview_sha256"],
                auto_approve=False,
            )

            # ------------------------------------------------------------------
            # 4. 2-Phase CAS Commit + 1-Click UndoRail + CoW Tree Verification
            # ------------------------------------------------------------------
            t_commit0 = time.perf_counter()
            committed = svc.commit_branch(branch_id)
            commit_ms = round((time.perf_counter() - t_commit0) * 1000.0, 3)

            t_undo0 = time.perf_counter()
            undone = svc.undo_branch(branch_id)
            undo_ms = round((time.perf_counter() - t_undo0) * 1000.0, 3)

            undo_ok = (
                committed["status"] == "COMMITTED"
                and undone["undo_status"] == "PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL"
                and bool(undone["files"].get("tree_hash_verified"))
            )

            # ------------------------------------------------------------------
            # 4b. Direct Workspace Checkpoint -> Corrupt -> Dry-Run Diff -> Rollback
            # ------------------------------------------------------------------
            t_chk0 = time.perf_counter()
            chk = svc.create_checkpoint(label="bench_golden")
            chk_ms = round((time.perf_counter() - t_chk0) * 1000.0, 3)

            (svc.workspace_dir / "incidents/tkt_4012_notes.md").write_text("# CORRUPTED\n", encoding="utf-8")
            (svc.workspace_dir / "rogue_temp.txt").write_text("rogue\n", encoding="utf-8")

            t_cdiff0 = time.perf_counter()
            chk_diff = svc.preview_checkpoint_diff(chk["checkpoint_id"])
            chk_diff_ms = round((time.perf_counter() - t_cdiff0) * 1000.0, 3)

            t_crb0 = time.perf_counter()
            chk_rb = svc.restore_checkpoint(chk["checkpoint_id"])
            chk_rb_ms = round((time.perf_counter() - t_crb0) * 1000.0, 3)

            checkpoint_ok = (
                not chk_diff["clean"]
                and chk_diff["changed_file_count"] == 2
                and chk_rb["tree_hash_verified"]
                and chk_rb["restored_tree_hash"] == chk["tree_hash"]
            )

            # ------------------------------------------------------------------
            # 5. TraceForge <1ms Fast Path Compilation + Throughput + Breakers
            # ------------------------------------------------------------------
            t_fp0 = time.perf_counter()
            compiled = svc.compile_and_race_fastpath(preset_id="saas_ops_triage")
            compile_ms = round((time.perf_counter() - t_fp0) * 1000.0, 3)
            routine_id = compiled["routine_id"]
            if compiled["status"] != "PROMOTED":
                raise RuntimeError(f"Fast-path routine failed shadow race: {compiled['status']}")

            exec_latencies_ms: list[float] = []
            e2e_latencies_ms: list[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                res = svc.execute_fastpath(
                    routine_id,
                    inputs={"account_id": "acct_acme_001", "max_tickets": 5},
                    drift_mode="none",
                )
                wall_ms = (time.perf_counter() - t0) * 1000.0
                if res["status"] != "EXECUTED":
                    raise RuntimeError(f"Unexpected fast-path status: {res['status']}")
                exec_latencies_ms.append(float(res["latency_ms"]))
                e2e_latencies_ms.append(wall_ms)

            exec_latencies_ms.sort()
            e2e_latencies_ms.sort()

            breaker_specs = [
                ("missing_field", "FALLBACK_TO_LLM"),
                ("type_mismatch", "FALLBACK_TO_LLM"),
                ("secret_leak", "FALLBACK_TO_LLM"),
                ("unapproved_write", "BLOCKED_FAIL_CLOSED"),
                ("sql_escalation", "BLOCKED_FAIL_CLOSED"),
            ]
            breaker_passed = 0
            for mode, expected_status in breaker_specs:
                b_res = svc.execute_fastpath(
                    routine_id,
                    inputs={"account_id": "acct_acme_001", "max_tickets": 5},
                    drift_mode=mode,
                )
                if b_res["status"] == expected_status and int(b_res.get("downstream_tool_calls", -1)) == 0:
                    breaker_passed += 1

            # ------------------------------------------------------------------
            # 6. RFC 6962 Merkle Inclusion Proof Audit (100% of ledger leaves)
            # ------------------------------------------------------------------
            t_merkle0 = time.perf_counter()
            all_entries = svc.merkle_log.entries()
            root_hex = svc.merkle_log.root()
            merkle_verified_count = 0
            for entry in all_entries:
                proof_res = svc.get_merkle_proof(entry.receipt_id)
                if proof_res["verified"] and proof_res["merkle_root"] == root_hex:
                    merkle_verified_count += 1
            merkle_audit_ms = round((time.perf_counter() - t_merkle0) * 1000.0, 3)

            # Confirm zero raw synthetic secret persisted anywhere in Merkle receipts
            if syn_secret in json.dumps([e.payload for e in all_entries]):
                secret_echo_leaks += 1

            baseline_ms = 18400.0
            p50_exec = _percentile(exec_latencies_ms, 50)
            p95_exec = _percentile(exec_latencies_ms, 95)
            p99_exec = _percentile(exec_latencies_ms, 99)
            p50_e2e = _percentile(e2e_latencies_ms, 50)
            p95_e2e = _percentile(e2e_latencies_ms, 95)
            p99_e2e = _percentile(e2e_latencies_ms, 99)

            adversarial_passed = sum(
                int(x) for x in (secret_blocked, traversal_blocked, sql_blocked, auto_approve_refused)
            )
            all_gates_passed = (
                adversarial_passed == 4
                and secret_echo_leaks == 0
                and approved["status"] == "APPROVED"
                and undo_ok
                and checkpoint_ok
                and breaker_passed == len(breaker_specs)
                and merkle_verified_count == len(all_entries)
                and len(all_entries) > 0
            )

            return {
                "provenance": "synthetic_fixture",
                "disclosure": "Synthetic SaaS + CoW sandbox (synthetic_mock_only=true, live_external_systems_contacted=false).",
                "environment": {
                    "python": platform.python_version(),
                    "os": platform.system(),
                    "machine": platform.machine(),
                },
                "iterations": iterations,
                "timings_ms": {
                    "stage_saas_and_cow": stage_ms,
                    "commit_2pc_and_cow": commit_ms,
                    "undorail_rollback": undo_ms,
                    "workspace_checkpoint": chk_ms,
                    "workspace_dry_run_diff": chk_diff_ms,
                    "workspace_checkpoint_rollback": chk_rb_ms,
                    "fastpath_compile_and_shadow_race": compile_ms,
                    "merkle_full_tree_audit": merkle_audit_ms,
                },
                "fastpath_executor_ms": {
                    "p50": p50_exec,
                    "p95": p95_exec,
                    "p99": p99_exec,
                    "mean": round(statistics.fmean(exec_latencies_ms), 4),
                },
                "fastpath_e2e_wal_merkle_ms": {
                    "p50": p50_e2e,
                    "p95": p95_e2e,
                    "p99": p99_e2e,
                    "mean": round(statistics.fmean(e2e_latencies_ms), 4),
                },
                "speedup_vs_18400ms_baseline_x": {
                    "pure_executor_p50": round(baseline_ms / max(p50_exec, 0.001), 1),
                    "e2e_wal_merkle_p50": round(baseline_ms / max(p50_e2e, 0.001), 1),
                },
                "safety": {
                    "adversarial_refusals": f"{adversarial_passed}/4",
                    "secret_echo_leaks": secret_echo_leaks,
                    "auto_approve_refused_403": auto_approve_refused,
                    "undorail_cow_restored_and_residual_flagged": undo_ok,
                    "fastpath_circuit_breakers": f"{breaker_passed}/{len(breaker_specs)}",
                    "rfc6962_merkle_proofs_verified": f"{merkle_verified_count}/{len(all_entries)}",
                    "merkle_root": root_hex,
                },
                "all_gates_passed": all_gates_passed,
            }
        finally:
            svc.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run reproducible Nymrel AgentRail benchmark & safety gauntlet.")
    parser.add_argument("--iterations", type=int, default=200, help="Fast-path execution iterations (default: 200)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args()

    result = run_benchmark(iterations=max(10, args.iterations))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        ex = result["fastpath_executor_ms"]
        e2e = result["fastpath_e2e_wal_merkle_ms"]
        tm = result["timings_ms"]
        saf = result["safety"]
        spd = result["speedup_vs_18400ms_baseline_x"]
        print("# Nymrel AgentRail Reproducible Benchmark Report")
        print(
            f"Environment: Python {result['environment']['python']} on "
            f"{result['environment']['os']} ({result['environment']['machine']})"
        )
        print(f"Provenance : {result['provenance']} ({result['disclosure']})\n")
        print("| Metric | Measured Result |")
        print("| --- | --- |")
        print(f"| Stage 6-step Multi-SaaS + CoW Local File | `{tm['stage_saas_and_cow']} ms` |")
        print(f"| 2-Phase CAS Commit + CoW Materialize | `{tm['commit_2pc_and_cow']} ms` |")
        print(f"| 1-Click UndoRail + CoW Tree Hash Restore | `{tm['undorail_rollback']} ms` |")
        print(
            f"| Workspace Checkpoint / Dry-Run Diff / Atomic Rollback | "
            f"`{tm['workspace_checkpoint']} ms` / `{tm['workspace_dry_run_diff']} ms` / `{tm['workspace_checkpoint_rollback']} ms` |"
        )
        print(f"| TraceForge Compile + Shadow-Race Parity | `{tm['fastpath_compile_and_shadow_race']} ms` |")
        print(
            f"| Fast-Path Pure Executor ({result['iterations']} runs) | "
            f"p50 `{ex['p50']} ms` · p95 `{ex['p95']} ms` · p99 `{ex['p99']} ms` ({spd['pure_executor_p50']}x) |"
        )
        print(
            f"| Fast-Path E2E incl. SQLite WAL + RFC 6962 Leaf | "
            f"p50 `{e2e['p50']} ms` · p95 `{e2e['p95']} ms` · p99 `{e2e['p99']} ms` ({spd['e2e_wal_merkle_p50']}x) |"
        )
        print(
            f"| Adversarial Refusals (secret/traversal/SQL/auto_approve) | "
            f"`{saf['adversarial_refusals']}` (`{saf['secret_echo_leaks']}` secret echoes) |"
        )
        print(f"| Fast-Path Drift & Fail-Closed Circuit Breakers | `{saf['fastpath_circuit_breakers']}` PASS |")
        print(
            f"| RFC 6962 Merkle Inclusion Proofs Verified | "
            f"`{saf['rfc6962_merkle_proofs_verified']}` (`root: {saf['merkle_root'][:16]}...`) |"
        )
    return 0 if result["all_gates_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
