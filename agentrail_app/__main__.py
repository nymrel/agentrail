"""Unified CLI entrypoint for Nymrel AgentRail.

Subcommands:
  agentrail serve [--host 127.0.0.1] [--port 4314] [--data-dir ...]
  agentrail mcp [--data-dir ...] [--workspace-dir ...]
  agentrail checkpoint [--label ...] [--data-dir ...] [--workspace-dir ...] [--json]
  agentrail diff <checkpoint_id> [--data-dir ...] [--workspace-dir ...] [--json]
  agentrail rollback <checkpoint_id> [--dry-run] [--data-dir ...] [--workspace-dir ...] [--json]
  agentrail recover [--data-dir ...] [--workspace-dir ...] [--json]
  agentrail benchmark [--iterations 200] [--json]
  agentrail verify [--data-dir ...] [--bundle FILE] [--json]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .core.canonical import sha256_canonical
from .core.merkle import MerkleLog
from .core.service import AgentRailService
from .mcp_server import main as mcp_main
from .server import DEFAULT_HOST, DEFAULT_PORT, serve


def _run_benchmark_cmd(iterations: int, as_json: bool) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    bench_script = repo_root / "benchmarks" / "run_benchmark.py"
    if bench_script.is_file():
        spec = importlib.util.spec_from_file_location("agentrail_bench", str(bench_script))
        if spec is not None and spec.loader is not None:
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            result = mod.run_benchmark(iterations=max(10, int(iterations)))
            if as_json:
                print(json.dumps(result, indent=2))
            else:
                ex = result["fastpath_executor_ms"]
                saf = result["safety"]
                print(f"AgentRail Benchmark v{__version__} (iterations={result['iterations']})")
                print(f"  Fast-Path Executor p50 : {ex['p50']} ms (p99: {ex['p99']} ms)")
                print(f"  Adversarial Refusals   : {saf['adversarial_refusals']} ({saf['secret_echo_leaks']} secret echoes)")
                print(f"  Fast-Path Breakers     : {saf['fastpath_circuit_breakers']}")
                print(f"  RFC 6962 Merkle Proofs : {saf['rfc6962_merkle_proofs_verified']}")
                print(f"  All Gates Passed       : {result['all_gates_passed']}")
            return 0 if result["all_gates_passed"] else 1

    sys.stderr.write("ERROR: benchmarks/run_benchmark.py not found in installation directory.\n")
    return 1


def _verify_bundle_file(bundle_path: Path, as_json: bool) -> int:
    try:
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"ERROR: Failed to read JSON file: {exc}\n")
        return 1

    if not isinstance(data, dict):
        sys.stderr.write("ERROR: Input JSON must be an object.\n")
        return 1

    # Single proof object mode
    if "receipt" in data and ("inclusion_proof" in data or "proof" in data):
        proof = data.get("inclusion_proof", data.get("proof", []))
        root = str(data.get("merkle_root") or data.get("expected_root") or "")
        verified = MerkleLog.verify_inclusion_proof(data["receipt"], proof, root)
        report: dict[str, Any] = {
            "mode": "single_proof",
            "verified": verified,
            "merkle_root": root,
            "receipt_id": data["receipt"].get("receipt_id") if isinstance(data["receipt"], dict) else None,
        }
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            status = "PASS" if verified else "FAIL"
            print(f"[{status}] Single receipt proof verification (root={root[:16]}...)")
        return 0 if verified else 1

    # Full bundle mode (`nymrel.agentrail-bundle.v1`)
    root = str(data.get("merkle_root", ""))
    receipts = data.get("receipts", [])
    if not isinstance(receipts, list):
        sys.stderr.write("ERROR: Bundle missing receipts list.\n")
        return 1

    expected_bundle_sha = data.get("bundle_sha256")
    bundle_sha_ok = True
    if isinstance(expected_bundle_sha, str) and expected_bundle_sha:
        body_copy = {k: v for k, v in data.items() if k != "bundle_sha256"}
        bundle_sha_ok = sha256_canonical(body_copy) == expected_bundle_sha

    verified_count = 0
    failed_ids: list[str] = []
    for item in receipts:
        if not isinstance(item, dict) or not isinstance(item.get("receipt"), dict):
            failed_ids.append("<malformed>")
            continue
        ok = MerkleLog.verify_inclusion_proof(
            item["receipt"],
            item.get("inclusion_proof", item.get("proof", [])),
            root,
        )
        if ok:
            verified_count += 1
        else:
            failed_ids.append(str(item.get("receipt_id", "<unknown>")))

    all_ok = bundle_sha_ok and len(failed_ids) == 0
    report = {
        "mode": "bundle",
        "verified": all_ok,
        "bundle_sha256_ok": bundle_sha_ok,
        "merkle_root": root,
        "verified_receipts": verified_count,
        "total_receipts": len(receipts),
        "failed_receipt_ids": failed_ids,
    }
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if all_ok else "FAIL"
        print(
            f"[{status}] Bundle verified {verified_count}/{len(receipts)} receipts "
            f"(bundle_sha256_ok={bundle_sha_ok}, root={root[:16]}...)"
        )
    return 0 if all_ok else 1


def _verify_data_dir(data_dir: Path, as_json: bool) -> int:
    try:
        svc = AgentRailService(data_dir)
    except Exception as exc:
        report = {"mode": "data_dir", "verified": False, "error": str(exc)}
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"[FAIL] Ledger hydration failed: {exc}")
        return 1

    try:
        entries = svc.merkle_log.entries()
        root = svc.merkle_log.root()
        verified_count = 0
        failed_ids: list[str] = []
        for entry in entries:
            proof_res = svc.get_merkle_proof(entry.receipt_id)
            if proof_res["verified"] and proof_res["merkle_root"] == root:
                verified_count += 1
            else:
                failed_ids.append(entry.receipt_id)
        all_ok = len(failed_ids) == 0
        report = {
            "mode": "data_dir",
            "verified": all_ok,
            "merkle_root": root,
            "verified_receipts": verified_count,
            "total_receipts": len(entries),
            "failed_receipt_ids": failed_ids,
        }
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            status = "PASS" if all_ok else "FAIL"
            print(
                f"[{status}] Verified {verified_count}/{len(entries)} RFC 6962 receipts "
                f"(root={root[:16]}...)"
            )
        return 0 if all_ok else 1
    finally:
        svc.close()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentrail",
        description="Nymrel AgentRail — 7-in-1 Transactional Runtime CLI.",
    )
    parser.add_argument("--version", action="version", version=f"nymrel-agentrail {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="Start the hardened loopback-first HTTP Studio & REST API server")
    p_serve.add_argument("--host", default=DEFAULT_HOST, help=f"Bind host (default: {DEFAULT_HOST})")
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT}, 0 for ephemeral)")
    p_serve.add_argument("--data-dir", default=None, help="Directory for SQLite WAL state and CoW object store")
    p_serve.add_argument("--workspace-dir", default=None, help="Optional CoW sandbox workspace directory")
    p_serve.add_argument("--allow-non-loopback", action="store_true", help="Allow non-loopback bind (requires --auth-token)")
    p_serve.add_argument("--auth-token", default="", help="Bearer auth token required on /api/*")

    p_mcp = sub.add_parser("mcp", help="Run the hardened MCP JSON-RPC 2.0 stdio server")
    p_mcp.add_argument("--data-dir", default=None, help="Directory for SQLite WAL state and CoW object store")
    p_mcp.add_argument("--workspace-dir", default=None, help="Optional CoW sandbox workspace directory")

    p_bench = sub.add_parser("benchmark", help="Run the reproducible zero-dependency AgentRail benchmark & safety gauntlet")
    p_bench.add_argument("--iterations", type=int, default=200, help="Fast-path execution iterations (default: 200)")
    p_bench.add_argument("--json", action="store_true", help="Emit JSON report")

    p_verify = sub.add_parser("verify", help="Verify RFC 6962 Merkle proofs for a data directory or exported bundle JSON")
    p_verify.add_argument("--data-dir", default=None, help="Data directory containing agentrail.db")
    p_verify.add_argument("--bundle", default=None, help="Path to exported bundle or single proof JSON file")
    p_verify.add_argument("--json", action="store_true", help="Emit JSON report")

    p_chk = sub.add_parser("checkpoint", help="Capture a SHA-256 transactional workspace checkpoint")
    p_chk.add_argument("--label", default="", help="Optional human-readable checkpoint label")
    p_chk.add_argument("--data-dir", default=None, help="Directory for SQLite WAL state and CoW object store")
    p_chk.add_argument("--workspace-dir", default=None, help="Workspace directory to checkpoint")
    p_chk.add_argument("--json", action="store_true", help="Emit JSON report")

    p_diff = sub.add_parser("diff", help="Dry-run unified diff preview against a saved checkpoint")
    p_diff.add_argument("checkpoint_id", help="Checkpoint ID to diff against live workspace")
    p_diff.add_argument("--data-dir", default=None, help="Directory for SQLite WAL state and CoW object store")
    p_diff.add_argument("--workspace-dir", default=None, help="Workspace directory")
    p_diff.add_argument("--json", action="store_true", help="Emit JSON report")

    p_rb = sub.add_parser("rollback", help="Atomically roll back workspace to a saved checkpoint")
    p_rb.add_argument("checkpoint_id", help="Checkpoint ID to restore")
    p_rb.add_argument("--dry-run", action="store_true", help="Preview changes with zero disk writes")
    p_rb.add_argument("--data-dir", default=None, help="Directory for SQLite WAL state and CoW object store")
    p_rb.add_argument("--workspace-dir", default=None, help="Workspace directory")
    p_rb.add_argument("--json", action="store_true", help="Emit JSON report")

    p_rec = sub.add_parser("recover", help="Replay any incomplete crash-recovery WAL journals")
    p_rec.add_argument("--data-dir", default=None, help="Directory for SQLite WAL state and CoW object store")
    p_rec.add_argument("--workspace-dir", default=None, help="Workspace directory")
    p_rec.add_argument("--json", action="store_true", help="Emit JSON report")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        return serve(
            host=args.host,
            port=args.port,
            data_dir=args.data_dir,
            workspace_dir=args.workspace_dir,
            allow_non_loopback=args.allow_non_loopback,
            auth_token=args.auth_token,
        )

    if args.command == "mcp":
        mcp_argv: list[str] = []
        if args.data_dir:
            mcp_argv.extend(["--data-dir", args.data_dir])
        if args.workspace_dir:
            mcp_argv.extend(["--workspace-dir", args.workspace_dir])
        return mcp_main(mcp_argv)

    if args.command == "benchmark":
        return _run_benchmark_cmd(iterations=args.iterations, as_json=bool(args.json))

    if args.command == "verify":
        if args.bundle:
            return _verify_bundle_file(Path(args.bundle), as_json=bool(args.json))
        resolved_data = Path(args.data_dir or os.environ.get("AGENTRAIL_DATA_DIR") or ".agentrail-data")
        return _verify_data_dir(resolved_data, as_json=bool(args.json))

    if args.command in ("checkpoint", "diff", "rollback", "recover"):
        resolved_data = Path(args.data_dir or os.environ.get("AGENTRAIL_DATA_DIR") or ".agentrail-data")
        resolved_ws = Path(args.workspace_dir) if args.workspace_dir else None
        svc = AgentRailService(resolved_data, workspace_dir=resolved_ws)
        try:
            if args.command == "checkpoint":
                res = svc.create_checkpoint(label=args.label)
                if args.json:
                    print(json.dumps(res, indent=2))
                else:
                    print(
                        f"[CHECKPOINT] {res['checkpoint_id']} ({res['file_count']} files, "
                        f"tree={res['tree_hash'][:16]}..., root={res['merkle_root'][:16]}...)"
                    )
                return 0
            if args.command == "diff":
                res = svc.preview_checkpoint_diff(args.checkpoint_id)
                if args.json:
                    print(json.dumps(res, indent=2))
                else:
                    print(
                        f"[DIFF] {res['checkpoint_id']} clean={res['clean']} "
                        f"changed={res['changed_file_count']} (+{res['added_lines']}/-{res['removed_lines']})"
                    )
                    for d in res["diffs"]:
                        if d["unified_diff"]:
                            print(d["unified_diff"])
                return 0
            if args.command == "rollback":
                res = svc.restore_checkpoint(args.checkpoint_id, dry_run=bool(args.dry_run))
                if args.json:
                    print(json.dumps(res, indent=2))
                else:
                    if args.dry_run:
                        print(f"[DRY-RUN] {res['checkpoint_id']} would touch {res['changed_file_count']} file(s)")
                    else:
                        print(
                            f"[ROLLBACK] {res['checkpoint_id']} verified={res['tree_hash_verified']} "
                            f"restored={len(res['restored_files'])} deleted={len(res['deleted_extra'])} "
                            f"tree={res['restored_tree_hash'][:16]}..."
                        )
                return 0 if (args.dry_run or res.get("tree_hash_verified")) else 1
            if args.command == "recover":
                res = svc.recover_journals()
                if args.json:
                    print(json.dumps(res, indent=2))
                else:
                    total = res["recovered_count"] + len(res["startup_recoveries"])
                    print(f"[RECOVER] {total} crash-recovery journal(s) replayed cleanly.")
                return 0
        finally:
            svc.close()

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
