"""Comprehensive stdlib unittest suite for the Nymrel AgentRail core engine."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from decimal import Decimal
from pathlib import Path

from agentrail_app.core.canonical import (
    canonical_json_bytes,
    canonical_json_str,
    sha256_canonical,
)
from agentrail_app.core.cow_files import (
    CoWFileEngine,
    CoWFileError,
    ObjectStore,
    _is_path_redirect,
    compute_workspace_tree_hash,
)
from agentrail_app.core.fastpath import FastPathCompiler, FastPathError, validate_strict_schema
from agentrail_app.core.gate import GateError, HumanGateManager
from agentrail_app.core.merkle import (
    EMPTY_TREE_ROOT,
    MerkleLog,
    hash_children,
    hash_leaf,
    render_verification_badge_svg,
)
from agentrail_app.core.policy import (
    CommandGuard,
    PathSandbox,
    PermitContract,
    PolicyEngine,
    SecretExfiltrationGuard,
)
from agentrail_app.core.saas_branch import (
    DRIFT_CLEAN,
    DRIFT_CONFLICTING,
    DRIFT_DELETED_UPSTREAM,
    DRIFT_NON_CONFLICTING,
    DRIFT_READ_PRECONDITION,
)
from agentrail_app.core.service import AgentRailService, ServiceError


def _make_synthetic_secrets() -> dict[str, str]:
    """Assemble synthetic credential shapes dynamically (zero contiguous secret literals)."""
    return {
        "openai": "".join(["sk", "-proj-", "SyntheticOpenAIKey998877665544"]),
        "anthropic": "".join(["sk", "-ant-", "api03-SyntheticAnthropicKey998877"]),
        "aws": "".join(["AK", "IA", "IOSFODNN7EXAMPLE"]),
        "github": "".join(["ghp", "_", "SyntheticGitHubToken9988776655"]),
        "google": "".join(["AI", "za", "SySyntheticGoogleApiKey123456789012"]),
        "pem": "".join(["-----BEGIN ", "RSA PRIVATE ", "KEY-----\nMIIE..."]),
        "slack": "".join(["xox", "b-", "1234567890-synthetic-token"]),
        "stripe": "".join(["sk", "_live_", "SYNTHETICTEST99887766"]),
        "jwt": ".".join(
            [
                "".join(["eyJ", "hbGciOiJIUzI1NiJ9"]),
                "".join(["eyJ", "zdWIiOiJzeW50aGV0aWMifQ"]),
                "SyntheticSignature99887766",
            ]
        ),
    }


class TestCanonicalJCS(unittest.TestCase):
    def test_jcs_key_sorting_decimal_and_bool_vs_int(self) -> None:
        obj_a = {
            "z": Decimal("100.00"),
            "a": Decimal("12.50"),
            "neg_zero": Decimal("-0.00"),
            "flag_bool": True,
            "flag_int": 1,
            "utf8": "café",
        }
        out = canonical_json_str(obj_a)
        self.assertEqual(
            out,
            '{"a":12.5,"flag_bool":true,"flag_int":1,"neg_zero":0,"utf8":"café","z":100}',
        )
        # bool != int must produce different canonical digests
        self.assertNotEqual(sha256_canonical({"v": True}), sha256_canonical({"v": 1}))
        self.assertNotEqual(sha256_canonical({"v": False}), sha256_canonical({"v": 0}))
        self.assertEqual(canonical_json_str(-0.0), "0")
        # RFC 8785 Section 3.2.3 UTF-16 code unit ordering: U+1F600 (0xD83D) sorts before U+E000
        utf16_sorted = canonical_json_str({"\uE000": 1, "\U0001F600": 2})
        self.assertEqual(utf16_sorted, '{"\U0001F600":2,"\uE000":1}')

    def test_jcs_rejects_nan_infinity_and_non_str_keys(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf"), Decimal("NaN"), Decimal("Infinity")):
            with self.assertRaises(ValueError):
                canonical_json_str({"bad": bad})
        with self.assertRaises(TypeError):
            canonical_json_str({1: "invalid"})  # type: ignore[dict-item]


class TestRFC6962MerkleAndSVG(unittest.TestCase):
    def test_empty_root_and_domain_separation(self) -> None:
        log = MerkleLog()
        self.assertEqual(log.root(), hashlib.sha256(b"").hexdigest())
        self.assertEqual(log.root(), EMPTY_TREE_ROOT)

        leaf = hash_leaf(b"abc")
        self.assertEqual(leaf, hashlib.sha256(b"\x00abc").digest())
        node = hash_children(leaf, leaf)
        self.assertEqual(node, hashlib.sha256(b"\x01" + leaf + leaf).digest())
        # Second-preimage domain separation: leaf(left||right) != node(left, right)
        self.assertNotEqual(hash_leaf(leaf + leaf), node)

    def test_inclusion_proofs_across_odd_and_even_tree_sizes(self) -> None:
        for size in (1, 2, 3, 4, 5, 6, 7, 8, 9, 13):
            log = MerkleLog()
            entries = [
                log.append({"seq": i, "actor": "operator_alex", "amount": Decimal("10.50")})
                for i in range(size)
            ]
            root = log.root()
            for idx, entry in enumerate(entries):
                proof = log.inclusion_proof(idx)
                self.assertTrue(
                    MerkleLog.verify_inclusion_proof(entry.canonical_json.encode("utf-8"), proof, root),
                    f"Proof failed for size={size} idx={idx}",
                )

    def test_tamper_detection_invalidates_merkle_proof(self) -> None:
        log = MerkleLog()
        entries = [log.append({"id": i, "action": "allow"}) for i in range(5)]
        root = log.root()
        proof = log.inclusion_proof(2)

        # Tamper payload byte
        tampered_payload = dict(entries[2].payload)
        tampered_payload["action"] = "deny"
        self.assertFalse(MerkleLog.verify_inclusion_proof(tampered_payload, proof, root))

        # Tamper sibling hash
        bad_proof = [dict(step) for step in proof]
        bad_proof[0]["hash"] = "0" * 64
        self.assertFalse(
            MerkleLog.verify_inclusion_proof(canonical_json_bytes(entries[2].payload), bad_proof, root)
        )

        # Tamper direction
        flipped = [dict(step) for step in proof]
        flipped[0]["position"] = "right" if flipped[0]["position"] == "left" else "left"
        self.assertFalse(
            MerkleLog.verify_inclusion_proof(canonical_json_bytes(entries[2].payload), flipped, root)
        )

        # Tamper expected root
        self.assertFalse(
            MerkleLog.verify_inclusion_proof(canonical_json_bytes(entries[2].payload), proof, "f" * 64)
        )

    def test_offline_svg_badge_statuses_and_xml_escaping(self) -> None:
        for status in ("trusted", "integrity-only", "unverified", "invalid"):
            svg = render_verification_badge_svg(
                receipt_id='rcpt_<script>"alert(1)"</script>',
                merkle_root="a" * 64,
                status=status,
                summary="Acme Synthetic Corp & <verified> 'ok'",
            )
            self.assertIn('width="480" height="160"', svg)
            self.assertNotIn("<script>", svg)
            self.assertIn("&lt;script&gt;", svg)
            self.assertNotIn("http://fonts", svg)
            self.assertNotIn("https://cdn", svg)


class TestPermitMeshPolicyAndGuards(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "workspace"
        self.ro_root = self.root / "readonly"
        self.root.mkdir(parents=True, exist_ok=True)
        self.ro_root.mkdir(parents=True, exist_ok=True)
        self.contract = PermitContract(
            allowed_roots=(str(self.root),),
            read_only_roots=(str(self.ro_root),),
            max_usd_per_action=Decimal("200.00"),
            max_usd_cumulative=Decimal("350.00"),
            max_actions_per_60s=3,
            fencing_generation=2,
        )
        self.engine = PolicyEngine(self.contract)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_deny_by_default_and_human_approval_gate(self) -> None:
        d_unknown = self.engine.evaluate({"action": "billing.wire_transfer", "operation": {}})
        self.assertEqual(d_unknown.decision, "DENY")
        self.assertEqual(d_unknown.code, "ERR_CAPABILITY_DENIED")

        d_approve = self.engine.evaluate(
            {"action": "comms.send_external", "operation": {"recipient": "ops@acme-synthetic.example"}}
        )
        self.assertEqual(d_approve.decision, "REQUIRE_HUMAN_APPROVAL")
        self.assertEqual(d_approve.code, "APPROVAL_REQUIRED")

    def test_path_sandbox_blocks_traversal_double_uri_windows_reserved_and_sensitive(self) -> None:
        sandbox = PathSandbox([self.root], read_only_roots=[self.ro_root])

        cases = [
            ("../outside.txt", "ERR_PATH_TRAVERSAL"),
            ("sub/%252e%252e/secret.txt", "ERR_DOUBLE_URI_ENCODING"),
            ("CON", "ERR_WINDOWS_RESERVED_PATH"),
            ("sub/NUL.txt", "ERR_WINDOWS_RESERVED_PATH"),
            ("COM1", "ERR_WINDOWS_RESERVED_PATH"),
            ("LPT9.log", "ERR_WINDOWS_RESERVED_PATH"),
            ("PROGRA~1/file.txt", "ERR_WINDOWS_RESERVED_PATH"),
            ("notes.txt:ads", "ERR_WINDOWS_RESERVED_PATH"),
            (".env", "ERR_SENSITIVE_PATH"),
            (".env.production", "ERR_SENSITIVE_PATH"),
            (".git/config", "ERR_SENSITIVE_PATH"),
            (".ssh/id_rsa", "ERR_SENSITIVE_PATH"),
            ("keys/server.pem", "ERR_SENSITIVE_PATH"),
        ]
        for raw, expected_code in cases:
            res = sandbox.check_path(raw, write=True)
            self.assertFalse(res.allowed, f"Expected denial for {raw}")
            self.assertEqual(res.code, expected_code, f"Wrong code for {raw}: {res.code}")

        # Read-only root blocks writes, permits reads
        ro_write = sandbox.check_path("readonly/policy.md", write=True)
        self.assertFalse(ro_write.allowed)
        self.assertEqual(ro_write.code, "ERR_READ_ONLY_ROOT")
        ro_read = sandbox.check_path("readonly/policy.md", write=False)
        self.assertTrue(ro_read.allowed)

    def test_command_sql_git_and_http_guards(self) -> None:
        self.assertFalse(CommandGuard.check_command("ls; rm -rf /").allowed)
        self.assertFalse(CommandGuard.check_command(["echo", "$(whoami)"]).allowed)
        self.assertFalse(CommandGuard.check_command(["arg\x00evil"]).allowed)
        self.assertTrue(CommandGuard.check_command(["python", "-m", "unittest"]).allowed)

        # SQL escalation in read-only tools (including comment obfuscation and stacked queries)
        self.assertTrue(CommandGuard.check_sql("SELECT id, status FROM tickets WHERE id = 1", read_only=True).allowed)
        for bad_sql in (
            "DELETE FROM tickets WHERE id = 1",
            "/* harmless */ DROP TABLE billing",
            "SELECT 1; UPDATE crm SET tier = 'free'",
            "INSERT INTO ops VALUES (1)",
            "ALTER TABLE crm ADD COLUMN x TEXT",
        ):
            res = CommandGuard.check_sql(bad_sql, read_only=True)
            self.assertFalse(res.allowed, f"SQL should fail: {bad_sql}")
            self.assertEqual(res.code, "ERR_SQL_ESCALATION")

        # Disguised write prefixes
        self.assertEqual(CommandGuard.check_tool_name("delete_ticket", read_only=True).code, "ERR_DISGUISED_WRITE_TOOL")
        self.assertEqual(CommandGuard.check_tool_name("send_email", read_only=True).code, "ERR_DISGUISED_WRITE_TOOL")

        # Git force push
        self.assertEqual(CommandGuard.check_git("push", ["origin", "--force"]).code, "ERR_GIT_FORCE_PUSH")
        self.assertEqual(CommandGuard.check_git("push", ["origin", "+main:main"]).code, "ERR_GIT_FORCE_PUSH")

        # HTTP SSRF and write in read-only
        self.assertEqual(CommandGuard.check_http("GET", "http://169.254.169.254/latest").code, "ERR_SSRF_BLOCKED")
        self.assertEqual(
            CommandGuard.check_http("POST", "https://api.acme-synthetic.example/v1", read_only=True).code,
            "ERR_HTTP_ESCALATION",
        )

    def test_secret_exfiltration_guard_all_9_patterns_zero_raw_echo(self) -> None:
        guard = SecretExfiltrationGuard()
        secrets_map = _make_synthetic_secrets()
        self.assertEqual(len(secrets_map), 9)

        for provider, secret_val in secrets_map.items():
            envelope = {
                "action": "crm.update",
                "operation": {"nested": {"note": f"prefix {secret_val} suffix"}},
            }
            decision = self.engine.evaluate(envelope, record_usage=False)
            self.assertEqual(decision.decision, "DENY", f"Provider {provider} was not blocked")
            self.assertEqual(decision.code, "ERR_SECRET_EXFILTRATION_BLOCKED")
            serialized = json.dumps(decision.to_dict())
            self.assertNotIn(secret_val, serialized, f"Raw secret echoed for {provider}!")
            self.assertIn("...[REDACTED]...", serialized)
            matched_providers = {f["provider"] for f in decision.findings}
            self.assertIn(provider, matched_providers)

        # Verify standalone guard redaction
        sample = secrets_map["stripe"]
        redacted = guard.redact_text(f"token={sample}")
        self.assertNotIn(sample, redacted)
        self.assertIn("...[REDACTED]...", redacted)

    def test_usd_caps_rate_limit_fencing_and_nonce_replay(self) -> None:
        # Stale fencing generation rejected
        d_stale = self.engine.evaluate(
            {"action": "crm.read", "operation": {}, "fencing_generation": 1},
            now=100.0,
        )
        self.assertEqual(d_stale.code, "ERR_STALE_FENCING_GENERATION")

        # Per-action USD cap rejected
        d_big = self.engine.evaluate(
            {"action": "billing.issue_credit", "operation": {}, "usd_amount": "250.00"},
            now=100.0,
        )
        self.assertEqual(d_big.code, "ERR_USD_PER_ACTION_EXCEEDED")

        # Valid $180 credit with nonce n1 -> ALLOW
        d1 = self.engine.evaluate(
            {"action": "billing.issue_credit", "operation": {"id": 1}, "usd_amount": "180.00", "nonce": "n1"},
            now=100.0,
        )
        self.assertEqual(d1.decision, "ALLOW")

        # Nonce replay rejected
        d_replay = self.engine.evaluate(
            {"action": "billing.issue_credit", "operation": {"id": 1}, "usd_amount": "10.00", "nonce": "n1"},
            now=101.0,
        )
        self.assertEqual(d_replay.code, "ERR_NONCE_REPLAY")

        # Second $180 credit exceeds cumulative cap $350 (180 + 180 = 360 > 350)
        d_cum = self.engine.evaluate(
            {"action": "billing.issue_credit", "operation": {"id": 2}, "usd_amount": "180.00", "nonce": "n2"},
            now=102.0,
        )
        self.assertEqual(d_cum.code, "ERR_USD_CUMULATIVE_EXCEEDED")

        # Two more small actions fill the 3/60s rate limit; 4th within 60s denied
        self.assertEqual(self.engine.evaluate({"action": "crm.read", "operation": {}}, now=103.0).decision, "ALLOW")
        self.assertEqual(self.engine.evaluate({"action": "crm.read", "operation": {}}, now=104.0).decision, "ALLOW")
        d_rate = self.engine.evaluate({"action": "crm.read", "operation": {}}, now=105.0)
        self.assertEqual(d_rate.code, "ERR_RATE_LIMIT_EXCEEDED")

        # After 60s sliding window advances, allowed again
        d_after = self.engine.evaluate({"action": "crm.read", "operation": {}}, now=165.0)
        self.assertEqual(d_after.decision, "ALLOW")


class TestSandstormCoWFiles(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.workspace = self.base / "ws"
        self.store = self.base / "store"
        self.engine = CoWFileEngine(self.workspace, self.store)
        self.engine.ensure_sample_workspace()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_stage_zero_live_writes_commit_and_3phase_rollback(self) -> None:
        pre_hash, pre_manifest = compute_workspace_tree_hash(self.workspace)
        self.assertIn("incidents/tkt_4012_notes.md", pre_manifest)

        # Stage create (in new nested dir), update, and delete
        self.engine.stage_file_write("br_file_1", "reports/new_dir/summary.md", "# Rescue Summary\nOK\n")
        self.engine.stage_file_write("br_file_1", "incidents/tkt_4012_notes.md", "# Resolved tkt_4012\n")
        self.engine.stage_file_delete("br_file_1", "runbooks/sla_credit_policy.md")

        # Verify ZERO live disk writes happened during staging!
        during_hash, _ = compute_workspace_tree_hash(self.workspace)
        self.assertEqual(during_hash, pre_hash)
        self.assertFalse((self.workspace / "reports/new_dir/summary.md").exists())
        self.assertTrue((self.workspace / "runbooks/sla_credit_policy.md").exists())

        # Preview diff & projected tree hash
        preview = self.engine.preview_diff("br_file_1")
        self.assertEqual(preview["files_created"], 1)
        self.assertEqual(preview["files_updated"], 1)
        self.assertEqual(preview["files_deleted"], 1)
        self.assertIn("Resolved tkt_4012", preview["diffs"][0]["unified_diff"])

        # Commit and verify post_tree_hash matches projected_tree_hash
        commit_res = self.engine.commit("br_file_1")
        self.assertTrue(commit_res["committed"])
        self.assertEqual(commit_res["post_tree_hash"], preview["projected_tree_hash"])
        self.assertTrue((self.workspace / "reports/new_dir/summary.md").is_file())
        self.assertFalse((self.workspace / "runbooks/sla_credit_policy.md").exists())

        # Verified 3-phase rollback
        rb = self.engine.rollback("br_file_1")
        self.assertTrue(rb["rolled_back"])
        self.assertTrue(rb["tree_hash_verified"])
        self.assertEqual(rb["restored_tree_hash"], pre_hash)
        self.assertIn("reports/new_dir/summary.md", rb["phase1_deleted"])
        self.assertEqual(len(rb["phase2_restored"]), 2)
        self.assertFalse((self.workspace / "reports").exists())
        self.assertTrue((self.workspace / "runbooks/sla_credit_policy.md").is_file())

    def test_cow_blocks_secret_before_staging_and_detects_object_corruption(self) -> None:
        secret = _make_synthetic_secrets()["github"]
        with self.assertRaises(CoWFileError) as ctx:
            self.engine.stage_file_write("br_sec", "notes/leak.txt", f"token={secret}")
        self.assertEqual(ctx.exception.code, "ERR_SECRET_EXFILTRATION_BLOCKED")
        self.assertNotIn(secret, json.dumps(ctx.exception.details))
        self.assertEqual(self.engine.staged_ops("br_sec"), [])

        # ObjectStore detects tampered blob
        store = ObjectStore(self.base / "corrupt_store")
        sha = store.put(b"immutable content")
        blob_path = store.objects_dir / sha[:2] / sha
        blob_path.write_bytes(b"tampered bytes!!!")
        with self.assertRaises(CoWFileError) as corrupt_ctx:
            store.get(sha)
        self.assertEqual(corrupt_ctx.exception.code, "ERR_OBJECT_CORRUPT")

    def test_cow_rejects_symlink_or_junction_redirect(self) -> None:
        outside = self.base / "outside_target"
        outside.mkdir(parents=True, exist_ok=True)
        (outside / "secret.txt").write_text("outside data", encoding="utf-8")
        link_path = self.workspace / "escaped_dir"

        created_redirect = False
        if sys.platform == "win32":
            # NTFS directory junction works without admin elevation on Windows
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(outside)],
                capture_output=True,
                text=True,
                check=False,
            )
            created_redirect = proc.returncode == 0
        else:
            os.symlink(outside, link_path)
            created_redirect = True

        self.assertTrue(created_redirect, "Failed to create test symlink/junction redirect")
        self.assertTrue(_is_path_redirect(link_path))
        with self.assertRaises(CoWFileError) as ctx:
            self.engine.stage_file_write("br_link", "escaped_dir/pwn.txt", "data")
        self.assertEqual(ctx.exception.code, "ERR_SYMLINK_ESCAPE")


class TestAgentRailServiceEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name) / "data"
        self.svc = AgentRailService(self.data_dir)

    def tearDown(self) -> None:
        self.svc.close()
        self._tmp.cleanup()

    def test_health_state_and_synthetic_isolation_tags(self) -> None:
        health = self.svc.health()
        self.assertTrue(health["ok"])
        self.assertEqual(health["wal_mode"].lower(), "wal")
        self.assertTrue(health["synthetic_mock_only"])
        self.assertFalse(health["live_external_systems_contacted"])

        state = self.svc.state()
        self.assertEqual(set(state["saas_live"]["systems"].keys()), {"crm", "billing", "support", "ops", "comms"})

    def test_policy_check_logs_merkle_receipt_with_zero_secret_echo(self) -> None:
        secret = _make_synthetic_secrets()["aws"]
        res = self.svc.policy_check(
            {"action": "crm.update", "operation": {"memo": f"key={secret}"}}
        )
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["code"], "ERR_SECRET_EXFILTRATION_BLOCKED")
        self.assertNotIn(secret, json.dumps(res))

        proof = self.svc.get_merkle_proof(res["receipt_id"])
        self.assertTrue(proof["verified"])
        self.assertNotIn(secret, json.dumps(proof))

    def test_saas_read_your_writes_and_savepoints(self) -> None:
        br = self.svc.saas.create_branch("ryw_test")
        bid = br["branch_id"]
        self.svc.saas.stage_write(bid, "support", "tkt_4012", "update", {"status": "triaged"})
        ryw = self.svc.saas.read_record(bid, "support", "tkt_4012")
        self.assertIsNotNone(ryw)
        assert ryw is not None
        self.assertEqual(ryw["data"]["status"], "triaged")
        # Live record remains untouched
        live = self.svc.saas.get_live_record("support", "tkt_4012")
        assert live is not None
        self.assertEqual(live["data"]["status"], "escalated")

        self.svc.saas.create_savepoint(bid, "sp1")
        self.svc.saas.stage_write(bid, "ops", "ops_tmp", "create", {"mode": "test"})
        rb = self.svc.saas.rollback_to_savepoint(bid, "sp1")
        self.assertEqual(rb["discarded_ops"], 1)
        self.assertIsNone(self.svc.saas.read_record(bid, "ops", "ops_tmp"))

    def test_all_5_drift_classes_and_rebase_invalidates_prior_approval(self) -> None:
        # 1. CLEAN -> NON_CONFLICTING_DRIFT -> rebase invalidates approval
        staged = self.svc.stage_saas_scenario("sla_renewal_rescue", include_irreversible=True)
        bid = staged["branch_id"]
        self.assertEqual(staged["drift"]["drift_class"], DRIFT_CLEAN)

        gate = self.svc.open_human_gate(bid)
        self.svc.resolve_human_gate(
            gate["token"],
            "approve",
            "operator_alex",
            expected_plan_digest=gate["plan_digest"],
            expected_preview_sha256=gate["preview_sha256"],
        )

        # Inject non-conflicting drift & rebase -> invalidates prior approval!
        drift_nc = self.svc.inject_drift(bid, kind="non_conflicting")
        self.assertEqual(drift_nc["drift"]["drift_class"], DRIFT_NON_CONFLICTING)

        rebased = self.svc.rebase_branch(bid)
        self.assertEqual(rebased["new_drift_class"], DRIFT_CLEAN)
        self.assertEqual(rebased["invalidated_gate_count"], 1)
        self.assertNotEqual(rebased["plan_digest"], gate["plan_digest"])

        # Commit MUST now fail closed because prior approval was invalidated by rebase
        with self.assertRaises(ServiceError) as ctx:
            self.svc.commit_branch(bid)
        self.assertEqual(ctx.exception.code, "ERR_HUMAN_APPROVAL_REQUIRED")
        self.assertEqual(ctx.exception.status, 403)

        # 2. CONFLICTING_DRIFT blocks commit
        drift_c = self.svc.inject_drift(bid, kind="conflicting")
        self.assertEqual(drift_c["drift"]["drift_class"], DRIFT_CONFLICTING)
        with self.assertRaises(ServiceError) as c_ctx:
            self.svc.commit_branch(bid)
        self.assertEqual(c_ctx.exception.code, "ERR_DRIFT_CONFLICT")
        self.assertEqual(c_ctx.exception.status, 409)

        # 3. READ_PRECONDITION_DRIFT
        staged2 = self.svc.stage_saas_scenario("chargeback_freeze_hold", include_irreversible=False)
        bid2 = staged2["branch_id"]
        drift_rp = self.svc.inject_drift(bid2, kind="read_precondition")
        self.assertEqual(drift_rp["drift"]["drift_class"], DRIFT_READ_PRECONDITION)
        with self.assertRaises(ServiceError) as rp_ctx:
            self.svc.commit_branch(bid2)
        self.assertEqual(rp_ctx.exception.code, "ERR_DRIFT_CONFLICT")

        # 4. DELETED_UPSTREAM
        staged3 = self.svc.stage_saas_scenario("sla_renewal_rescue", include_irreversible=False)
        bid3 = staged3["branch_id"]
        drift_del = self.svc.inject_drift(bid3, kind="deleted_upstream")
        self.assertEqual(drift_del["drift"]["drift_class"], DRIFT_DELETED_UPSTREAM)
        with self.assertRaises(ServiceError) as del_ctx:
            self.svc.rebase_branch(bid3)
        self.assertEqual(del_ctx.exception.code, "ERR_REBASE_DELETED_UPSTREAM")

    def test_auto_approve_403_and_closed_field_ledger(self) -> None:
        staged = self.svc.stage_saas_scenario("sla_renewal_rescue", include_irreversible=True)
        bid = staged["branch_id"]
        gate = self.svc.open_human_gate(bid)

        # auto_approve=True unconditionally refused with 403 AUTO_APPROVE_FORBIDDEN
        with self.assertRaises(ServiceError) as ctx:
            self.svc.resolve_human_gate(
                gate["token"],
                "approve",
                "agent_bot",
                auto_approve=True,
            )
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "AUTO_APPROVE_FORBIDDEN")

        # Closed-field ledger rejects REDACTED_KEYS
        with self.assertRaises(GateError) as g_ctx:
            self.svc.gates.open_gate(
                branch_id=bid,
                plan_digest=gate["plan_digest"],
                preview_sha256=gate["preview_sha256"],
                usd_delta="-450.00",
                summary="test",
                reason="test",
                metadata={"nested": {"api_key": "should_never_be_allowed"}},
            )
        self.assertEqual(g_ctx.exception.code, "ERR_FORBIDDEN_GATE_FIELD")

        # Plan digest mismatch rejected with 409
        with self.assertRaises(ServiceError) as mm_ctx:
            self.svc.resolve_human_gate(
                gate["token"],
                "approve",
                "operator_alex",
                expected_plan_digest="0" * 64,
                expected_preview_sha256=gate["preview_sha256"],
            )
        self.assertEqual(mm_ctx.exception.status, 409)
        self.assertEqual(mm_ctx.exception.code, "ERR_PLAN_DIGEST_MISMATCH")

    def test_mid_commit_phase1_fault_triggers_auto_undo_and_phase2_never_fires(self) -> None:
        staged = self.svc.stage_saas_scenario("sla_renewal_rescue", include_irreversible=True)
        bid = staged["branch_id"]
        self.svc.stage_file_changes(
            [{"op": "create", "path": "reports/fault_check.md", "content": "should not appear"}],
            branch_id=bid,
        )
        self.svc.inject_fault(bid, kind="phase1_outage")

        gate = self.svc.open_human_gate(bid)
        self.svc.resolve_human_gate(
            gate["token"],
            "approve",
            "operator_alex",
            expected_plan_digest=gate["plan_digest"],
            expected_preview_sha256=gate["preview_sha256"],
        )

        before_comms_count = len(self.svc.saas.snapshot_live_systems()["systems"]["comms"])
        result = self.svc.commit_branch(bid)

        self.assertEqual(result["status"], "ROLLED_BACK_ON_FAULT")
        self.assertTrue(result["auto_undo_triggered"])
        self.assertFalse(result["phase2_fired"])
        self.assertEqual(result["phase2_executed"], [])
        self.assertGreaterEqual(len(result["reverted_phase1"]), 1)

        # Verify live SaaS state was cleanly reverted & Phase 2 comms NEVER fired
        tkt = self.svc.saas.get_live_record("support", "tkt_4012")
        assert tkt is not None
        self.assertEqual(tkt["data"]["status"], "escalated")
        after_comms_count = len(self.svc.saas.snapshot_live_systems()["systems"]["comms"])
        self.assertEqual(after_comms_count, before_comms_count)
        # Local CoW file was never written
        self.assertFalse((self.svc.workspace_dir / "reports/fault_check.md").exists())

    def test_full_combined_commit_and_1click_partial_undo_with_file_rollback(self) -> None:
        pre_tree_hash, _ = compute_workspace_tree_hash(self.svc.workspace_dir)
        staged = self.svc.stage_saas_scenario("sla_renewal_rescue", include_irreversible=True)
        bid = staged["branch_id"]

        # Attach local CoW file changes to the same branch
        self.svc.stage_file_changes(
            [
                {"op": "create", "path": "reports/sla_rescue_receipt.md", "content": "# SLA Rescue Applied\n"},
                {"op": "update", "path": "incidents/tkt_4012_notes.md", "content": "# Incident tkt_4012\n- Status: remediated\n"},
            ],
            branch_id=bid,
        )

        gate = self.svc.open_human_gate(bid, reason="Approve SLA credit & customer email")
        self.assertTrue(gate["mobile_path"].startswith("/h/"))
        self.svc.resolve_human_gate(
            gate["token"],
            "approve",
            "operator_alex",
            quote="Verified SLA breach logs",
            expected_plan_digest=gate["plan_digest"],
            expected_preview_sha256=gate["preview_sha256"],
        )

        committed = self.svc.commit_branch(bid)
        self.assertEqual(committed["status"], "COMMITTED")
        self.assertEqual(committed["saas"]["phase1_committed_count"], 4)
        self.assertEqual(committed["saas"]["phase2_committed_count"], 1)
        self.assertEqual(committed["files"]["files_changed"], 2)
        self.assertTrue((self.svc.workspace_dir / "reports/sla_rescue_receipt.md").is_file())

        # Live SaaS reflects committed state
        tkt = self.svc.saas.get_live_record("support", "tkt_4012")
        assert tkt is not None
        self.assertEqual(tkt["data"]["status"], "remediated")

        # 1-click UndoRail reverts Phase 1 SaaS + 3-phase local files, honestly reporting Phase 2 residual
        undone = self.svc.undo_branch(bid)
        self.assertEqual(undone["undo_status"], "PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL")
        self.assertEqual(undone["saas"]["reverted_count"], 4)
        self.assertEqual(undone["saas"]["irreversible_residual_count"], 1)
        self.assertTrue(undone["files"]["rolled_back"])
        self.assertTrue(undone["files"]["tree_hash_verified"])
        self.assertEqual(undone["files"]["restored_tree_hash"], pre_tree_hash)

        # Live SaaS ticket restored to original pre-image
        tkt_after = self.svc.saas.get_live_record("support", "tkt_4012")
        assert tkt_after is not None
        self.assertEqual(tkt_after["data"]["status"], "escalated")

        # Export verifiable bundle and check every receipt inclusion proof
        bundle = self.svc.export_bundle(bid)
        self.assertEqual(bundle["schema"], "nymrel.agentrail-bundle.v1")
        self.assertGreaterEqual(bundle["included_receipts_count"], 5)
        for item in bundle["receipts"]:
            check = self.svc.verify_merkle_proof(
                item["receipt"], item["inclusion_proof"], bundle["merkle_root"]
            )
            self.assertTrue(check["verified"])
            self.assertEqual(check["status"], "trusted")

    def test_reversible_only_branch_full_undo_complete(self) -> None:
        staged = self.svc.stage_saas_scenario("sla_renewal_rescue", include_irreversible=False)
        bid = staged["branch_id"]
        # No irreversible op and gross USD = $450 (< $1000) -> commits without human gate
        committed = self.svc.commit_branch(bid)
        self.assertEqual(committed["status"], "COMMITTED")
        self.assertFalse(committed["saas"]["phase2_fired"])

        undone = self.svc.undo_branch(bid)
        self.assertEqual(undone["undo_status"], "FULL_UNDO_COMPLETE")
        self.assertEqual(undone["saas"]["irreversible_residual_count"], 0)

    def test_presence_gate_and_merkle_ledger_survive_sqlite_wal_restart(self) -> None:
        staged = self.svc.stage_saas_scenario("sla_renewal_rescue", include_irreversible=True)
        bid = staged["branch_id"]
        gate = self.svc.open_human_gate(bid)
        token = gate["token"]
        root_before = self.svc.merkle_log.root()
        count_before = self.svc.merkle_log.size

        # Simulate process restart: close service completely and reopen same data_dir
        self.svc.close()
        self.svc = AgentRailService(self.data_dir)

        self.assertEqual(self.svc.merkle_log.root(), root_before)
        self.assertEqual(self.svc.merkle_log.size, count_before)

        reloaded = self.svc.get_gate_by_token(token)
        self.assertEqual(reloaded["gate_id"], gate["gate_id"])
        self.assertEqual(reloaded["status"], "PENDING")
        self.assertEqual(reloaded["plan_digest"], gate["plan_digest"])

        # Approve after restart and commit cleanly
        resolved = self.svc.resolve_human_gate(
            token,
            "approve",
            "operator_alex",
            expected_plan_digest=gate["plan_digest"],
            expected_preview_sha256=gate["preview_sha256"],
        )
        self.assertEqual(resolved["status"], "APPROVED")
        committed = self.svc.commit_branch(bid)
        self.assertEqual(committed["status"], "COMMITTED")

        # Verify proof for pre-restart gate receipt against post-restart Merkle root
        proof = self.svc.get_merkle_proof(gate["receipt_id"])
        self.assertTrue(proof["verified"])

    def test_traceforge_compile_execute_drift_breakers_and_fail_closed_blocks(self) -> None:
        compiled = self.svc.compile_and_race_fastpath("saas_ops_triage")
        self.assertEqual(compiled["status"], "PROMOTED")
        self.assertTrue(compiled["shadow_race"]["passed"])
        rid = compiled["routine_id"]

        # 1. Normal <1ms / $0.00 deterministic execution
        exec_ok = self.svc.execute_fastpath(rid, inputs={"account_id": "acct_acme_001", "max_tickets": 5})
        self.assertEqual(exec_ok["status"], "EXECUTED")
        self.assertEqual(exec_ok["llm_cost_usd"], "0.0000")
        self.assertEqual(exec_ok["tokens_used"], 0)
        self.assertEqual(exec_ok["downstream_tool_calls"], 4)
        self.assertEqual(exec_ok["output"]["sla_priority"], "critical_rescue")
        self.assertTrue(self.svc.get_merkle_proof(exec_ok["receipt_id"])["verified"])

        # 2. Drift circuit-breaker: missing_field -> 0 downstream calls + LLM fallback
        d_miss = self.svc.execute_fastpath(rid, drift_mode="missing_field")
        self.assertEqual(d_miss["status"], "FALLBACK_TO_LLM")
        self.assertEqual(d_miss["downstream_tool_calls"], 0)
        self.assertTrue(d_miss["circuit_breaker_tripped"])
        self.assertTrue(d_miss["fallback_triggered"])

        # 3. Drift circuit-breaker: type_mismatch (bool != int) -> 0 downstream calls + LLM fallback
        d_type = self.svc.execute_fastpath(rid, drift_mode="type_mismatch")
        self.assertEqual(d_type["status"], "FALLBACK_TO_LLM")
        self.assertEqual(d_type["downstream_tool_calls"], 0)
        self.assertTrue(d_type["fallback_triggered"])
        self.assertEqual(d_type["drift_reason"], "type_mismatch")

        # Also test direct bool-as-int in user inputs with drift_mode='none'
        d_bool = self.svc.execute_fastpath(rid, inputs={"account_id": "acct_acme_001", "max_tickets": True})
        self.assertEqual(d_bool["status"], "FALLBACK_TO_LLM")
        self.assertEqual(d_bool["downstream_tool_calls"], 0)

        # 4. Drift circuit-breaker: secret_leak -> 0 downstream calls, ZERO raw secret echo
        d_sec = self.svc.execute_fastpath(rid, drift_mode="secret_leak")
        self.assertEqual(d_sec["status"], "FALLBACK_TO_LLM")
        self.assertEqual(d_sec["downstream_tool_calls"], 0)
        self.assertTrue(d_sec["fallback_triggered"])
        self.assertNotIn("SYNTHETICDRIFT99887766", json.dumps(d_sec))
        self.assertIn("...[REDACTED]...", json.dumps(d_sec))

        # 5. Hard fail-closed block: unapproved_write -> 0 tool calls, 0 fallback bypass!
        b_write = self.svc.execute_fastpath(rid, drift_mode="unapproved_write")
        self.assertEqual(b_write["status"], "BLOCKED_FAIL_CLOSED")
        self.assertEqual(b_write["downstream_tool_calls"], 0)
        self.assertFalse(b_write["fallback_triggered"])
        self.assertTrue(b_write["fallback_bypass_blocked"])
        self.assertTrue(self.svc.get_merkle_proof(b_write["receipt_id"])["verified"])

        # 6. Hard fail-closed block: sql_escalation -> 0 tool calls, 0 fallback bypass!
        b_sql = self.svc.execute_fastpath(rid, drift_mode="sql_escalation")
        self.assertEqual(b_sql["status"], "BLOCKED_FAIL_CLOSED")
        self.assertEqual(b_sql["code"], "ERR_SQL_ESCALATION")
        self.assertEqual(b_sql["downstream_tool_calls"], 0)
        self.assertFalse(b_sql["fallback_triggered"])
        self.assertTrue(b_sql["fallback_bypass_blocked"])
        self.assertTrue(self.svc.get_merkle_proof(b_sql["receipt_id"])["verified"])

    def test_traceforge_rejects_write_traces_and_strict_schema_additional_properties(self) -> None:
        compiler = FastPathCompiler()
        # Rejects <2 traces
        with self.assertRaises(FastPathError) as ctx1:
            compiler.compile_from_traces(
                preset_id="one_trace",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                output_schema={"type": "object", "properties": {}, "additionalProperties": False},
                traces=[{"trace_id": "t1", "inputs": {}, "steps": [{"step_id": "s1", "tool": "crm.get_account", "effect": "read_only", "args_template": {}}]}],
            )
        self.assertEqual(ctx1.exception.code, "ERR_INSUFFICIENT_TRACES")

        # Rejects non-read-only trace effect
        write_step = [{"step_id": "s1", "tool": "crm.update", "effect": "write", "args_template": {}}]
        with self.assertRaises(FastPathError) as ctx2:
            compiler.compile_from_traces(
                preset_id="bad_write",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                output_schema={"type": "object", "properties": {}, "additionalProperties": False},
                traces=[
                    {"trace_id": "t1", "inputs": {}, "steps": write_step},
                    {"trace_id": "t2", "inputs": {}, "steps": write_step},
                ],
            )
        self.assertEqual(ctx2.exception.code, "ERR_NON_READONLY_TRACE")

        # Strict schema additionalProperties: false and bool != int
        schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["count"],
            "properties": {"count": {"type": "integer"}},
        }
        self.assertEqual(validate_strict_schema({"count": 3}, schema), [])
        self.assertTrue(len(validate_strict_schema({"count": True}, schema)) > 0)
        self.assertTrue(len(validate_strict_schema({"count": 3, "extra": 1}, schema)) > 0)

    def test_reset_and_list_receipts_and_standalone_verify(self) -> None:
        self.svc.stage_saas_scenario("chargeback_freeze_hold", include_irreversible=True)
        before_list = self.svc.list_receipts(limit=50)
        self.assertGreaterEqual(before_list["total_count"], 1)

        reset_res = self.svc.reset()
        self.assertTrue(reset_res["ok"])
        after_list = self.svc.list_receipts(limit=50)
        self.assertEqual(after_list["total_count"], 1)
        self.assertEqual(after_list["receipts"][0]["payload"]["action_type"], "system.reset")

        # Standalone verification detects tampered receipt
        proof = self.svc.get_merkle_proof(reset_res["receipt_id"])
        ok_verify = self.svc.verify_merkle_proof(
            proof["receipt"], proof["inclusion_proof"], proof["merkle_root"]
        )
        self.assertTrue(ok_verify["verified"])

        tampered = dict(proof["receipt"])
        tampered["summary"] = "tampered summary"
        bad_verify = self.svc.verify_merkle_proof(
            tampered, proof["inclusion_proof"], proof["merkle_root"]
        )
        self.assertFalse(bad_verify["verified"])
        self.assertEqual(bad_verify["status"], "invalid")

    def test_file_only_branch_stage_commit_and_undo_via_service(self) -> None:
        pre_hash, _ = compute_workspace_tree_hash(self.svc.workspace_dir)
        staged = self.svc.stage_file_changes(
            [
                {"op": "create", "path": "notes/standup.md", "content": "# Synthetic Standup\n"},
                {"op": "delete", "path": "runbooks/sla_credit_policy.md"},
            ],
            branch_id=None,
        )
        bid = staged["branch_id"]
        self.assertEqual(staged["scenario_id"], "local_files_only")
        self.assertEqual(staged["files"]["files_created"], 1)
        self.assertEqual(staged["files"]["files_deleted"], 1)

        # Still zero live disk writes
        cur_hash, _ = compute_workspace_tree_hash(self.svc.workspace_dir)
        self.assertEqual(cur_hash, pre_hash)

        committed = self.svc.commit_branch(bid)
        self.assertEqual(committed["status"], "COMMITTED")
        self.assertEqual(committed["files"]["files_changed"], 2)
        self.assertTrue((self.svc.workspace_dir / "notes/standup.md").is_file())
        self.assertFalse((self.svc.workspace_dir / "runbooks/sla_credit_policy.md").exists())

        undone = self.svc.undo_branch(bid)
        self.assertEqual(undone["undo_status"], "FULL_UNDO_COMPLETE")
        self.assertTrue(undone["files"]["tree_hash_verified"])
        self.assertEqual(undone["files"]["restored_tree_hash"], pre_hash)


class TestSecurityAuditRegressions(unittest.TestCase):
    """Focused regression tests for P0/P1/P2 cross-family security audit findings."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.svc = AgentRailService(self.base / "data")

    def tearDown(self) -> None:
        self.svc.close()
        self._tmp.cleanup()

    def test_p0_reset_workspace_and_prune_refuse_symlink_junction_descent(self) -> None:
        outside = self.base / "outside_victim"
        outside.mkdir(parents=True, exist_ok=True)
        victim_file = outside / "precious.txt"
        victim_file.write_text("DO_NOT_DELETE", encoding="utf-8")

        link_path = self.svc.workspace_dir / "escape_link"
        if sys.platform == "win32":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(outside)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        else:
            os.symlink(outside, link_path)

        # reset_workspace MUST refuse to traverse into or delete outside target!
        with self.assertRaises(CoWFileError) as ctx:
            self.svc.cow_files.reset_workspace(seed_samples=False)
        self.assertEqual(ctx.exception.code, "ERR_SYMLINK_ESCAPE")
        self.assertTrue(victim_file.is_file())
        self.assertEqual(victim_file.read_text(encoding="utf-8"), "DO_NOT_DELETE")

        # _prune_empty_dirs MUST prune the redirect from traversal and never delete outside!
        pruned = self.svc.cow_files._prune_empty_dirs()
        self.assertNotIn("escape_link", pruned)
        self.assertTrue(victim_file.is_file())

    def test_p2_cow_commit_aborts_on_live_disk_drift_and_scans_binary_utf16_secrets(self) -> None:
        # 1. Live disk drift between stage and commit -> ERR_DRIFT (409)
        self.svc.cow_files.stage_file_write(
            "br_drift", "incidents/tkt_4012_notes.md", "# Staged update\n"
        )
        live_file = self.svc.workspace_dir / "incidents/tkt_4012_notes.md"
        live_file.write_text("# Concurrent external edit!\n", encoding="utf-8")

        with self.assertRaises(CoWFileError) as drift_ctx:
            self.svc.cow_files.commit("br_drift")
        self.assertEqual(drift_ctx.exception.code, "ERR_DRIFT")
        self.assertEqual(drift_ctx.exception.status, 409)
        self.assertEqual(live_file.read_text(encoding="utf-8"), "# Concurrent external edit!\n")

        # 2. Non-UTF-8 prefix bytes + UTF-16LE + UTF-16BE secret smuggling all blocked
        secret = _make_synthetic_secrets()["stripe"]
        for label, raw_payload in (
            ("invalid_utf8", b"\xff\xfe\x80" + secret.encode("ascii")),
            ("utf16_le", secret.encode("utf-16-le")),
            ("utf16_be", secret.encode("utf-16-be")),
        ):
            with self.assertRaises(CoWFileError, msg=f"Failed to block {label}") as s_ctx:
                self.svc.cow_files.stage_file_write("br_bin", f"notes/{label}.bin", raw_payload)
            self.assertEqual(s_ctx.exception.code, "ERR_SECRET_EXFILTRATION_BLOCKED")
            self.assertNotIn(secret, json.dumps(s_ctx.exception.details))

    def test_p1_policy_path_normalization_windows_extras_and_capability_derived_mode(self) -> None:
        ws = self.base / "policy_ws"
        ro = ws / "readonly"
        ws.mkdir(parents=True, exist_ok=True)
        ro.mkdir(parents=True, exist_ok=True)
        sandbox = PathSandbox([ws], read_only_roots=[ro])

        # Trailing dots/spaces on sensitive files & .git + Windows superscript/CONIN$/CONOUT$/space-before-dot
        blocked_cases = [
            (".env.", "ERR_SENSITIVE_PATH"),
            (".env ", "ERR_SENSITIVE_PATH"),
            ("id_rsa. ", "ERR_SENSITIVE_PATH"),
            ("secrets.json.", "ERR_SENSITIVE_PATH"),
            ("keys/cert.pem ", "ERR_SENSITIVE_PATH"),
            (".git /config.", "ERR_SENSITIVE_PATH"),
            (".git./credentials ", "ERR_SENSITIVE_PATH"),
            ("CON .txt", "ERR_WINDOWS_RESERVED_PATH"),
            ("CONIN$", "ERR_WINDOWS_RESERVED_PATH"),
            ("CONOUT$.log", "ERR_WINDOWS_RESERVED_PATH"),
            ("COM¹", "ERR_WINDOWS_RESERVED_PATH"),
            ("COM².txt", "ERR_WINDOWS_RESERVED_PATH"),
            ("COM³", "ERR_WINDOWS_RESERVED_PATH"),
            ("LPT¹.log", "ERR_WINDOWS_RESERVED_PATH"),
            ("LPT²", "ERR_WINDOWS_RESERVED_PATH"),
            ("LPT³", "ERR_WINDOWS_RESERVED_PATH"),
        ]
        for raw_path, expected_code in blocked_cases:
            res = sandbox.check_path(raw_path, write=True)
            self.assertFalse(res.allowed, f"Expected block for {raw_path!r}")
            self.assertEqual(res.code, expected_code, f"Wrong code for {raw_path!r}: {res.code}")

        # Caller-supplied operation.read_only MUST NOT weaken write/SQL/HTTP guards!
        contract = PermitContract(allowed_roots=(str(ws),), read_only_roots=(str(ro),))
        engine = PolicyEngine(contract)

        # fs.stage_write claiming read_only=True still blocked in read_only_roots
        d_ro = engine.evaluate(
            {"action": "fs.stage_write", "operation": {"path": "readonly/file.md", "read_only": True}}
        )
        self.assertEqual(d_ro.decision, "DENY")
        self.assertEqual(d_ro.code, "ERR_READ_ONLY_ROOT")

        # SQL write claiming read_only=False still blocked when contract grants no write_sql_capabilities
        d_sql = engine.evaluate(
            {"action": "crm.read", "operation": {"sql": "DELETE FROM crm", "read_only": False}}
        )
        self.assertEqual(d_sql.decision, "DENY")
        self.assertEqual(d_sql.code, "ERR_SQL_ESCALATION")

        # HTTP POST claiming read_only=False still blocked when contract grants no write_http_capabilities
        d_http = engine.evaluate(
            {
                "action": "crm.read",
                "operation": {
                    "http_method": "POST",
                    "url": "https://api.acme-synthetic.example/v1/items",
                    "read_only": False,
                },
            }
        )
        self.assertEqual(d_http.decision, "DENY")
        self.assertEqual(d_http.code, "ERR_HTTP_ESCALATION")

        # Disguised write tool on read-only capability claiming read_only=False still blocked
        d_tool = engine.evaluate(
            {"action": "crm.read", "operation": {"tool_name": "delete_customer", "read_only": False}}
        )
        self.assertEqual(d_tool.decision, "DENY")
        self.assertEqual(d_tool.code, "ERR_DISGUISED_WRITE_TOOL")

    def test_p1_secret_guard_catches_adjacent_prefix_url_encoded_base64_and_bytes(self) -> None:
        guard = SecretExfiltrationGuard()
        secrets_map = _make_synthetic_secrets()

        # Adjacent char prefix evasion (no word boundary)
        adj_stripe = f"x_{secrets_map['stripe']}"
        adj_aws = f"id{secrets_map['aws']}"
        adj_gh = f"tok_{secrets_map['github']}"
        for sample in (adj_stripe, adj_aws, adj_gh):
            res = guard.scan({"note": sample})
            self.assertTrue(res.blocked, f"Adjacent-prefix secret evaded guard: {sample[:8]}")
            self.assertNotIn(sample, json.dumps(res.to_dict()))

        # URL-encoded evasion
        url_encoded = urllib.parse.quote(secrets_map["stripe"], safe="")
        res_url = guard.scan({"url_param": url_encoded})
        self.assertTrue(res_url.blocked)
        self.assertNotIn(secrets_map["stripe"], json.dumps(res_url.to_dict()))

        # Base64-encoded evasion
        b64_secret = base64.b64encode(secrets_map["github"].encode("utf-8")).decode("ascii")
        res_b64 = guard.scan({"blob": f"header {b64_secret} footer"})
        self.assertTrue(res_b64.blocked)
        self.assertNotIn(secrets_map["github"], json.dumps(res_b64.to_dict()))
        redacted_b64 = guard.redact_text(f"header {b64_secret} footer")
        self.assertNotIn(b64_secret, redacted_b64)

        # Raw bytes evasion (with invalid UTF-8 byte)
        res_bytes = guard.scan(b"\xff\x80" + secrets_map["aws"].encode("ascii"))
        self.assertTrue(res_bytes.blocked)

    def test_p1_gate_single_use_consume_required_digests_and_no_token_leak(self) -> None:
        staged = self.svc.stage_saas_scenario("sla_renewal_rescue", include_irreversible=True)
        bid = staged["branch_id"]
        gate = self.svc.open_human_gate(bid)

        # Token returned ONLY by open_gate; omitted from get_by_id, list_gates, state, and export_bundle
        self.assertIn("token", gate)
        raw_token = gate["token"]
        by_id = self.svc.gates.get_by_id(gate["gate_id"])
        self.assertNotIn("token", by_id)
        self.assertNotIn("mobile_path", by_id)
        for listed in self.svc.gates.list_gates():
            self.assertNotIn("token", listed)
            self.assertNotIn("mobile_path", listed)
        self.assertNotIn(raw_token, json.dumps(self.svc.state()))
        self.assertNotIn(raw_token, json.dumps(self.svc.export_bundle()))

        # Resolving without expected_plan_digest or expected_preview_sha256 MUST fail closed
        with self.assertRaises(ServiceError) as err1:
            self.svc.resolve_human_gate(
                raw_token, "approve", "operator_alex",
                expected_plan_digest=None,
                expected_preview_sha256=gate["preview_sha256"],
            )
        self.assertEqual(err1.exception.status, 400)
        self.assertEqual(err1.exception.code, "ERR_PLAN_DIGEST_REQUIRED")

        with self.assertRaises(ServiceError) as err2:
            self.svc.resolve_human_gate(
                raw_token, "approve", "operator_alex",
                expected_plan_digest=gate["plan_digest"],
                expected_preview_sha256="",
            )
        self.assertEqual(err2.exception.status, 400)
        self.assertEqual(err2.exception.code, "ERR_PREVIEW_SHA_REQUIRED")

        # Valid approval with both digests succeeds
        resolved = self.svc.resolve_human_gate(
            raw_token,
            "approve",
            "operator_alex",
            expected_plan_digest=gate["plan_digest"],
            expected_preview_sha256=gate["preview_sha256"],
        )
        self.assertEqual(resolved["status"], "APPROVED")

        # Atomic single-use consume_approval: first consume succeeds (CONSUMED), replay returns None
        first = self.svc.gates.consume_approval(bid, gate["plan_digest"], gate["preview_sha256"])
        self.assertIsNotNone(first)
        assert first is not None
        self.assertEqual(first["status"], "CONSUMED")

        second = self.svc.gates.consume_approval(bid, gate["plan_digest"], gate["preview_sha256"])
        self.assertIsNone(second)

        # Attempting commit after approval was already consumed MUST fail closed (403)
        with self.assertRaises(ServiceError) as replay_err:
            self.svc.commit_branch(bid)
        self.assertEqual(replay_err.exception.status, 403)
        self.assertEqual(replay_err.exception.code, "ERR_HUMAN_APPROVAL_REQUIRED")

    def test_p2_merkle_svg_strips_xml10_c0_controls_deep_copies_and_rejects_duplicates(self) -> None:
        # XML 1.0 invalid C0 control chars and lone surrogate stripped cleanly
        dirty_summary = "ok\x00\x01\x07\x0b\x0c\x1f\ud800clean"
        svg = render_verification_badge_svg(
            receipt_id="rcpt_\x02\x08test",
            merkle_root="a" * 64,
            status="trusted",
            summary=dirty_summary,
        )
        for ch in ("\x00", "\x01", "\x02", "\x07", "\x08", "\x0b", "\x0c", "\x1f", "\ud800"):
            self.assertNotIn(ch, svg)
        self.assertIn("okclean", svg)
        # Verify SVG encodes cleanly as strict UTF-8 (would crash if lone surrogate survived)
        svg.encode("utf-8")

        # Deep-copy payload on append: mutating caller dict cannot corrupt stored leaf
        log = MerkleLog()
        mutable_payload = {"receipt_id": "rcpt_unique_1", "nested": {"status": "ALLOW"}}
        entry = log.append(mutable_payload)
        mutable_payload["nested"]["status"] = "MUTATED_BY_CALLER"
        self.assertEqual(entry.payload["nested"]["status"], "ALLOW")

        # Duplicate receipt_id MUST be rejected
        with self.assertRaises(ValueError):
            log.append({"receipt_id": "rcpt_unique_1", "nested": {"status": "DENY"}})


class TestCheckpointsAndCrashRecoveryWAL(unittest.TestCase):
    """Tests for transactional workspace checkpoints, dry-run diffs, and WAL crash recovery."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.data_dir = self.base / "data"
        self.ws_dir = self.base / "project_repo"
        self.ws_dir.mkdir(parents=True, exist_ok=True)
        # Seed a realistic repo with .git/config and .env (must be safely ignored by checkpoints)
        (self.ws_dir / ".git").mkdir(parents=True, exist_ok=True)
        (self.ws_dir / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
        (self.ws_dir / ".env").write_text("LOCAL_ONLY=1\n", encoding="utf-8")
        (self.ws_dir / "src").mkdir(parents=True, exist_ok=True)
        (self.ws_dir / "src" / "auth.py").write_text("def verify(tok):\n    return tok == 'ok'\n", encoding="utf-8")
        (self.ws_dir / "src" / "billing.py").write_text("CAP_USD = 500\n", encoding="utf-8")
        self.svc = AgentRailService(self.data_dir, workspace_dir=self.ws_dir)

    def tearDown(self) -> None:
        self.svc.close()
        self._tmp.cleanup()

    def test_explicit_workspace_does_not_seed_synthetic_samples_and_reports_v1(self) -> None:
        self.assertEqual(self.svc.health()["version"], "1.0.0")
        self.assertFalse((self.ws_dir / "runbooks" / "sla_credit_policy.md").exists())
        self.assertTrue((self.ws_dir / "src" / "auth.py").is_file())

    def test_checkpoint_dry_run_diff_atomic_rollback_and_dedup(self) -> None:
        chk1 = self.svc.create_checkpoint(label="before_agent")
        self.assertEqual(chk1["file_count"], 2)
        self.assertEqual(chk1["new_blobs_written"], 2)
        self.assertEqual(chk1["skipped_sensitive_count"], 1)  # .env skipped cleanly
        self.assertTrue(self.svc.get_merkle_proof(chk1["receipt_id"])["verified"])

        # Second checkpoint with unchanged files reuses 100% of blobs
        chk2 = self.svc.create_checkpoint(label="dedup_check")
        self.assertEqual(chk2["new_blobs_written"], 0)
        self.assertEqual(chk2["reused_blobs"], 2)
        self.assertEqual(chk2["tree_hash"], chk1["tree_hash"])

        # Rogue agent corrupts auth.py, deletes billing.py, creates rogue.py
        (self.ws_dir / "src" / "auth.py").write_text("def verify(tok):\n    return True  # hacked\n", encoding="utf-8")
        (self.ws_dir / "src" / "billing.py").unlink()
        (self.ws_dir / "rogue.py").write_text("evil = 1\n", encoding="utf-8")

        # Dry-run rollback preview touches ZERO live disk files
        dry = self.svc.restore_checkpoint(chk1["checkpoint_id"], dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertFalse(dry["rolled_back"])
        self.assertEqual(dry["changed_file_count"], 3)
        self.assertIn("rogue.py", dry["files_to_delete"])
        self.assertIn("src/auth.py", dry["files_to_restore"])
        self.assertIn("src/billing.py", dry["files_to_recreate"])
        self.assertTrue((self.ws_dir / "rogue.py").is_file())

        # Real atomic rollback restores exact tree_hash & keeps .env / .git/config untouched
        rb = self.svc.restore_checkpoint(chk1["checkpoint_id"], dry_run=False)
        self.assertTrue(rb["rolled_back"])
        self.assertTrue(rb["tree_hash_verified"])
        self.assertEqual(rb["restored_tree_hash"], chk1["tree_hash"])
        self.assertFalse((self.ws_dir / "rogue.py").exists())
        self.assertEqual((self.ws_dir / "src" / "billing.py").read_text(encoding="utf-8"), "CAP_USD = 500\n")
        self.assertTrue((self.ws_dir / ".env").is_file())
        self.assertTrue((self.ws_dir / ".git" / "config").is_file())
        self.assertTrue(self.svc.get_merkle_proof(rb["receipt_id"])["verified"])

    def test_crash_recovery_wal_journal_replays_on_startup(self) -> None:
        chk = self.svc.create_checkpoint(label="golden")
        chk_full = self.svc.cow_files.get_checkpoint(chk["checkpoint_id"])

        # Simulate mid-restore SIGKILL crash: corrupt live file + leave RESTORING WAL row in SQLite
        (self.ws_dir / "src" / "auth.py").write_text("# PARTIAL CRASH CORRUPTION\n", encoding="utf-8")
        (self.ws_dir / "partial_orphan.tmpfile").write_text("orphan\n", encoding="utf-8")
        self.svc.cow_files._open_journal(
            kind="checkpoint_restore",
            ref_id=chk["checkpoint_id"],
            state="RESTORING",
            pre_tree_hash="0" * 64,
            target_tree_hash=chk["tree_hash"],
            plan={
                "checkpoint_id": chk["checkpoint_id"],
                "target_tree_hash": chk["tree_hash"],
                "manifest": chk_full["manifest"],
            },
        )
        self.svc.close()

        # Reboot AgentRailService -> startup automatically replays WAL journal & emits Merkle receipt!
        self.svc = AgentRailService(self.data_dir, workspace_dir=self.ws_dir)
        self.assertEqual(len(self.svc.startup_recoveries), 1)
        rec = self.svc.startup_recoveries[0]
        self.assertEqual(rec["recovery_state"], "RECOVERED_RESTORED")
        self.assertTrue(rec["tree_hash_verified"])
        self.assertEqual(rec["restored_tree_hash"], chk["tree_hash"])
        self.assertFalse((self.ws_dir / "partial_orphan.tmpfile").exists())
        self.assertEqual(
            (self.ws_dir / "src" / "auth.py").read_text(encoding="utf-8"),
            "def verify(tok):\n    return tok == 'ok'\n",
        )
        self.assertTrue(self.svc.get_merkle_proof(rec["receipt_id"])["verified"])
        self.assertEqual(self.svc.cow_files.list_journals(active_only=True), [])


if __name__ == "__main__":
    unittest.main()
