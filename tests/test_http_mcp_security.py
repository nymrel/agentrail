"""Hardened HTTP server, Mobile Pager, MCP stdio framing & CLI security test suite.

Zero third-party dependencies. All synthetic credentials are assembled dynamically
so zero contiguous credential literals appear in source files.
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from agentrail_app.__main__ import main as cli_main
from agentrail_app.core.service import AgentRailService
from agentrail_app.mcp_server import MAX_FRAME_BYTES, TOOL_DEFINITIONS
from agentrail_app.server import MAX_BODY_BYTES, create_server

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_synthetic_secret() -> str:
    return "".join(["sk", "_live_", "SYNTHETICTESTSUITE99887766"])


def _raw_http_exchange(
    host: str,
    port: int,
    raw_request: bytes,
) -> tuple[int, dict[str, str], bytes]:
    """Send raw HTTP/1.1 bytes over TCP and parse status, lowercased headers, and body."""
    with socket.create_connection((host, port), timeout=10.0) as sock:
        sock.sendall(raw_request)
        chunks: list[bytes] = []
        while True:
            try:
                data = sock.recv(65536)
            except ConnectionResetError:
                raise AssertionError("Unexpected TCP ConnectionResetError before response completed")
            if not data:
                break
            chunks.append(data)
    raw_resp = b"".join(chunks)
    header_blob, sep, body = raw_resp.partition(b"\r\n\r\n")
    if not sep:
        raise AssertionError(f"Malformed HTTP response without header separator: {raw_resp[:200]!r}")
    lines = header_blob.decode("iso-8859-1").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, body


def _frame_mcp(payload: dict[str, Any]) -> bytes:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded


def _read_mcp_content_length_response(stream: Any) -> dict[str, Any]:
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if not line:
            raise AssertionError("Unexpected EOF reading MCP Content-Length headers")
        if line in (b"\r\n", b"\n"):
            break
        k, v = line.decode("ascii").split(":", 1)
        headers[k.strip().lower()] = v.strip()
    length = int(headers["content-length"])
    body = stream.read(length)
    assert len(body) == length, f"Short MCP read: expected {length}, got {len(body)}"
    return json.loads(body.decode("utf-8"))


class TestHTTPServerSecurityAndRoutes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentrail-http-")
        self.data_dir = Path(self._tmp.name) / "data"
        self.service = AgentRailService(self.data_dir)
        self.httpd = create_server(self.service, host="127.0.0.1", port=0)
        self.port = self.httpd.bound_port
        self._thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=5.0)
        self.service.close()
        self._tmp.cleanup()

    def _http(
        self,
        method: str,
        path: str,
        *,
        body: bytes | dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10.0)
        req_headers: dict[str, str] = {}
        payload_bytes: bytes | None = None
        if isinstance(body, dict):
            payload_bytes = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        elif isinstance(body, bytes):
            payload_bytes = body
        if headers:
            req_headers.update(headers)
        try:
            conn.request(method, path, body=payload_bytes, headers=req_headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            resp_body = resp.read()
            return resp.status, resp_headers, resp_body
        finally:
            conn.close()

    def test_01_non_loopback_refused_without_opt_in_and_auth_token(self) -> None:
        with self.assertRaises(ValueError):
            create_server(self.service, host="0.0.0.0", port=0)
        with self.assertRaises(ValueError):
            create_server(self.service, host="0.0.0.0", port=0, allow_non_loopback=True, auth_token="")
        with self.assertRaises(ValueError):
            create_server(self.service, host="0.0.0.0", port=0, allow_non_loopback=False, auth_token="secret-token")

        # Loopback with auth token enforces Bearer auth on /api/*
        authed = create_server(self.service, host="127.0.0.1", port=0, auth_token="test-bearer-123")
        t = threading.Thread(target=authed.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            status_no_auth, _, _ = _raw_http_exchange(
                "127.0.0.1",
                authed.bound_port,
                f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{authed.bound_port}\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(status_no_auth, 401)

            status_ok, _, body_ok = _raw_http_exchange(
                "127.0.0.1",
                authed.bound_port,
                (
                    f"GET /api/health HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{authed.bound_port}\r\n"
                    f"Authorization: Bearer test-bearer-123\r\n\r\n"
                ).encode("ascii"),
            )
            self.assertEqual(status_ok, 200)
            self.assertTrue(json.loads(body_ok.decode("utf-8"))["ok"])
        finally:
            authed.shutdown()
            authed.server_close()
            t.join(timeout=5.0)

    def test_02_dns_rebinding_host_header_blocked_403(self) -> None:
        for bad_host in (
            f"evil.example:{self.port}",
            f"127.0.0.1.attacker.test:{self.port}",
            f"localhost@evil.test:{self.port}",
            "192.168.1.50:4314",
        ):
            status, headers, body = _raw_http_exchange(
                "127.0.0.1",
                self.port,
                f"GET /api/health HTTP/1.1\r\nHost: {bad_host}\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(status, 403, f"Expected 403 for Host={bad_host}")
            self.assertEqual(headers.get("connection"), "close")
            self.assertEqual(json.loads(body.decode("utf-8"))["error"]["code"], "ERR_DNS_REBINDING_BLOCKED")

        # Valid loopback hosts succeed
        for good_host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}"):
            status, _, _ = _raw_http_exchange(
                "127.0.0.1",
                self.port,
                f"GET /api/health HTTP/1.1\r\nHost: {good_host}\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(status, 200, f"Expected 200 for Host={good_host}")

    def test_03_csrf_origin_and_sec_fetch_site_blocked_403(self) -> None:
        # Cross-site Sec-Fetch-Site blocked
        status, _, body = self._http(
            "POST",
            "/api/reset",
            body={},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body.decode("utf-8"))["error"]["code"], "ERR_CSRF_BLOCKED")

        # same-site blocked (strict same-origin / none only)
        status, _, _ = self._http(
            "POST",
            "/api/reset",
            body={},
            headers={"Sec-Fetch-Site": "same-site"},
        )
        self.assertEqual(status, 403)

        # Evil Origin, null Origin, and cross-port localhost Origin all blocked
        for bad_origin in (
            "https://evil.example",
            "null",
            f"http://127.0.0.1:{self.port + 1 if self.port < 65535 else self.port - 1}",
        ):
            status, _, _ = self._http(
                "POST",
                "/api/reset",
                body={},
                headers={"Origin": bad_origin},
            )
            self.assertEqual(status, 403, f"Expected 403 for Origin={bad_origin}")

        # Exact same-origin + Sec-Fetch-Site: same-origin allowed
        status, _, body = self._http(
            "POST",
            "/api/reset",
            body={},
            headers={
                "Origin": f"http://127.0.0.1:{self.port}",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body.decode("utf-8"))["ok"])

    def test_04_unsupported_media_type_415_and_connection_close(self) -> None:
        status, headers, body = self._http(
            "POST",
            "/api/policy/check",
            body=b"plain text payload",
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(status, 415)
        self.assertEqual(headers.get("connection"), "close")
        self.assertEqual(json.loads(body.decode("utf-8"))["error"]["code"], "ERR_UNSUPPORTED_MEDIA_TYPE")

        status_form, headers_form, _ = self._http(
            "POST",
            "/api/policy/check",
            body=b"a=1&b=2",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status_form, 415)
        self.assertEqual(headers_form.get("connection"), "close")

    def test_05_oversized_body_413_without_windows_tcp_reset(self) -> None:
        oversized = b'{"pad":"' + (b"A" * (MAX_BODY_BYTES + 4096)) + b'"}'
        req = (
            f"POST /api/policy/check HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(oversized)}\r\n"
            f"\r\n"
        ).encode("ascii") + oversized

        status, headers, body = _raw_http_exchange("127.0.0.1", self.port, req)
        self.assertEqual(status, 413)
        self.assertEqual(headers.get("connection"), "close")
        self.assertEqual(json.loads(body.decode("utf-8"))["error"]["code"], "ERR_PAYLOAD_TOO_LARGE")

    def test_06_malformed_json_and_negative_content_length_400(self) -> None:
        status, headers, body = self._http(
            "POST",
            "/api/policy/check",
            body=b"{not-valid-json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(headers.get("connection"), "close")
        self.assertEqual(json.loads(body.decode("utf-8"))["error"]["code"], "ERR_INVALID_JSON")

        # Negative Content-Length rejected cleanly
        raw_neg = (
            f"POST /api/policy/check HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: -5\r\n\r\n"
        ).encode("ascii")
        status_neg, headers_neg, body_neg = _raw_http_exchange("127.0.0.1", self.port, raw_neg)
        self.assertEqual(status_neg, 400)
        self.assertEqual(headers_neg.get("connection"), "close")
        self.assertEqual(json.loads(body_neg.decode("utf-8"))["error"]["code"], "ERR_INVALID_CONTENT_LENGTH")

    def test_07_static_studio_assets_and_strict_csp_headers(self) -> None:
        for path, expected_ct_prefix in (
            ("/", "text/html"),
            ("/styles.css", "text/css"),
            ("/app.js", "application/javascript"),
            ("/pager.js", "application/javascript"),
        ):
            status, headers, body = self._http("GET", path)
            self.assertEqual(status, 200, f"GET {path} failed")
            self.assertTrue(headers.get("content-type", "").startswith(expected_ct_prefix))
            csp = headers.get("content-security-policy", "")
            self.assertIn("default-src 'self'", csp)
            self.assertIn("script-src 'self'", csp)
            self.assertIn("style-src 'self'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertEqual(headers.get("x-content-type-options"), "nosniff")
            self.assertGreater(len(body), 50)

    def test_08_full_http_7in1_lifecycle_pager_auto_approve_403_and_badge_svg(self) -> None:
        # 1. Policy check with synthetic secret -> DENY with 0 secret echo
        secret = _make_synthetic_secret()
        st, _, raw = self._http(
            "POST",
            "/api/policy/check",
            body={"action": "comms.send_email", "operation": {"body": f"key={secret}"}},
        )
        self.assertEqual(st, 200)
        self.assertNotIn(secret, raw.decode("utf-8"))
        self.assertEqual(json.loads(raw.decode("utf-8"))["decision"], "DENY")

        # 2. Stage SaaS + CoW files (both list and shorthand)
        st, _, raw = self._http(
            "POST",
            "/api/branches/stage-saas",
            body={"scenario_id": "sla_renewal_rescue", "include_irreversible": True},
        )
        self.assertEqual(st, 200)
        branch_id = json.loads(raw.decode("utf-8"))["branch_id"]

        st, _, raw = self._http(
            "POST",
            "/api/branches/stage-files",
            body={"branch_id": branch_id, "path": "config.json", "op": "create", "content": '{"cap": 650}\n'},
        )
        self.assertEqual(st, 200)
        diff_res = json.loads(raw.decode("utf-8"))
        self.assertEqual(diff_res["files"]["staged_count"], 1)

        # 3. Preview diff
        st, _, raw = self._http("GET", f"/api/branches/{branch_id}/diff")
        self.assertEqual(st, 200)
        diff_data = json.loads(raw.decode("utf-8"))

        # 4. Open human gate + fetch /h/{token} HTML pager + GET /api/human-gate/{token}
        st, _, raw = self._http("POST", f"/api/branches/{branch_id}/human-gate", body={"reason": "Test gate"})
        self.assertEqual(st, 200)
        gate = json.loads(raw.decode("utf-8"))
        token = gate["token"]

        st_html, hdr_html, body_html = self._http("GET", f"/h/{token}")
        self.assertEqual(st_html, 200)
        self.assertTrue(hdr_html.get("content-type", "").startswith("text/html"))
        self.assertIn(b"/pager.js", body_html)

        st_g, _, raw_g = self._http("GET", f"/api/human-gate/{token}")
        self.assertEqual(st_g, 200)
        self.assertEqual(json.loads(raw_g.decode("utf-8"))["status"], "PENDING")

        # 5. auto_approve=True -> 403 & actor_kind="agent" -> 403
        st_auto, _, raw_auto = self._http(
            "POST",
            f"/api/human-gate/{token}/resolve",
            body={"decision": "approve", "approver": "bot", "auto_approve": True},
        )
        self.assertEqual(st_auto, 403)
        self.assertEqual(json.loads(raw_auto.decode("utf-8"))["error"]["code"], "AUTO_APPROVE_FORBIDDEN")

        st_agent, _, _ = self._http(
            "POST",
            f"/api/human-gate/{token}/resolve",
            body={"decision": "approve", "approver": "bot", "actor_kind": "agent"},
        )
        self.assertEqual(st_agent, 403)

        # 6. Legitimate human approval -> commit -> undo
        st_ap, _, raw_ap = self._http(
            "POST",
            f"/api/human-gate/{token}/resolve",
            body={
                "decision": "approve",
                "actor_kind": "human",
                "approver": "operator_qa",
                "expected_plan_digest": diff_data["plan_digest"],
                "expected_preview_sha256": diff_data["preview_sha256"],
            },
        )
        self.assertEqual(st_ap, 200)
        self.assertEqual(json.loads(raw_ap.decode("utf-8"))["status"], "APPROVED")

        st_c, _, raw_c = self._http("POST", f"/api/branches/{branch_id}/commit", body={})
        self.assertEqual(st_c, 200)
        commit_data = json.loads(raw_c.decode("utf-8"))
        self.assertEqual(commit_data["status"], "COMMITTED")
        commit_rcpt = commit_data["receipt_id"]

        st_u, _, raw_u = self._http("POST", f"/api/branches/{branch_id}/undo", body={})
        self.assertEqual(st_u, 200)
        undo_data = json.loads(raw_u.decode("utf-8"))
        self.assertEqual(undo_data["undo_status"], "PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL")
        self.assertTrue(undo_data["files"]["tree_hash_verified"])

        # 7. Fast-path compile & execute
        st_fc, _, raw_fc = self._http("POST", "/api/fastpath/compile", body={"preset_id": "saas_ops_triage"})
        self.assertEqual(st_fc, 200)
        routine_id = json.loads(raw_fc.decode("utf-8"))["routine_id"]

        st_fe, _, raw_fe = self._http(
            "POST",
            "/api/fastpath/execute",
            body={"routine_id": routine_id, "inputs": {"account_id": "acct_acme_001", "max_tickets": 5}},
        )
        self.assertEqual(st_fe, 200)
        self.assertEqual(json.loads(raw_fe.decode("utf-8"))["status"], "EXECUTED")

        # 8. Receipts, Merkle proof, verify, badge.svg (with CSP: sandbox!), and bundles
        st_rcpts, _, raw_rcpts = self._http("GET", "/api/receipts?limit=25")
        self.assertEqual(st_rcpts, 200)
        self.assertGreaterEqual(json.loads(raw_rcpts.decode("utf-8"))["total_count"], 5)

        st_pf, _, raw_pf = self._http("GET", f"/api/receipts/{commit_rcpt}/proof")
        self.assertEqual(st_pf, 200)
        pf_data = json.loads(raw_pf.decode("utf-8"))
        self.assertTrue(pf_data["verified"])

        st_ver, _, raw_ver = self._http(
            "POST",
            "/api/receipts/verify",
            body={
                "receipt": pf_data["receipt"],
                "proof": pf_data["inclusion_proof"],
                "expected_root": pf_data["merkle_root"],
            },
        )
        self.assertEqual(st_ver, 200)
        self.assertTrue(json.loads(raw_ver.decode("utf-8"))["verified"])

        st_svg, hdr_svg, body_svg = self._http("GET", f"/api/receipts/{commit_rcpt}/badge.svg")
        self.assertEqual(st_svg, 200)
        self.assertEqual(hdr_svg.get("content-type"), "image/svg+xml; charset=utf-8")
        self.assertEqual(
            hdr_svg.get("content-security-policy"),
            "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        )
        self.assertIn(b"<svg", body_svg)
        self.assertIn(b"TRUSTED", body_svg)

        # P0 regression: percent-encoded paths (e.g., /%61pi/...) are rejected before auth/routing
        st_pct, _, raw_pct = self._http("GET", "/%61pi/health")
        self.assertEqual(st_pct, 400)
        self.assertEqual(json.loads(raw_pct.decode("utf-8"))["error"]["code"], "ERR_PERCENT_ENCODED_PATH_REJECTED")

        st_b1, _, raw_b1 = self._http("GET", "/api/bundle")
        self.assertEqual(st_b1, 200)
        self.assertIn("bundle_sha256", json.loads(raw_b1.decode("utf-8")))

        st_b2, _, raw_b2 = self._http("GET", f"/api/branches/{branch_id}/bundle")
        self.assertEqual(st_b2, 200)
        self.assertEqual(json.loads(raw_b2.decode("utf-8"))["branch_id"], branch_id)

        # 9. Workspace checkpoint, dry-run diff, rollback & crash-recovery replay HTTP endpoints
        st_ck, _, raw_ck = self._http("POST", "/api/checkpoints", body={"label": "http_test"})
        self.assertEqual(st_ck, 200)
        chk_id = json.loads(raw_ck.decode("utf-8"))["checkpoint_id"]

        st_ckl, _, raw_ckl = self._http("GET", "/api/checkpoints")
        self.assertEqual(st_ckl, 200)
        self.assertGreaterEqual(json.loads(raw_ckl.decode("utf-8"))["count"], 1)

        (self.service.workspace_dir / "incidents" / "tkt_4012_notes.md").write_text("# corrupted\n", encoding="utf-8")
        st_cd, _, raw_cd = self._http("GET", f"/api/checkpoints/{chk_id}/diff")
        self.assertEqual(st_cd, 200)
        self.assertFalse(json.loads(raw_cd.decode("utf-8"))["clean"])

        st_crb, _, raw_crb = self._http("POST", f"/api/checkpoints/{chk_id}/rollback", body={"dry_run": False})
        self.assertEqual(st_crb, 200)
        self.assertTrue(json.loads(raw_crb.decode("utf-8"))["tree_hash_verified"])

        st_rec, _, raw_rec = self._http("POST", "/api/recovery/replay", body={})
        self.assertEqual(st_rec, 200)
        self.assertEqual(json.loads(raw_rec.decode("utf-8"))["active_journals"], [])

    def test_09_drift_rebase_and_fault_injection_routes(self) -> None:
        st, _, raw = self._http(
            "POST",
            "/api/branches/stage-saas",
            body={"scenario_id": "sla_renewal_rescue", "include_irreversible": False},
        )
        self.assertEqual(st, 200)
        branch_id = json.loads(raw.decode("utf-8"))["branch_id"]

        st_d, _, raw_d = self._http(
            "POST",
            f"/api/branches/{branch_id}/inject-drift",
            body={"kind": "conflicting"},
        )
        self.assertEqual(st_d, 200)
        self.assertEqual(json.loads(raw_d.decode("utf-8"))["drift"]["drift_class"], "CONFLICTING_DRIFT")

        st_r, _, raw_r = self._http("POST", f"/api/branches/{branch_id}/rebase", body={})
        self.assertEqual(st_r, 200)
        self.assertEqual(json.loads(raw_r.decode("utf-8"))["new_drift_class"], "CLEAN")

        st_f, _, raw_f = self._http(
            "POST",
            f"/api/branches/{branch_id}/inject-fault",
            body={"kind": "phase1_outage"},
        )
        self.assertEqual(st_f, 200)
        self.assertEqual(json.loads(raw_f.decode("utf-8"))["fault_mode"], "phase1_outage")

        st_c, _, raw_c = self._http("POST", f"/api/branches/{branch_id}/commit", body={})
        self.assertEqual(st_c, 200)
        commit_res = json.loads(raw_c.decode("utf-8"))
        self.assertFalse(commit_res["ok"])
        self.assertFalse(commit_res["phase2_fired"])

    def test_10_ephemeral_port_zero_cli_prints_listening_url(self) -> None:
        with tempfile.TemporaryDirectory(prefix="agentrail-port0-") as tmp:
            proc = subprocess.Popen(
                [sys.executable, "-B", "-m", "agentrail_app.server", "--port", "0", "--data-dir", tmp],
                cwd=str(REPO_ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                line = proc.stdout.readline().strip()
                m = re.search(r"http://127\.0\.0\.1:(\d+)", line)
                self.assertIsNotNone(m, f"Expected listening URL on stdout, got: {line!r}")
                port = int(m.group(1))
                self.assertGreater(port, 0)

                status, _, body = _raw_http_exchange(
                    "127.0.0.1",
                    port,
                    f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"),
                )
                self.assertEqual(status, 200)
                self.assertTrue(json.loads(body.decode("utf-8"))["ok"])
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


class TestMCPStdioSecurityAndTools(unittest.TestCase):
    def _spawn_mcp(self, data_dir: Path) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [sys.executable, "-B", "-m", "agentrail_app.mcp_server", "--data-dir", str(data_dir)],
            cwd=str(REPO_ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def test_11_mcp_initialize_and_tools_list_matches_server_json_both_framings(self) -> None:
        manifest = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
        expected_tools = manifest["tools"]
        self.assertEqual(len(expected_tools), 14)
        self.assertEqual([t["name"] for t in TOOL_DEFINITIONS], expected_tools)

        with tempfile.TemporaryDirectory(prefix="agentrail-mcp-init-") as tmp:
            proc = self._spawn_mcp(Path(tmp) / "data")
            try:
                assert proc.stdin is not None and proc.stdout is not None
                # 1. NDJSON initialize + tools/list
                proc.stdin.write(
                    (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n").encode("utf-8")
                )
                proc.stdin.write(
                    (json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode("utf-8")
                )
                proc.stdin.write(
                    (json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n").encode("utf-8")
                )
                proc.stdin.flush()

                resp1 = json.loads(proc.stdout.readline().decode("utf-8"))
                self.assertEqual(resp1["id"], 1)
                self.assertEqual(resp1["result"]["serverInfo"]["name"], "nymrel-agentrail")

                resp2 = json.loads(proc.stdout.readline().decode("utf-8"))
                self.assertEqual(resp2["id"], 2)
                self.assertEqual([t["name"] for t in resp2["result"]["tools"]], expected_tools)

                # 2. Content-Length framing on the same live stream
                proc.stdin.write(_frame_mcp({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
                proc.stdin.flush()
                resp3 = _read_mcp_content_length_response(proc.stdout)
                self.assertEqual(resp3["id"], 3)
                self.assertEqual(len(resp3["result"]["tools"]), 14)
            finally:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_12_mcp_end_to_end_10_tools_workflow_and_auto_approve_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="agentrail-mcp-e2e-") as tmp:
            proc = self._spawn_mcp(Path(tmp) / "data")
            try:
                assert proc.stdin is not None and proc.stdout is not None
                req_id = 0

                def call(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
                    nonlocal req_id
                    req_id += 1
                    proc.stdin.write(
                        _frame_mcp(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": "tools/call",
                                "params": {"name": tool_name, "arguments": args},
                            }
                        )
                    )
                    proc.stdin.flush()
                    msg = _read_mcp_content_length_response(proc.stdout)
                    self.assertEqual(msg["id"], req_id)
                    return msg["result"]

                # 1. Policy check (secret zero-echo)
                secret = _make_synthetic_secret()
                r_pol = call(
                    "agentrail_policy_check",
                    {"action": "comms.send_email", "operation": {"body": f"token={secret}"}},
                )
                self.assertFalse(r_pol["isError"])
                self.assertNotIn(secret, r_pol["content"][0]["text"])
                self.assertEqual(r_pol["structuredContent"]["decision"], "DENY")

                # 2. Stage SaaS + Stage Files + Preview Diff
                r_saas = call("agentrail_stage_saas", {"scenario_id": "sla_renewal_rescue", "include_irreversible": True})
                branch_id = r_saas["structuredContent"]["branch_id"]

                r_files = call(
                    "agentrail_stage_files",
                    {"branch_id": branch_id, "path": "config.json", "op": "create", "content": '{"mcp": true}\n'},
                )
                self.assertFalse(r_files["isError"])

                r_diff = call("agentrail_preview_diff", {"branch_id": branch_id})
                diff_obj = r_diff["structuredContent"]

                # 3. Open human gate + refuse auto_approve=True + approve as human
                r_gate = call("agentrail_open_human_gate", {"branch_id": branch_id, "reason": "MCP e2e"})
                token = r_gate["structuredContent"]["token"]

                r_bad = call(
                    "agentrail_resolve_human_gate",
                    {"token": token, "decision": "approve", "approver": "bot", "auto_approve": True},
                )
                self.assertTrue(r_bad["isError"])
                self.assertEqual(r_bad["structuredContent"]["error"]["code"], "AUTO_APPROVE_FORBIDDEN")

                r_ok = call(
                    "agentrail_resolve_human_gate",
                    {
                        "token": token,
                        "decision": "approve",
                        "approver": "mcp_operator",
                        "actor_kind": "human",
                        "expected_plan_digest": diff_obj["plan_digest"],
                        "expected_preview_sha256": diff_obj["preview_sha256"],
                    },
                )
                self.assertFalse(r_ok["isError"])
                self.assertEqual(r_ok["structuredContent"]["status"], "APPROVED")

                # 4. Commit + Undo
                r_com = call("agentrail_commit", {"branch_id": branch_id})
                self.assertFalse(r_com["isError"])
                commit_rcpt = r_com["structuredContent"]["receipt_id"]

                r_undo = call("agentrail_undo", {"branch_id": branch_id})
                self.assertFalse(r_undo["isError"])
                self.assertTrue(r_undo["structuredContent"]["files"]["tree_hash_verified"])

                # 5. Compile & execute fastpath
                r_fp = call("agentrail_compile_fastpath", {"preset_id": "saas_ops_triage", "execute": True})
                self.assertFalse(r_fp["isError"])
                self.assertEqual(r_fp["structuredContent"]["execution"]["status"], "EXECUTED")

                # 6. Verify Merkle proof
                r_proof = call("agentrail_verify_merkle_proof", {"receipt_id": commit_rcpt})
                self.assertFalse(r_proof["isError"])
                self.assertTrue(r_proof["structuredContent"]["verified"])

                # 7. Workspace checkpoint, dry-run diff, rollback & journal recovery via MCP
                r_chk = call("agentrail_checkpoint_create", {"label": "mcp_chk"})
                self.assertFalse(r_chk["isError"])
                chk_id = r_chk["structuredContent"]["checkpoint_id"]

                r_cdiff = call("agentrail_checkpoint_diff", {"checkpoint_id": chk_id})
                self.assertFalse(r_cdiff["isError"])
                self.assertTrue(r_cdiff["structuredContent"]["clean"])

                r_crb = call("agentrail_checkpoint_rollback", {"checkpoint_id": chk_id, "dry_run": True})
                self.assertFalse(r_crb["isError"])
                self.assertTrue(r_crb["structuredContent"]["dry_run"])

                r_rec = call("agentrail_recover_journal", {})
                self.assertFalse(r_rec["isError"])
                self.assertEqual(r_rec["structuredContent"]["active_journals"], [])
            finally:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_13_mcp_malformed_negative_oversized_and_bad_utf8_content_length_non_crash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="agentrail-mcp-fuzz-") as tmp:
            proc = self._spawn_mcp(Path(tmp) / "data")
            try:
                assert proc.stdin is not None and proc.stdout is not None

                bad_frames = [
                    b"Content-Length: -42\r\n\r\n",
                    b"Content-Length: notanint\r\n\r\n",
                    f"Content-Length: {MAX_FRAME_BYTES + 100}\r\n\r\n".encode("ascii"),
                    b"Content-Length: 4\r\n\r\n\xff\xfe\xfd\xfc",
                    b"Content-Length: 7\r\n\r\n{broken",
                ]
                for idx, frame in enumerate(bad_frames):
                    proc.stdin.write(frame)
                    proc.stdin.flush()
                    resp = _read_mcp_content_length_response(proc.stdout)
                    self.assertIn("error", resp, f"Expected JSON-RPC error for frame #{idx}")
                    self.assertEqual(resp["error"]["code"], -32700, f"Expected -32700 for frame #{idx}")

                # Also verify invalid UTF-8 NDJSON line returns -32700 without crashing
                proc.stdin.write(b"\xff\xfe\xfd\n")
                proc.stdin.flush()
                nd_err = json.loads(proc.stdout.readline().decode("utf-8"))
                self.assertEqual(nd_err["error"]["code"], -32700)

                # Oversized NDJSON line > 1 MiB returns -32700 without crashing
                oversized_ndjson = b'{"x":"' + (b"B" * (MAX_FRAME_BYTES + 128)) + b'"}\n'
                proc.stdin.write(oversized_ndjson)
                proc.stdin.flush()
                nd_big_err = json.loads(proc.stdout.readline().decode("utf-8"))
                self.assertEqual(nd_big_err["error"]["code"], -32700)

                # Server MUST still be alive and handle a valid request cleanly!
                proc.stdin.write(_frame_mcp({"jsonrpc": "2.0", "id": 99, "method": "ping"}))
                proc.stdin.flush()
                alive_resp = _read_mcp_content_length_response(proc.stdout)
                self.assertEqual(alive_resp["id"], 99)
                self.assertEqual(alive_resp["result"], {})
                self.assertIsNone(proc.poll())
            finally:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_14_cli_verify_and_benchmark_subcommands(self) -> None:
        with tempfile.TemporaryDirectory(prefix="agentrail-cli-") as tmp:
            data_dir = Path(tmp) / "data"
            svc = AgentRailService(data_dir)
            try:
                svc.stage_saas_scenario()
                bundle = svc.export_bundle()
            finally:
                svc.close()

            bundle_path = Path(tmp) / "bundle.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            buf1 = io.StringIO()
            with contextlib.redirect_stdout(buf1):
                rc1 = cli_main(["verify", "--data-dir", str(data_dir), "--json"])
            self.assertEqual(rc1, 0)
            self.assertTrue(json.loads(buf1.getvalue())["verified"])

            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cli_main(["verify", "--bundle", str(bundle_path), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["verified"])

            # Tamper with bundle and assert verify returns non-zero
            tampered = dict(bundle)
            tampered["receipts"] = [dict(bundle["receipts"][0])]
            tampered["receipts"][0]["receipt"] = dict(tampered["receipts"][0]["receipt"], summary="TAMPERED")
            tampered_path = Path(tmp) / "tampered.json"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
            buf3 = io.StringIO()
            with contextlib.redirect_stdout(buf3):
                rc3 = cli_main(["verify", "--bundle", str(tampered_path), "--json"])
            self.assertEqual(rc3, 1)
            self.assertFalse(json.loads(buf3.getvalue())["verified"])

            buf4 = io.StringIO()
            with contextlib.redirect_stdout(buf4):
                rc4 = cli_main(["benchmark", "--iterations", "15", "--json"])
            self.assertEqual(rc4, 0)
            self.assertTrue(json.loads(buf4.getvalue())["all_gates_passed"])

            buf5 = io.StringIO()
            with contextlib.redirect_stdout(buf5):
                rc5 = cli_main(["checkpoint", "--data-dir", str(data_dir), "--label", "cli_chk", "--json"])
            self.assertEqual(rc5, 0)
            chk_id = json.loads(buf5.getvalue())["checkpoint_id"]

            buf6 = io.StringIO()
            with contextlib.redirect_stdout(buf6):
                rc6 = cli_main(["diff", chk_id, "--data-dir", str(data_dir), "--json"])
            self.assertEqual(rc6, 0)
            self.assertTrue(json.loads(buf6.getvalue())["clean"])

            buf7 = io.StringIO()
            with contextlib.redirect_stdout(buf7):
                rc7 = cli_main(["rollback", chk_id, "--data-dir", str(data_dir), "--json"])
            self.assertEqual(rc7, 0)
            self.assertTrue(json.loads(buf7.getvalue())["tree_hash_verified"])

            buf8 = io.StringIO()
            with contextlib.redirect_stdout(buf8):
                rc8 = cli_main(["recover", "--data-dir", str(data_dir), "--json"])
            self.assertEqual(rc8, 0)
            self.assertEqual(json.loads(buf8.getvalue())["active_journals"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
