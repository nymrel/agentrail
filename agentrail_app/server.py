"""Hardened loopback-first HTTP server for Nymrel AgentRail Studio, REST API, and Mobile Pager.

Security invariants:
- Binds strictly to loopback (`127.0.0.1` default). Refuses non-loopback binds
  unless BOTH `--allow-non-loopback` AND a non-empty `--auth-token` are supplied.
- Validates `Host` header against strict loopback allowlist (`127.0.0.1`,
  `localhost`, `[::1]`) -> HTTP 403 on DNS rebinding attempts.
- Validates `Origin` and `Sec-Fetch-Site` (`same-origin` / `none` only) on
  state-changing requests -> HTTP 403 on CSRF attempts.
- Enforces `Content-Type: application/json` (`415`) on POST with body, caps body
  at 256 KiB (`413`), enforces 30s socket timeout, sets `Connection: close` with
  graceful `shutdown(SHUT_WR)` half-close on errors so Windows TCP never resets
  mid-read.
- Applies strict CSP (`default-src 'self'; script-src 'self'; style-src 'self';
  img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`)
  on Studio/API responses and `Content-Security-Policy: sandbox` on SVG badges.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import signal
import socket
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .core.service import AgentRailService, ServiceError

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 4314
MAX_BODY_BYTES = 256 * 1024  # 256 KiB
SOCKET_TIMEOUT_SECONDS = 30.0
LOOPBACK_HOSTNAMES: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

STUDIO_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)
SVG_BADGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox"

WEB_DIR = Path(__file__).resolve().parent / "web"
_TOKEN_PATH_RE = re.compile(r"^[A-Za-z0-9_-]{4,128}$")
_STATIC_ASSETS: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/pager.js": ("pager.js", "application/javascript; charset=utf-8"),
}


def is_loopback_host(host: str) -> bool:
    """Return True iff *host* is strictly a loopback hostname or IP address."""
    cleaned = str(host or "").strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _parse_host_header(raw_host: str | None) -> tuple[str | None, int | None]:
    """Parse HTTP Host header strictly into (hostname, optional_port)."""
    if not raw_host or not isinstance(raw_host, str):
        return None, None
    value = raw_host.strip()
    if not value or any(ch in value for ch in (" ", "\t", "\r", "\n", "/", "\\", "@", "?", "#")):
        return None, None

    if value.startswith("["):
        end_idx = value.find("]")
        if end_idx == -1:
            return None, None
        hostname = value[1:end_idx].lower()
        rest = value[end_idx + 1 :]
        if not rest:
            return hostname, None
        if not rest.startswith(":"):
            return None, None
        port_str = rest[1:]
        if not port_str.isdigit():
            return None, None
        port = int(port_str)
        if port < 1 or port > 65535:
            return None, None
        return hostname, port

    if value.count(":") > 1:
        return None, None
    if ":" in value:
        hostname, port_str = value.split(":", 1)
        if not hostname or not port_str.isdigit():
            return None, None
        port = int(port_str)
        if port < 1 or port > 65535:
            return None, None
        return hostname.lower(), port
    return value.lower(), None


def _parse_origin_header(raw_origin: str) -> tuple[str | None, str | None, int | None]:
    """Parse HTTP Origin header strictly into (scheme, hostname, port)."""
    value = raw_origin.strip()
    if not value or value.lower() == "null":
        return None, None, None
    if any(ch in value for ch in (" ", "\t", "\r", "\n")):
        return None, None, None
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in ("http", "https"):
        return None, None, None
    if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return None, None, None
    host = (parsed.hostname or "").lower()
    if not host:
        return None, None, None
    try:
        port = parsed.port
    except ValueError:
        return None, None, None
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return parsed.scheme, host, port


class AgentRailHTTPServer(ThreadingHTTPServer):
    """Hardened threaded HTTP server holding shared AgentRailService and security policy."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        service: AgentRailService,
        *,
        allow_non_loopback: bool = False,
        auth_token: str = "",
        public_hosts: tuple[str, ...] = (),
        web_dir: Path = WEB_DIR,
    ) -> None:
        host = server_address[0]
        token = str(auth_token or "").strip()
        if not is_loopback_host(host):
            if not allow_non_loopback or not token:
                raise ValueError(
                    "Refusing to bind non-loopback address without BOTH "
                    "--allow-non-loopback and a non-empty --auth-token."
                )

        if ":" in host and not host.startswith("["):
            self.address_family = socket.AF_INET6

        self.service = service
        self.bind_host = host
        self.allow_non_loopback = bool(allow_non_loopback)
        self.auth_token = token
        allowed = set(LOOPBACK_HOSTNAMES)
        bound_clean = host.strip("[]").lower()
        if allow_non_loopback and bound_clean not in ("0.0.0.0", "::"):
            allowed.add(bound_clean)
        for ph in public_hosts:
            cleaned = str(ph or "").strip().strip("[]").lower()
            if cleaned and cleaned not in ("*", "0.0.0.0", "::"):
                allowed.add(cleaned)
        self.allowed_hosts: frozenset[str] = frozenset(allowed)
        self.web_dir = Path(web_dir)
        super().__init__(server_address, AgentRailRequestHandler)

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    @property
    def base_url(self) -> str:
        host = self.bind_host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.bound_port}"


class AgentRailRequestHandler(BaseHTTPRequestHandler):
    """Hardened HTTP/1.1 handler for Studio UI, Mobile Pager, and REST API."""

    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT_SECONDS
    server: AgentRailHTTPServer

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(SOCKET_TIMEOUT_SECONDS)

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy per-request stderr logs while keeping stdio clean for subprocess tests.
        return

    # ------------------------------------------------------------------
    # Response helpers with graceful half-close for Windows TCP safety
    # ------------------------------------------------------------------

    def _graceful_half_close(self) -> None:
        """Flush FIN via SHUT_WR and drain small unread client buffer to prevent Windows TCP RST."""
        try:
            self.wfile.flush()
        except OSError:
            pass
        try:
            self.connection.shutdown(socket.SHUT_WR)
        except OSError:
            return
        try:
            prev_timeout = self.connection.gettimeout()
            self.connection.settimeout(0.15)
            drained = 0
            max_drain = 512 * 1024
            while drained < max_drain:
                chunk = self.connection.recv(8192)
                if not chunk:
                    break
                drained += len(chunk)
            if prev_timeout is not None:
                self.connection.settimeout(prev_timeout)
        except OSError:
            pass

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        csp: str = STUDIO_CSP,
        extra_headers: dict[str, str] | None = None,
        graceful_close: bool = False,
    ) -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD" and body:
            try:
                self.wfile.write(body)
            except OSError:
                return
        if graceful_close or status in (400, 413, 415):
            self._graceful_half_close()

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
        graceful_close: bool = False,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(
            status,
            body,
            "application/json; charset=utf-8",
            csp=STUDIO_CSP,
            extra_headers=extra_headers,
            graceful_close=graceful_close,
        )

    def _send_error_json(
        self,
        status: int,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        safe_msg = self.server.service.secret_guard.redact_text(str(message))
        safe_details = self.server.service.secret_guard.redact_payload(details or {})
        self._send_json(
            status,
            {
                "error": {
                    "code": code,
                    "message": safe_msg,
                    "status": int(status),
                    "details": safe_details,
                }
            },
            extra_headers=extra_headers,
            graceful_close=status in (400, 403, 413, 415),
        )

    # ------------------------------------------------------------------
    # Security guards: Host, CSRF (Origin / Sec-Fetch-Site), Auth, Body
    # ------------------------------------------------------------------

    def _validate_host(self) -> bool:
        hostname, _port = _parse_host_header(self.headers.get("Host"))
        if hostname is None:
            self._send_error_json(
                403,
                "ERR_DNS_REBINDING_BLOCKED",
                "Missing or malformed Host header blocked by loopback DNS rebinding guard.",
            )
            return False

        if not self.server.allow_non_loopback:
            if hostname not in LOOPBACK_HOSTNAMES:
                self._send_error_json(
                    403,
                    "ERR_DNS_REBINDING_BLOCKED",
                    "Host header is not in the loopback allowlist.",
                )
                return False
            return True

        # Even on wildcard binds (--allow-non-loopback), require explicit allowlisted Host.
        if hostname not in self.server.allowed_hosts:
            self._send_error_json(
                403,
                "ERR_DNS_REBINDING_BLOCKED",
                "Host header is not in the explicit server host allowlist.",
            )
            return False
        return True

    def _validate_csrf(self) -> bool:
        sec_fetch_site = self.headers.get("Sec-Fetch-Site")
        if sec_fetch_site is not None:
            sfs = sec_fetch_site.strip().lower()
            if sfs not in ("same-origin", "none"):
                self._send_error_json(
                    403,
                    "ERR_CSRF_BLOCKED",
                    "Cross-site browser request blocked by Sec-Fetch-Site guard.",
                )
                return False

        raw_origin = self.headers.get("Origin")
        if raw_origin is not None:
            _scheme, origin_host, origin_port = _parse_origin_header(raw_origin)
            if origin_host is None or origin_port is None:
                self._send_error_json(
                    403,
                    "ERR_CSRF_BLOCKED",
                    "Invalid or null Origin header blocked by CSRF guard.",
                )
                return False

            if not self.server.allow_non_loopback:
                if origin_host not in LOOPBACK_HOSTNAMES:
                    self._send_error_json(
                        403,
                        "ERR_CSRF_BLOCKED",
                        "Non-loopback Origin header blocked by CSRF guard.",
                    )
                    return False
                if origin_port != self.server.bound_port:
                    self._send_error_json(
                        403,
                        "ERR_CSRF_BLOCKED",
                        "Cross-port Origin header blocked by CSRF guard.",
                    )
                    return False
            else:
                # Compare Origin strictly against the server's configured host allowlist (never arbitrary Host).
                if origin_host not in self.server.allowed_hosts:
                    self._send_error_json(
                        403,
                        "ERR_CSRF_BLOCKED",
                        "Origin host is not in the explicit server allowlist.",
                    )
                    return False
                if origin_port != self.server.bound_port:
                    self._send_error_json(
                        403,
                        "ERR_CSRF_BLOCKED",
                        "Mismatched Origin port blocked by CSRF guard.",
                    )
                    return False
        return True

    def _validate_auth(self, path: str) -> bool:
        expected_token = self.server.auth_token
        if not expected_token:
            return True
        # Require auth on every route except exact fixed static Studio files and /h/<token> pager HTML.
        if path in _STATIC_ASSETS or path.startswith("/h/"):
            return True
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            self._send_error_json(
                401,
                "ERR_UNAUTHORIZED",
                "Bearer authentication token required.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return False
        provided = auth_header[7:].strip()
        if not provided or not hmac.compare_digest(provided, expected_token):
            self._send_error_json(
                401,
                "ERR_UNAUTHORIZED",
                "Invalid bearer authentication token.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return False
        return True

    def _read_json_body(self) -> dict[str, Any] | None:
        """Read and validate bounded JSON request body; returns None if error response was sent."""
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding is not None and transfer_encoding.strip():
            self._send_error_json(
                400,
                "ERR_UNSUPPORTED_TRANSFER_ENCODING",
                "Chunked or custom Transfer-Encoding is not supported; send Content-Length.",
            )
            return None

        raw_cl = self.headers.get("Content-Length")
        content_length = 0
        if raw_cl is not None:
            cl_str = raw_cl.strip()
            if not cl_str or not re.fullmatch(r"[0-9]+", cl_str):
                self._send_error_json(
                    400,
                    "ERR_INVALID_CONTENT_LENGTH",
                    "Content-Length must be a non-negative integer.",
                )
                return None
            content_length = int(cl_str)

        if content_length > MAX_BODY_BYTES:
            self._send_error_json(
                413,
                "ERR_PAYLOAD_TOO_LARGE",
                f"Request body exceeds maximum allowed size of {MAX_BODY_BYTES} bytes.",
            )
            return None

        raw_ct = self.headers.get("Content-Type")
        media_type = raw_ct.split(";", 1)[0].strip().lower() if raw_ct else ""
        if content_length > 0:
            if media_type != "application/json":
                self._send_error_json(
                    415,
                    "ERR_UNSUPPORTED_MEDIA_TYPE",
                    "POST requests with a body require Content-Type: application/json.",
                )
                return None
        elif raw_ct is not None and media_type and media_type != "application/json":
            self._send_error_json(
                415,
                "ERR_UNSUPPORTED_MEDIA_TYPE",
                "Unsupported Content-Type; expected application/json.",
            )
            return None

        if content_length == 0:
            return {}

        try:
            raw_bytes = self.rfile.read(content_length)
        except (TimeoutError, socket.timeout):
            self._send_error_json(408, "ERR_REQUEST_TIMEOUT", "Timed out reading request body.")
            return None
        except OSError:
            self._send_error_json(400, "ERR_READ_FAILED", "Failed reading request body.")
            return None

        if len(raw_bytes) > MAX_BODY_BYTES:
            self._send_error_json(
                413,
                "ERR_PAYLOAD_TOO_LARGE",
                f"Request body exceeds maximum allowed size of {MAX_BODY_BYTES} bytes.",
            )
            return None

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            self._send_error_json(400, "ERR_INVALID_UTF8", "Request body must be valid UTF-8.")
            return None

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            self._send_error_json(400, "ERR_INVALID_JSON", "Request body must be valid JSON.")
            return None

        if not isinstance(parsed, dict):
            self._send_error_json(400, "ERR_INVALID_JSON_OBJECT", "JSON request body must be an object.")
            return None
        return parsed

    # ------------------------------------------------------------------
    # Static file serving
    # ------------------------------------------------------------------

    def _serve_web_file(self, filename: str, content_type: str) -> None:
        target = (self.server.web_dir / filename).resolve()
        web_root = self.server.web_dir.resolve()
        try:
            target.relative_to(web_root)
        except ValueError:
            self._send_error_json(404, "ERR_NOT_FOUND", "Asset not found.")
            return
        if not target.is_file():
            self._send_error_json(404, "ERR_NOT_FOUND", "Asset not found.")
            return
        self._send_bytes(200, target.read_bytes(), content_type, csp=STUDIO_CSP)

    # ------------------------------------------------------------------
    # HTTP method dispatchers
    # ------------------------------------------------------------------

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_HEAD(self) -> None:
        self._handle_request("HEAD")

    def do_POST(self) -> None:
        self._handle_request("POST")

    def do_PUT(self) -> None:
        self._reject_method()

    def do_PATCH(self) -> None:
        self._reject_method()

    def do_DELETE(self) -> None:
        self._reject_method()

    def do_OPTIONS(self) -> None:
        self._reject_method()

    def _reject_method(self) -> None:
        if not self._validate_host():
            return
        self._send_error_json(405, "ERR_METHOD_NOT_ALLOWED", "HTTP method not allowed.")

    def _handle_request(self, method: str) -> None:
        if not self._validate_host():
            return

        parsed = urllib.parse.urlsplit(self.path)
        raw_path = parsed.path or "/"
        # P0 defense: reject percent-encoded paths before auth and routing so /%61pi/... cannot bypass auth.
        if "%" in raw_path:
            self._send_error_json(
                400,
                "ERR_PERCENT_ENCODED_PATH_REJECTED",
                "Percent-encoded request paths are rejected.",
            )
            return
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        if method == "POST":
            if not self._validate_csrf():
                return

        if not self._validate_auth(raw_path):
            return

        try:
            if method in ("GET", "HEAD"):
                self._dispatch_get(raw_path, query)
            elif method == "POST":
                body = self._read_json_body()
                if body is None:
                    return
                self._dispatch_post(raw_path, body)
            else:
                self._send_error_json(405, "ERR_METHOD_NOT_ALLOWED", "HTTP method not allowed.")
        except ServiceError as exc:
            self._send_error_json(exc.status, exc.code, exc.message, details=exc.details)
        except Exception:
            self._send_error_json(500, "ERR_INTERNAL", "Internal server error.")

    def _dispatch_get(self, path: str, query: dict[str, list[str]]) -> None:
        svc = self.server.service

        # Static Web Studio assets
        if path in _STATIC_ASSETS:
            fname, ctype = _STATIC_ASSETS[path]
            self._serve_web_file(fname, ctype)
            return

        # Responsive Mobile Tap-to-Approve Pager: GET /h/{token}
        if path.startswith("/h/"):
            token = urllib.parse.unquote(path[3:])
            if "/" in token or not _TOKEN_PATH_RE.fullmatch(token):
                self._send_error_json(404, "ERR_GATE_NOT_FOUND", "Invalid mobile approval token path.")
                return
            self._serve_web_file("pager.html", "text/html; charset=utf-8")
            return

        if path == "/api/health":
            self._send_json(200, svc.health())
            return

        if path == "/api/state":
            self._send_json(200, svc.state())
            return

        if path == "/api/receipts":
            limit = 50
            if "limit" in query and query["limit"]:
                raw_limit = query["limit"][0].strip()
                if not re.fullmatch(r"[0-9]+", raw_limit):
                    raise ServiceError("ERR_INVALID_LIMIT", "Query parameter 'limit' must be a positive integer.", status=400)
                limit = int(raw_limit)
            self._send_json(200, svc.list_receipts(limit=limit))
            return

        if path == "/api/bundle":
            self._send_json(200, svc.export_bundle())
            return

        if path == "/api/checkpoints":
            self._send_json(200, svc.list_checkpoints())
            return

        # Dynamic GET segments
        parts = [urllib.parse.unquote(seg) for seg in path.strip("/").split("/") if seg]

        # GET /api/branches/{id}/diff | /api/branches/{id}/bundle
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "branches":
            branch_id = parts[2]
            action = parts[3]
            if action == "diff":
                self._send_json(200, svc.preview_diff(branch_id))
                return
            if action == "bundle":
                self._send_json(200, svc.export_bundle(branch_id=branch_id))
                return

        # GET /api/checkpoints/{id}/diff
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "checkpoints" and parts[3] == "diff":
            self._send_json(200, svc.preview_checkpoint_diff(parts[2]))
            return

        # GET /api/human-gate/{token}
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "human-gate":
            token = parts[2]
            self._send_json(200, svc.get_gate_by_token(token))
            return

        # GET /api/receipts/{id}/proof | /api/receipts/{id}/badge.svg
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "receipts":
            receipt_id = parts[2]
            action = parts[3]
            if action == "proof":
                self._send_json(200, svc.get_merkle_proof(receipt_id))
                return
            if action == "badge.svg":
                proof_data = svc.get_merkle_proof(receipt_id)
                svg_bytes = str(proof_data["svg_badge"]).encode("utf-8")
                self._send_bytes(
                    200,
                    svg_bytes,
                    "image/svg+xml; charset=utf-8",
                    csp=SVG_BADGE_CSP,
                )
                return

        self._send_error_json(404, "ERR_NOT_FOUND", "Endpoint not found.")

    def _dispatch_post(self, path: str, body: dict[str, Any]) -> None:
        svc = self.server.service

        if path == "/api/reset":
            self._send_json(200, svc.reset())
            return

        if path == "/api/checkpoints":
            label = str(body.get("label", ""))
            self._send_json(200, svc.create_checkpoint(label=label))
            return

        if path == "/api/recovery/replay":
            self._send_json(200, svc.recover_journals())
            return

        if path == "/api/policy/check":
            self._send_json(200, svc.policy_check(body))
            return

        if path == "/api/branches/stage-saas":
            scenario_id = str(body.get("scenario_id", "sla_renewal_rescue"))
            include_irreversible = bool(body.get("include_irreversible", True))
            self._send_json(
                200,
                svc.stage_saas_scenario(
                    scenario_id=scenario_id,
                    include_irreversible=include_irreversible,
                ),
            )
            return

        if path == "/api/branches/stage-files":
            branch_id_val = body.get("branch_id", body.get("branchId"))
            branch_id = str(branch_id_val).strip() if isinstance(branch_id_val, str) and branch_id_val.strip() else None
            if "changes" in body:
                changes = body["changes"]
            elif "files" in body:
                changes = body["files"]
            elif "path" in body or "rel_path" in body:
                changes = [
                    {
                        "op": body.get("op", "update"),
                        "path": body.get("path", body.get("rel_path")),
                        "content": body.get("content", ""),
                    }
                ]
            else:
                changes = []
            self._send_json(200, svc.stage_file_changes(changes=changes, branch_id=branch_id))
            return

        if path == "/api/fastpath/compile":
            preset_id = str(body.get("preset_id", "saas_ops_triage"))
            self._send_json(200, svc.compile_and_race_fastpath(preset_id=preset_id))
            return

        if path == "/api/fastpath/execute":
            routine_id = str(body.get("routine_id", "")).strip()
            if not routine_id:
                raise ServiceError("ERR_ROUTINE_ID_REQUIRED", "routine_id is required.", status=400)
            inputs = body.get("inputs")
            if inputs is not None and not isinstance(inputs, dict):
                raise ServiceError("ERR_INVALID_INPUTS", "inputs must be a JSON object when provided.", status=400)
            drift_mode = str(body.get("drift_mode", "none"))
            self._send_json(
                200,
                svc.execute_fastpath(routine_id=routine_id, inputs=inputs, drift_mode=drift_mode),
            )
            return

        if path == "/api/receipts/verify":
            if "receipt" in body:
                receipt = body["receipt"]
                proof = body.get("proof")
                if proof is None:
                    proof = body.get("inclusion_proof", [])
                expected_root = str(
                    body.get("expected_root")
                    or body.get("merkle_root")
                    or body.get("root")
                    or ""
                )
                self._send_json(
                    200,
                    svc.verify_merkle_proof(
                        receipt=receipt,
                        proof=proof,
                        expected_root=expected_root,
                    ),
                )
                return
            if "receipt_id" in body:
                proof_data = svc.get_merkle_proof(str(body["receipt_id"]))
                expected_root = str(body.get("expected_root") or proof_data["merkle_root"])
                self._send_json(
                    200,
                    svc.verify_merkle_proof(
                        receipt=proof_data["receipt"],
                        proof=proof_data["inclusion_proof"],
                        expected_root=expected_root,
                    ),
                )
                return
            raise ServiceError("ERR_INVALID_RECEIPT", "receipt or receipt_id is required.", status=400)

        parts = [urllib.parse.unquote(seg) for seg in path.strip("/").split("/") if seg]

        # POST /api/branches/{id}/{action}
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "branches":
            branch_id = parts[2]
            action = parts[3]
            if action == "inject-drift":
                kind = str(body.get("kind", "non_conflicting"))
                self._send_json(200, svc.inject_drift(branch_id, kind=kind))
                return
            if action == "rebase":
                self._send_json(200, svc.rebase_branch(branch_id))
                return
            if action == "inject-fault":
                kind = str(body.get("kind", "phase1_outage"))
                self._send_json(200, svc.inject_fault(branch_id, kind=kind))
                return
            if action == "human-gate":
                reason = str(body.get("reason", "Phase-2 irreversible action approval"))
                mode = str(body.get("mode", "approve"))
                ttl_raw = body.get("ttl_seconds", 900)
                if isinstance(ttl_raw, bool) or not isinstance(ttl_raw, int):
                    raise ServiceError("ERR_INVALID_TTL", "ttl_seconds must be an integer.", status=400)
                self._send_json(
                    200,
                    svc.open_human_gate(
                        branch_id,
                        reason=reason,
                        mode=mode,
                        ttl_seconds=ttl_raw,
                    ),
                )
                return
            if action == "commit":
                self._send_json(200, svc.commit_branch(branch_id))
                return
            if action == "undo":
                self._send_json(200, svc.undo_branch(branch_id))
                return

        # POST /api/checkpoints/{id}/rollback
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "checkpoints" and parts[3] == "rollback":
            dry_run = bool(body.get("dry_run", False))
            self._send_json(200, svc.restore_checkpoint(parts[2], dry_run=dry_run))
            return

        # POST /api/human-gate/{token}/resolve
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "human-gate" and parts[3] == "resolve":
            token = parts[2]
            auto_approve = bool(body.get("auto_approve", False))
            actor_kind = body.get("actor_kind")
            if actor_kind is not None and str(actor_kind).strip().lower() != "human":
                auto_approve = True
            decision = str(body.get("decision", ""))
            approver = str(body.get("approver", ""))
            quote = str(body.get("quote", ""))
            expected_plan_digest = body.get("expected_plan_digest")
            expected_preview_sha256 = body.get("expected_preview_sha256")
            self._send_json(
                200,
                svc.resolve_human_gate(
                    token=token,
                    decision=decision,
                    approver=approver,
                    quote=quote,
                    expected_plan_digest=expected_plan_digest,
                    expected_preview_sha256=expected_preview_sha256,
                    auto_approve=auto_approve,
                ),
            )
            return

        self._send_error_json(404, "ERR_NOT_FOUND", "Endpoint not found.")


def create_server(
    service: AgentRailService,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    allow_non_loopback: bool = False,
    auth_token: str = "",
    public_hosts: tuple[str, ...] = (),
    web_dir: Path = WEB_DIR,
) -> AgentRailHTTPServer:
    """Create a configured, hardened AgentRailHTTPServer bound to (host, port)."""
    return AgentRailHTTPServer(
        (host, int(port)),
        service,
        allow_non_loopback=allow_non_loopback,
        auth_token=auth_token,
        public_hosts=public_hosts,
        web_dir=web_dir,
    )


def serve(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    data_dir: Path | str | None = None,
    workspace_dir: Path | str | None = None,
    allow_non_loopback: bool = False,
    auth_token: str = "",
    public_hosts: tuple[str, ...] = (),
) -> int:
    """Start the AgentRail HTTP Studio & REST API server and block until interrupted."""
    resolved_data = Path(data_dir or os.environ.get("AGENTRAIL_DATA_DIR") or ".agentrail-data")
    resolved_ws = Path(workspace_dir) if workspace_dir else None
    effective_token = str(auth_token or os.environ.get("AGENTRAIL_AUTH_TOKEN") or "").strip()

    service = AgentRailService(resolved_data, workspace_dir=resolved_ws)
    try:
        httpd = create_server(
            service,
            host=host,
            port=port,
            allow_non_loopback=allow_non_loopback,
            auth_token=effective_token,
            public_hosts=public_hosts,
        )
    except ValueError as exc:
        service.close()
        sys.stderr.write(f"ERROR: {exc}\n")
        sys.stderr.flush()
        return 2

    def _handle_stop(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, _handle_stop)
    except (ValueError, OSError):
        pass

    print(f"AgentRail listening on {httpd.base_url}", flush=True)
    try:
        httpd.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            httpd.server_close()
        finally:
            service.close()
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentrail-server",
        description="Run the hardened loopback-first Nymrel AgentRail HTTP Studio & REST API server.",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind host (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT}, 0 for ephemeral)")
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Directory for SQLite WAL state and CoW object store (default: AGENTRAIL_DATA_DIR or .agentrail-data)",
    )
    parser.add_argument("--workspace-dir", default=None, help="Optional CoW sandbox workspace directory override")
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Explicitly allow binding a non-loopback interface (requires --auth-token)",
    )
    parser.add_argument(
        "--auth-token",
        default="",
        help="Bearer auth token required on /api/* (mandatory with --allow-non-loopback)",
    )
    parser.add_argument(
        "--public-host",
        action="append",
        default=[],
        help="Explicitly allowlisted hostname for Host/Origin checks when using --allow-non-loopback (repeatable)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return serve(
        host=args.host,
        port=args.port,
        data_dir=args.data_dir,
        workspace_dir=args.workspace_dir,
        allow_non_loopback=args.allow_non_loopback,
        auth_token=args.auth_token,
        public_hosts=tuple(args.public_host or ()),
    )


if __name__ == "__main__":
    raise SystemExit(main())
