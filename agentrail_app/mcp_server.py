"""Hardened MCP JSON-RPC 2.0 stdio server for Nymrel AgentRail.

Supports BOTH newline-delimited JSON (NDJSON) and LSP/MCP `Content-Length` framing,
caps frames strictly at 1 MiB (1,048,576 bytes), and returns clean JSON-RPC `-32700`
Parse Error without crashing on negative, non-integer, or oversized `Content-Length`
headers, invalid UTF-8 bytes, or malformed JSON.

Exposes all 14 canonical tools declared in `server.json`:
  1. agentrail_policy_check
  2. agentrail_stage_saas
  3. agentrail_stage_files
  4. agentrail_preview_diff
  5. agentrail_open_human_gate
  6. agentrail_resolve_human_gate
  7. agentrail_commit
  8. agentrail_undo
  9. agentrail_compile_fastpath
  10. agentrail_verify_merkle_proof
  11. agentrail_checkpoint_create
  12. agentrail_checkpoint_diff
  13. agentrail_checkpoint_rollback
  14. agentrail_recover_journal
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, BinaryIO

from .core.service import AgentRailService, ServiceError

SERVER_NAME = "nymrel-agentrail"
SERVER_VERSION = "1.0.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
MAX_FRAME_BYTES = 1048576  # 1 MiB hard cap
MAX_HEADER_LINE_BYTES = 8192
MAX_HEADER_COUNT = 32

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "agentrail_policy_check",
        "description": (
            "Evaluate an action envelope against PermitMesh deny-by-default policy, "
            "Decimal USD caps, PathSandbox, CommandGuard, and zero-echo secret exfil guard."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "Capability name (e.g. files.stage_write, comms.send_email)"},
                "capability": {"type": "string", "description": "Alias for action"},
                "operation": {"type": "object", "description": "Operation parameters (path, sql, command, body, url, etc.)"},
                "usd_amount": {"type": ["string", "number"], "description": "Optional USD exposure for this action"},
                "nonce": {"type": "string", "description": "Optional single-use replay protection nonce"},
                "fencing_generation": {"type": "integer", "description": "Optional fencing generation token"},
            },
            "additionalProperties": True,
        },
    },
    {
        "name": "agentrail_stage_saas",
        "description": (
            "Stage a synthetic multi-SaaS CoW transaction branch (Phase 1 reversible/compensatable, "
            "Phase 2 irreversible) with zero live external writes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario_id": {
                    "type": "string",
                    "default": "sla_renewal_rescue",
                    "description": "Synthetic SaaS scenario ID (e.g. sla_renewal_rescue)",
                },
                "include_irreversible": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include Phase-2 irreversible external action in staged plan",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_stage_files",
        "description": (
            "Stage local workspace file create/update/delete operations into the Sandstorm "
            "Copy-on-Write overlay with zero live disk writes and traversal/symlink/secret guards."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "branch_id": {"type": "string", "description": "Existing branch ID (optional; creates new branch if omitted)"},
                "changes": {
                    "type": "array",
                    "description": "List of file operations [{op, path, content}]",
                    "items": {
                        "type": "object",
                        "properties": {
                            "op": {"type": "string", "enum": ["create", "update", "delete"]},
                            "path": {"type": "string"},
                            "content": {"type": "string"},
                        },
                        "required": ["path"],
                    },
                },
                "op": {"type": "string", "enum": ["create", "update", "delete"]},
                "path": {"type": "string", "description": "Single-file shorthand path"},
                "content": {"type": "string", "description": "Single-file shorthand content"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_preview_diff",
        "description": (
            "Preview unified SaaS + local CoW file diffs, exact Decimal USD summary, "
            "upstream drift class, plan_digest, and preview_sha256."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "branch_id": {"type": "string", "description": "Target staged branch ID"},
            },
            "required": ["branch_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_open_human_gate",
        "description": (
            "Open a single-use Presence mobile approval gate (/h/<token>) cryptographically "
            "bound to the branch's exact plan_digest and preview_sha256."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "branch_id": {"type": "string", "description": "Branch ID awaiting human approval"},
                "reason": {"type": "string", "default": "Phase-2 irreversible action approval"},
                "mode": {"type": "string", "enum": ["approve", "yield", "teach"], "default": "approve"},
                "ttl_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 900},
            },
            "required": ["branch_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_resolve_human_gate",
        "description": (
            "Resolve a pending human approval gate. Unconditionally refuses auto_approve=True "
            "or non-human actor forgery (fail-closed)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string", "description": "Single-use mobile gate token"},
                "decision": {"type": "string", "enum": ["approve", "reject"]},
                "approver": {"type": "string", "description": "Human operator identity"},
                "actor_kind": {"type": "string", "default": "human"},
                "quote": {"type": "string", "default": ""},
                "expected_plan_digest": {"type": "string"},
                "expected_preview_sha256": {"type": "string"},
                "auto_approve": {"type": "boolean", "default": False},
            },
            "required": ["token", "decision", "approver"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_commit",
        "description": (
            "Execute two-phase CAS commit (Phase 1 reversible SaaS + atomic CoW files, "
            "then Phase 2 idempotency-keyed external actions) with automatic Phase-1 unwind on fault."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "branch_id": {"type": "string", "description": "Approved, drift-free branch ID to commit"},
            },
            "required": ["branch_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_undo",
        "description": (
            "Execute 1-click UndoRail rollback restoring SaaS Phase-1 state and verifying CoW "
            "workspace tree hash while honestly disclosing any Phase-2 irreversible residuals."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "branch_id": {"type": "string", "description": "Committed branch ID to unwind"},
            },
            "required": ["branch_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_compile_fastpath",
        "description": (
            "Compile and shadow-race a <1ms / $0.00 TraceForge read-only fast-path routine, "
            "optionally executing it immediately with drift circuit-breaker protection."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "preset_id": {"type": "string", "default": "saas_ops_triage"},
                "execute": {"type": "boolean", "default": False, "description": "If true, also execute the promoted routine"},
                "routine_id": {"type": "string", "description": "Optional existing promoted routine_id to execute directly"},
                "inputs": {"type": "object", "description": "Optional routine execution inputs"},
                "drift_mode": {
                    "type": "string",
                    "enum": ["none", "missing_field", "type_mismatch", "secret_leak", "unapproved_write", "sql_escalation"],
                    "default": "none",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_verify_merkle_proof",
        "description": (
            "Verify an RFC 6962 SHA-256 Merkle inclusion proof for a receipt ID or an explicit "
            "(receipt, proof, expected_root) tuple."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt_id": {"type": "string", "description": "Receipt ID in the local ledger to fetch and verify"},
                "receipt": {"type": "object", "description": "Canonical ActionReceipt object for offline verification"},
                "proof": {
                    "type": "array",
                    "description": "RFC 6962 inclusion proof steps [{position, hash}]",
                    "items": {"type": "object"},
                },
                "inclusion_proof": {
                    "type": "array",
                    "description": "Alias for proof",
                    "items": {"type": "object"},
                },
                "expected_root": {"type": "string", "description": "64-char hex expected Merkle root"},
                "merkle_root": {"type": "string", "description": "Alias for expected_root"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_checkpoint_create",
        "description": (
            "Snapshot the live workspace into the content-addressed SHA-256 ObjectStore "
            "and emit an RFC 6962 Merkle ActionReceipt for instant multi-file rollback."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "label": {"type": "string", "default": "", "description": "Optional human-readable checkpoint label"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_checkpoint_diff",
        "description": (
            "Dry-run unified diff preview comparing the current live workspace against a "
            "saved checkpoint with zero disk mutations."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "checkpoint_id": {"type": "string", "description": "Target checkpoint ID"},
            },
            "required": ["checkpoint_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_checkpoint_rollback",
        "description": (
            "Atomically roll back all workspace changes to a saved checkpoint via a durable "
            "crash-recovery WAL journal, SHA-256 tree hash verification, and RFC 6962 receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "checkpoint_id": {"type": "string", "description": "Target checkpoint ID to restore"},
                "dry_run": {"type": "boolean", "default": False, "description": "If true, preview diff with 0 disk writes"},
            },
            "required": ["checkpoint_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentrail_recover_journal",
        "description": (
            "Replay any incomplete crash-recovery WAL journals left behind by an interrupted "
            "commit or rollback and verify the restored SHA-256 workspace tree hash."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": int(code), "message": str(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class AgentRailMCPServer:
    """Hardened JSON-RPC 2.0 MCP stdio server over AgentRailService."""

    def __init__(self, service: AgentRailService) -> None:
        self.service = service
        self._tool_names = frozenset(t["name"] for t in TOOL_DEFINITIONS)

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        svc = self.service
        if name == "agentrail_policy_check":
            return svc.policy_check(args)

        if name == "agentrail_stage_saas":
            return svc.stage_saas_scenario(
                scenario_id=str(args.get("scenario_id", "sla_renewal_rescue")),
                include_irreversible=bool(args.get("include_irreversible", True)),
            )

        if name == "agentrail_stage_files":
            branch_id_val = args.get("branch_id")
            branch_id = str(branch_id_val).strip() if isinstance(branch_id_val, str) and branch_id_val.strip() else None
            if "changes" in args:
                changes = args["changes"]
            elif "path" in args or "rel_path" in args:
                changes = [
                    {
                        "op": args.get("op", "update"),
                        "path": args.get("path", args.get("rel_path")),
                        "content": args.get("content", ""),
                    }
                ]
            else:
                changes = []
            return svc.stage_file_changes(changes=changes, branch_id=branch_id)

        if name == "agentrail_preview_diff":
            branch_id = str(args.get("branch_id", "")).strip()
            if not branch_id:
                raise ServiceError("ERR_BRANCH_ID_REQUIRED", "branch_id is required.", status=400)
            return svc.preview_diff(branch_id)

        if name == "agentrail_open_human_gate":
            branch_id = str(args.get("branch_id", "")).strip()
            if not branch_id:
                raise ServiceError("ERR_BRANCH_ID_REQUIRED", "branch_id is required.", status=400)
            ttl_raw = args.get("ttl_seconds", 900)
            if isinstance(ttl_raw, bool) or not isinstance(ttl_raw, int):
                raise ServiceError("ERR_INVALID_TTL", "ttl_seconds must be an integer.", status=400)
            return svc.open_human_gate(
                branch_id=branch_id,
                reason=str(args.get("reason", "Phase-2 irreversible action approval")),
                mode=str(args.get("mode", "approve")),
                ttl_seconds=ttl_raw,
            )

        if name == "agentrail_resolve_human_gate":
            token = str(args.get("token", "")).strip()
            auto_approve = bool(args.get("auto_approve", False))
            actor_kind = args.get("actor_kind")
            if actor_kind is not None and str(actor_kind).strip().lower() != "human":
                auto_approve = True
            return svc.resolve_human_gate(
                token=token,
                decision=str(args.get("decision", "")),
                approver=str(args.get("approver", "")),
                quote=str(args.get("quote", "")),
                expected_plan_digest=args.get("expected_plan_digest"),
                expected_preview_sha256=args.get("expected_preview_sha256"),
                auto_approve=auto_approve,
            )

        if name == "agentrail_commit":
            branch_id = str(args.get("branch_id", "")).strip()
            if not branch_id:
                raise ServiceError("ERR_BRANCH_ID_REQUIRED", "branch_id is required.", status=400)
            return svc.commit_branch(branch_id)

        if name == "agentrail_undo":
            branch_id = str(args.get("branch_id", "")).strip()
            if not branch_id:
                raise ServiceError("ERR_BRANCH_ID_REQUIRED", "branch_id is required.", status=400)
            return svc.undo_branch(branch_id)

        if name == "agentrail_compile_fastpath":
            routine_id = args.get("routine_id")
            if isinstance(routine_id, str) and routine_id.strip():
                inputs = args.get("inputs")
                if inputs is not None and not isinstance(inputs, dict):
                    raise ServiceError("ERR_INVALID_INPUTS", "inputs must be an object.", status=400)
                return svc.execute_fastpath(
                    routine_id=routine_id.strip(),
                    inputs=inputs,
                    drift_mode=str(args.get("drift_mode", "none")),
                )
            compiled = svc.compile_and_race_fastpath(preset_id=str(args.get("preset_id", "saas_ops_triage")))
            if bool(args.get("execute", False)):
                inputs = args.get("inputs")
                if inputs is not None and not isinstance(inputs, dict):
                    raise ServiceError("ERR_INVALID_INPUTS", "inputs must be an object.", status=400)
                executed = svc.execute_fastpath(
                    routine_id=compiled["routine_id"],
                    inputs=inputs,
                    drift_mode=str(args.get("drift_mode", "none")),
                )
                return {"compiled": compiled, "execution": executed}
            return compiled

        if name == "agentrail_verify_merkle_proof":
            if "receipt" in args and args["receipt"] is not None:
                proof = args.get("proof")
                if proof is None:
                    proof = args.get("inclusion_proof", [])
                expected_root = str(args.get("expected_root") or args.get("merkle_root") or "")
                return svc.verify_merkle_proof(
                    receipt=args["receipt"],
                    proof=proof,
                    expected_root=expected_root,
                )
            receipt_id = str(args.get("receipt_id", "")).strip()
            if not receipt_id:
                raise ServiceError("ERR_INVALID_RECEIPT", "Either receipt_id or receipt is required.", status=400)
            proof_data = svc.get_merkle_proof(receipt_id)
            expected_root = str(args.get("expected_root") or args.get("merkle_root") or proof_data["merkle_root"])
            verification = svc.verify_merkle_proof(
                receipt=proof_data["receipt"],
                proof=proof_data["inclusion_proof"],
                expected_root=expected_root,
            )
            return {**proof_data, "verification": verification, "verified": verification["verified"]}

        if name == "agentrail_checkpoint_create":
            return svc.create_checkpoint(label=str(args.get("label", "")))

        if name == "agentrail_checkpoint_diff":
            checkpoint_id = str(args.get("checkpoint_id", "")).strip()
            if not checkpoint_id:
                raise ServiceError("ERR_CHECKPOINT_ID_REQUIRED", "checkpoint_id is required.", status=400)
            return svc.preview_checkpoint_diff(checkpoint_id)

        if name == "agentrail_checkpoint_rollback":
            checkpoint_id = str(args.get("checkpoint_id", "")).strip()
            if not checkpoint_id:
                raise ServiceError("ERR_CHECKPOINT_ID_REQUIRED", "checkpoint_id is required.", status=400)
            return svc.restore_checkpoint(checkpoint_id, dry_run=bool(args.get("dry_run", False)))

        if name == "agentrail_recover_journal":
            return svc.recover_journals()

        raise ServiceError("ERR_UNKNOWN_TOOL", f"Unknown tool '{name}'.", status=404)

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        """Process a decoded JSON-RPC 2.0 message and return a response dict (or None for notifications)."""
        if not isinstance(message, dict):
            return _jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "JSON-RPC request must be an object.")

        req_id = message.get("id")
        is_notification = "id" not in message

        if message.get("jsonrpc") != "2.0":
            if is_notification:
                return None
            return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "jsonrpc field must be '2.0'.")

        method = message.get("method")
        if not isinstance(method, str) or not method.strip():
            if is_notification:
                return None
            return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "method must be a non-empty string.")

        params = message.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            if is_notification:
                return None
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "params must be an object.")

        if method == "notifications/initialized" or method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_proto = params.get("protocolVersion")
            proto_version = str(client_proto) if isinstance(client_proto, str) and client_proto.strip() else DEFAULT_PROTOCOL_VERSION
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": proto_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            if not isinstance(tool_name, str) or tool_name not in self._tool_names:
                return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, f"Unknown tool '{tool_name}'.")
            if tool_args is None:
                tool_args = {}
            if not isinstance(tool_args, dict):
                return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "Tool arguments must be an object.")
            try:
                result = self._call_tool(tool_name, tool_args)
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, sort_keys=True)}],
                        "structuredContent": result,
                        "isError": False,
                    },
                )
            except ServiceError as exc:
                safe_err = self.service.secret_guard.redact_payload(exc.to_dict())
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(safe_err, ensure_ascii=False, sort_keys=True)}],
                        "structuredContent": safe_err,
                        "isError": True,
                    },
                )
            except Exception:
                safe_err = {"error": {"code": "ERR_INTERNAL", "message": "Internal tool execution error.", "status": 500}}
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(safe_err)}],
                        "structuredContent": safe_err,
                        "isError": True,
                    },
                )

        if is_notification:
            return None
        return _jsonrpc_error(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method '{method}' not found.")

    # ------------------------------------------------------------------
    # Hardened dual-mode stdio framing loop (NDJSON + Content-Length)
    # ------------------------------------------------------------------

    @staticmethod
    def _write_frame(out_stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if framing == "content-length":
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            out_stream.write(header + encoded)
        else:
            out_stream.write(encoded + b"\n")
        out_stream.flush()

    @staticmethod
    def _drain_line_remainder(in_stream: BinaryIO) -> None:
        while True:
            chunk = in_stream.readline(65536)
            if not chunk or chunk.endswith(b"\n"):
                return

    @staticmethod
    def _read_exact(in_stream: BinaryIO, num_bytes: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < num_bytes:
            chunk = in_stream.read(num_bytes - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def serve_streams(self, in_stream: BinaryIO, out_stream: BinaryIO) -> None:
        """Read JSON-RPC messages from *in_stream* and write responses to *out_stream* until EOF."""
        while True:
            first_line = in_stream.readline(MAX_FRAME_BYTES + 1)
            if not first_line:
                return

            # Oversized single line (> 1 MiB)
            if len(first_line) > MAX_FRAME_BYTES and not first_line.endswith(b"\n"):
                self._drain_line_remainder(in_stream)
                self._write_frame(
                    out_stream,
                    _jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Frame exceeds {MAX_FRAME_BYTES} byte limit."),
                    "ndjson",
                )
                continue

            stripped = first_line.strip()
            if not stripped:
                continue

            # Detect Content-Length / LSP-style header framing vs NDJSON
            is_header_mode = stripped.lower().startswith((b"content-length:", b"content-type:"))

            if is_header_mode:
                framing = "content-length"
                headers: dict[str, str] = {}
                header_error: str | None = None
                line_bytes = first_line
                header_count = 0

                while True:
                    if len(line_bytes) > MAX_HEADER_LINE_BYTES:
                        if not line_bytes.endswith(b"\n"):
                            self._drain_line_remainder(in_stream)
                        header_error = "Header line exceeds maximum length."
                        break

                    if line_bytes in (b"\r\n", b"\n"):
                        break

                    header_count += 1
                    if header_count > MAX_HEADER_COUNT:
                        header_error = "Too many frame headers."
                        break

                    try:
                        decoded_line = line_bytes.decode("ascii").strip()
                    except UnicodeDecodeError:
                        header_error = "Non-ASCII characters in frame header."
                    else:
                        if ":" not in decoded_line:
                            header_error = "Malformed frame header."
                        else:
                            k, v = decoded_line.split(":", 1)
                            headers[k.strip().lower()] = v.strip()

                    next_line = in_stream.readline(MAX_HEADER_LINE_BYTES + 1)
                    if not next_line:
                        if header_error is None:
                            header_error = "Unexpected EOF in frame headers."
                        break
                    line_bytes = next_line

                if header_error is not None:
                    self._write_frame(
                        out_stream,
                        _jsonrpc_error(None, JSONRPC_PARSE_ERROR, header_error),
                        framing,
                    )
                    continue

                raw_cl = headers.get("content-length")
                if raw_cl is None:
                    self._write_frame(
                        out_stream,
                        _jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Missing Content-Length header."),
                        framing,
                    )
                    continue

                if not re.fullmatch(r"[0-9]{1,7}", raw_cl):
                    self._write_frame(
                        out_stream,
                        _jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Invalid Content-Length header; must be canonical non-negative digits."),
                        framing,
                    )
                    continue

                content_length = int(raw_cl)

                if content_length > MAX_FRAME_BYTES:
                    self._write_frame(
                        out_stream,
                        _jsonrpc_error(
                            None,
                            JSONRPC_PARSE_ERROR,
                            f"Content-Length {content_length} exceeds {MAX_FRAME_BYTES} byte cap.",
                        ),
                        framing,
                    )
                    continue

                body_bytes = self._read_exact(in_stream, content_length)
                if body_bytes is None:
                    self._write_frame(
                        out_stream,
                        _jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Truncated frame body before EOF."),
                        framing,
                    )
                    return
            else:
                framing = "ndjson"
                if len(stripped) > MAX_FRAME_BYTES:
                    self._write_frame(
                        out_stream,
                        _jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Frame exceeds {MAX_FRAME_BYTES} byte limit."),
                        framing,
                    )
                    continue
                body_bytes = stripped

            try:
                body_text = body_bytes.decode("utf-8")
            except UnicodeDecodeError:
                self._write_frame(
                    out_stream,
                    _jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Invalid UTF-8 bytes in JSON-RPC frame."),
                    framing,
                )
                continue

            try:
                decoded_msg = json.loads(body_text)
            except (json.JSONDecodeError, RecursionError, ValueError):
                self._write_frame(
                    out_stream,
                    _jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Malformed or excessively nested JSON payload."),
                    framing,
                )
                continue

            try:
                response = self.handle_message(decoded_msg)
            except Exception:
                req_id = decoded_msg.get("id") if isinstance(decoded_msg, dict) else None
                response = _jsonrpc_error(req_id, -32603, "Internal MCP server error.")
            if response is not None:
                try:
                    self._write_frame(out_stream, response, framing)
                except OSError:
                    return


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentrail-mcp",
        description="Run the hardened Nymrel AgentRail MCP JSON-RPC 2.0 stdio server.",
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Directory for SQLite WAL state and CoW object store (default: AGENTRAIL_DATA_DIR or .agentrail-data)",
    )
    parser.add_argument("--workspace-dir", default=None, help="Optional CoW sandbox workspace directory override")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    resolved_data = Path(args.data_dir or os.environ.get("AGENTRAIL_DATA_DIR") or ".agentrail-data")
    resolved_ws = Path(args.workspace_dir) if args.workspace_dir else None

    service = AgentRailService(resolved_data, workspace_dir=resolved_ws)
    try:
        mcp = AgentRailMCPServer(service)
        mcp.serve_streams(sys.stdin.buffer, sys.stdout.buffer)
    except KeyboardInterrupt:
        pass
    finally:
        service.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
