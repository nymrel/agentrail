#!/usr/bin/env node
/**
 * Nymrel AgentRail — Zero-Dependency Node 20+ ESM MCP Stdio Server Adapter
 *
 * Gives ANY MCP-capable coding agent (Google Antigravity, Anthropic Claude Code,
 * OpenAI Codex, Cursor, OpenCode, xAI Grok) transactional workspace checkpoints,
 * dry-run unified diff previews, atomic rollback with SHA-256 receipts, ShadowBranch
 * CoW staging, and crash-recovery WAL journal replay in 1 line of config — ZERO Python
 * or third-party npm packages required.
 *
 * Supports BOTH NDJSON and Content-Length framing with a strict 1 MiB frame cap.
 */

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyMerkleProofOffline } from "./agentrail-client.mjs";
import { WorkspaceRail, WorkspaceRailError } from "./workspace-rail.mjs";

export const SERVER_NAME = "nymrel-agentrail-node";
export const SERVER_VERSION = "1.0.0";
export const DEFAULT_PROTOCOL_VERSION = "2024-11-05";
export const MAX_FRAME_BYTES = 1048576; // 1 MiB

const JSONRPC_PARSE_ERROR = -32700;
const JSONRPC_INVALID_REQUEST = -32600;
const JSONRPC_METHOD_NOT_FOUND = -32601;
const JSONRPC_INVALID_PARAMS = -32602;
const JSONRPC_INTERNAL_ERROR = -32603;

export const NODE_MCP_TOOLS = [
  {
    name: "agentrail_checkpoint_create",
    description:
      "Snapshot the live workspace into content-addressed SHA-256 storage and emit an RFC 6962 Merkle receipt.",
    inputSchema: {
      type: "object",
      properties: {
        label: { type: "string", default: "", description: "Optional human-readable checkpoint label" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "agentrail_checkpoint_list",
    description: "List saved transactional workspace checkpoints newest-first.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "agentrail_checkpoint_diff",
    description: "Dry-run unified diff preview comparing live workspace against a saved checkpoint (0 disk writes).",
    inputSchema: {
      type: "object",
      properties: {
        checkpoint_id: { type: "string", description: "Target checkpoint ID" },
      },
      required: ["checkpoint_id"],
      additionalProperties: false,
    },
  },
  {
    name: "agentrail_checkpoint_rollback",
    description:
      "Atomically roll back all workspace changes to a saved checkpoint via WAL journal + SHA-256 verification.",
    inputSchema: {
      type: "object",
      properties: {
        checkpoint_id: { type: "string", description: "Checkpoint ID to restore" },
        dry_run: { type: "boolean", default: false, description: "If true, preview diff with 0 disk writes" },
      },
      required: ["checkpoint_id"],
      additionalProperties: false,
    },
  },
  {
    name: "agentrail_stage_files",
    description:
      "Stage multi-file edits into ShadowBranch CoW overlay with zero live disk writes and secret/traversal guards.",
    inputSchema: {
      type: "object",
      properties: {
        branch_id: { type: "string", description: "Optional existing branch ID" },
        changes: {
          type: "array",
          items: {
            type: "object",
            properties: {
              op: { type: "string", enum: ["create", "update", "delete"] },
              path: { type: "string" },
              content: { type: "string" },
            },
            required: ["path"],
          },
        },
      },
      required: ["changes"],
      additionalProperties: false,
    },
  },
  {
    name: "agentrail_commit_stage",
    description: "Atomically commit a staged ShadowBranch with WAL crash-recovery journal and drift guard.",
    inputSchema: {
      type: "object",
      properties: {
        branch_id: { type: "string", description: "Staged branch ID" },
      },
      required: ["branch_id"],
      additionalProperties: false,
    },
  },
  {
    name: "agentrail_undo_stage",
    description: "Roll back a committed ShadowBranch to its exact pre-commit SHA-256 tree hash.",
    inputSchema: {
      type: "object",
      properties: {
        branch_id: { type: "string", description: "Committed branch ID" },
      },
      required: ["branch_id"],
      additionalProperties: false,
    },
  },
  {
    name: "agentrail_recover_journal",
    description: "Replay any incomplete crash-recovery WAL journals left behind by an interrupted write.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "agentrail_verify_merkle_proof",
    description: "Verify an RFC 6962 SHA-256 Merkle inclusion proof by receipt_id or explicit (receipt, proof, root).",
    inputSchema: {
      type: "object",
      properties: {
        receipt_id: { type: "string" },
        receipt: { type: "object" },
        proof: { type: "array", items: { type: "object" } },
        expected_root: { type: "string" },
      },
      additionalProperties: false,
    },
  },
];

function jsonrpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonrpcError(id, code, message, data = undefined) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: "2.0", id, error: err };
}

export class NodeAgentRailMCPServer {
  /**
   * @param {WorkspaceRail} rail
   */
  constructor(rail) {
    this.rail = rail;
    this._toolNames = new Set(NODE_MCP_TOOLS.map((t) => t.name));
  }

  _callTool(name, args) {
    switch (name) {
      case "agentrail_checkpoint_create":
        return this.rail.checkpoint(String(args.label || ""));
      case "agentrail_checkpoint_list":
        return { checkpoints: this.rail.listCheckpoints() };
      case "agentrail_checkpoint_diff":
        return this.rail.previewRollback(String(args.checkpoint_id || ""));
      case "agentrail_checkpoint_rollback":
        return this.rail.rollback(String(args.checkpoint_id || ""), { dryRun: Boolean(args.dry_run) });
      case "agentrail_stage_files":
        return this.rail.stageFiles(args.changes, args.branch_id || null);
      case "agentrail_commit_stage":
        return this.rail.commitStage(String(args.branch_id || ""));
      case "agentrail_undo_stage":
        return this.rail.undoStage(String(args.branch_id || ""));
      case "agentrail_recover_journal":
        return this.rail.recover();
      case "agentrail_verify_merkle_proof": {
        if (args.receipt) {
          const check = verifyMerkleProofOffline(
            args.receipt,
            args.proof || [],
            String(args.expected_root || "")
          );
          return { verified: check.ok, ...check };
        }
        return this.rail.getMerkleProof(String(args.receipt_id || ""));
      }
      default:
        throw new WorkspaceRailError("ERR_UNKNOWN_TOOL", `Unknown tool '${name}'.`, 404);
    }
  }

  handleMessage(message) {
    if (!message || typeof message !== "object" || Array.isArray(message)) {
      return jsonrpcError(null, JSONRPC_INVALID_REQUEST, "JSON-RPC request must be an object.");
    }
    const isNotification = !Object.prototype.hasOwnProperty.call(message, "id");
    const reqId = message.id;

    if (message.jsonrpc !== "2.0") {
      return isNotification ? null : jsonrpcError(reqId, JSONRPC_INVALID_REQUEST, "jsonrpc field must be '2.0'.");
    }
    if (typeof message.method !== "string" || !message.method.trim()) {
      return isNotification ? null : jsonrpcError(reqId, JSONRPC_INVALID_REQUEST, "method must be a non-empty string.");
    }
    if (message.method.startsWith("notifications/")) {
      return null;
    }

    const params = message.params == null ? {} : message.params;
    if (typeof params !== "object" || Array.isArray(params)) {
      return isNotification ? null : jsonrpcError(reqId, JSONRPC_INVALID_PARAMS, "params must be an object.");
    }

    if (message.method === "initialize") {
      const proto =
        typeof params.protocolVersion === "string" && params.protocolVersion.trim()
          ? params.protocolVersion
          : DEFAULT_PROTOCOL_VERSION;
      return jsonrpcResult(reqId, {
        protocolVersion: proto,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      });
    }
    if (message.method === "ping") {
      return jsonrpcResult(reqId, {});
    }
    if (message.method === "tools/list") {
      return jsonrpcResult(reqId, { tools: NODE_MCP_TOOLS });
    }
    if (message.method === "tools/call") {
      const toolName = params.name;
      const toolArgs = params.arguments == null ? {} : params.arguments;
      if (typeof toolName !== "string" || !this._toolNames.has(toolName)) {
        return jsonrpcError(reqId, JSONRPC_INVALID_PARAMS, `Unknown tool '${String(toolName)}'.`);
      }
      if (typeof toolArgs !== "object" || Array.isArray(toolArgs)) {
        return jsonrpcError(reqId, JSONRPC_INVALID_PARAMS, "Tool arguments must be an object.");
      }
      try {
        const result = this._callTool(toolName, toolArgs);
        return jsonrpcResult(reqId, {
          content: [{ type: "text", text: JSON.stringify(result) }],
          structuredContent: result,
          isError: false,
        });
      } catch (err) {
        const safeErr =
          err instanceof WorkspaceRailError
            ? this.rail.secretGuard.redactPayload(err.toJSON())
            : { error: { code: "ERR_INTERNAL", message: "Internal tool execution error.", status: 500 } };
        return jsonrpcResult(reqId, {
          content: [{ type: "text", text: JSON.stringify(safeErr) }],
          structuredContent: safeErr,
          isError: true,
        });
      }
    }
    return isNotification ? null : jsonrpcError(reqId, JSONRPC_METHOD_NOT_FOUND, `Method '${message.method}' not found.`);
  }

  serveStdio(stdin = process.stdin, stdout = process.stdout) {
    let buffer = Buffer.alloc(0);

    const writeFrame = (payload, framing) => {
      const encoded = Buffer.from(JSON.stringify(payload), "utf8");
      if (framing === "content-length") {
        stdout.write(`Content-Length: ${encoded.length}\r\n\r\n`);
        stdout.write(encoded);
      } else {
        stdout.write(encoded);
        stdout.write("\n");
      }
    };

    const dispatchBody = (bodyBytes, framing) => {
      let decoded;
      try {
        decoded = JSON.parse(bodyBytes.toString("utf8"));
      } catch {
        writeFrame(jsonrpcError(null, JSONRPC_PARSE_ERROR, "Malformed JSON payload."), framing);
        return;
      }
      let response;
      try {
        response = this.handleMessage(decoded);
      } catch {
        response = jsonrpcError(decoded?.id ?? null, JSONRPC_INTERNAL_ERROR, "Internal MCP server error.");
      }
      if (response !== null) writeFrame(response, framing);
    };

    const pump = () => {
      while (buffer.length > 0) {
        // Trim leading blank newlines
        while (buffer.length > 0 && (buffer[0] === 0x0a || buffer[0] === 0x0d)) {
          buffer = buffer.subarray(1);
        }
        if (buffer.length === 0) break;

        const peek = buffer.subarray(0, Math.min(32, buffer.length)).toString("ascii").toLowerCase();
        if (peek.startsWith("content-length:") || peek.startsWith("content-type:")) {
          const sepIdx = buffer.indexOf("\r\n\r\n");
          const altIdx = sepIdx === -1 ? buffer.indexOf("\n\n") : sepIdx;
          const sepLen = sepIdx !== -1 ? 4 : 2;
          if (altIdx === -1) {
            if (buffer.length > 16384) {
              buffer = Buffer.alloc(0);
              writeFrame(jsonrpcError(null, JSONRPC_PARSE_ERROR, "Header block exceeds limit."), "content-length");
            }
            break;
          }
          const headerText = buffer.subarray(0, altIdx).toString("ascii");
          const match = headerText.match(/content-length\s*:\s*([^\r\n]+)/i);
          const rawLen = match ? match[1].trim() : "";
          if (!/^[0-9]{1,7}$/.test(rawLen)) {
            buffer = buffer.subarray(altIdx + sepLen);
            writeFrame(
              jsonrpcError(null, JSONRPC_PARSE_ERROR, "Invalid Content-Length header."),
              "content-length"
            );
            continue;
          }
          const contentLength = Number(rawLen);
          if (contentLength > MAX_FRAME_BYTES) {
            buffer = buffer.subarray(altIdx + sepLen);
            writeFrame(
              jsonrpcError(null, JSONRPC_PARSE_ERROR, `Content-Length exceeds ${MAX_FRAME_BYTES} byte cap.`),
              "content-length"
            );
            continue;
          }
          if (buffer.length < altIdx + sepLen + contentLength) break;
          const body = buffer.subarray(altIdx + sepLen, altIdx + sepLen + contentLength);
          buffer = buffer.subarray(altIdx + sepLen + contentLength);
          dispatchBody(body, "content-length");
        } else {
          const nlIdx = buffer.indexOf(0x0a);
          if (nlIdx === -1) {
            if (buffer.length > MAX_FRAME_BYTES) {
              buffer = Buffer.alloc(0);
              writeFrame(
                jsonrpcError(null, JSONRPC_PARSE_ERROR, `Frame exceeds ${MAX_FRAME_BYTES} byte cap.`),
                "ndjson"
              );
            }
            break;
          }
          const line = buffer.subarray(0, nlIdx);
          buffer = buffer.subarray(nlIdx + 1);
          if (line.length > MAX_FRAME_BYTES) {
            writeFrame(
              jsonrpcError(null, JSONRPC_PARSE_ERROR, `Frame exceeds ${MAX_FRAME_BYTES} byte cap.`),
              "ndjson"
            );
            continue;
          }
          if (line.toString("utf8").trim().length === 0) continue;
          dispatchBody(line, "ndjson");
        }
      }
    };

    stdin.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
      pump();
    });
  }
}

function parseCliArgs(argv) {
  let workspaceDir = process.env.AGENTRAIL_WORKSPACE_DIR || process.cwd();
  let storeDir = process.env.AGENTRAIL_DATA_DIR || undefined;
  let durability = "atomic";
  let help = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--workspace-dir" && argv[i + 1]) {
      workspaceDir = argv[++i];
    } else if ((arg === "--data-dir" || arg === "--store-dir") && argv[i + 1]) {
      storeDir = argv[++i];
    } else if (arg === "--durability" && argv[i + 1]) {
      durability = argv[++i];
    } else if (arg === "--help" || arg === "-h") {
      help = true;
    }
  }
  return { workspaceDir, storeDir, durability, help };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(
      `nymrel-agentrail-node v${SERVER_VERSION} — Zero-Dependency MCP Stdio Server\n` +
        `Usage: node sdk/node/agentrail-mcp.mjs [--workspace-dir DIR] [--data-dir DIR] [--durability atomic|fsync]\n`
    );
    process.exit(0);
  }
  const rail = new WorkspaceRail({
    workspaceDir: opts.workspaceDir,
    storeDir: opts.storeDir,
    durability: opts.durability === "fsync" ? "fsync" : "atomic",
  });
  const mcp = new NodeAgentRailMCPServer(rail);
  mcp.serveStdio();
}
