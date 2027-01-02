/**
 * Nymrel AgentRail — Zero-Dependency Node 20+ ESM SDK & Offline RFC 6962 Verifier
 *
 * Zero third-party runtime dependencies (built-in `node:crypto` + native `fetch` only).
 * Implements byte-identical RFC 8785 JCS canonicalization and RFC 6962 SHA-256
 * Merkle inclusion proof verification matching `agentrail_app.core.canonical`
 * and `agentrail_app.core.merkle`.
 */

import { createHash, timingSafeEqual } from "node:crypto";

export const CONTRACT_VERSION = "nymrel.agentrail.v1";
export const DEFAULT_BASE_URL = "http://127.0.0.1:4314";
export const LEAF_PREFIX = Buffer.from([0x00]);
export const NODE_PREFIX = Buffer.from([0x01]);
export const EMPTY_TREE_ROOT = createHash("sha256").update(Buffer.alloc(0)).digest("hex");

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

const SIMPLE_ESCAPES = new Map([
  [0x08, "\\b"],
  [0x09, "\\t"],
  [0x0a, "\\n"],
  [0x0c, "\\f"],
  [0x0d, "\\r"],
  [0x22, '\\"'],
  [0x5c, "\\\\"],
]);

/**
 * Escape a string according to RFC 8785 Section 3.2.2.2, rejecting lone UTF-16 surrogates.
 * @param {string} text
 * @returns {string}
 */
function escapeJcsString(text) {
  let out = '"';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= text.length) {
        throw new RangeError(`RFC 8785 JCS rejects lone high surrogate U+${code.toString(16).toUpperCase().padStart(4, "0")}`);
      }
      const next = text.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw new RangeError(`RFC 8785 JCS rejects lone high surrogate U+${code.toString(16).toUpperCase().padStart(4, "0")}`);
      }
      out += text[i] + text[i + 1];
      i += 1;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new RangeError(`RFC 8785 JCS rejects lone low surrogate U+${code.toString(16).toUpperCase().padStart(4, "0")}`);
    }
    const esc = SIMPLE_ESCAPES.get(code);
    if (esc !== undefined) {
      out += esc;
    } else if (code < 0x20) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += text[i];
    }
  }
  out += '"';
  return out;
}

/**
 * Serialize *value* according to RFC 8785 JSON Canonicalization Scheme (JCS).
 * Keys are sorted by UTF-16 code unit order; non-finite numbers and lone surrogates throw.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null) {
    return "null";
  }
  const kind = typeof value;
  if (kind === "boolean") {
    return value ? "true" : "false";
  }
  if (kind === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError("RFC 8785 JCS rejects NaN and Infinity numbers.");
    }
    if (Object.is(value, -0) || value === 0) {
      return "0";
    }
    return JSON.stringify(value);
  }
  if (kind === "string") {
    return escapeJcsString(value);
  }
  if (Array.isArray(value)) {
    const items = [];
    for (let i = 0; i < value.length; i += 1) {
      items.push(canonicalJson(value[i]));
    }
    return `[${items.join(",")}]`;
  }
  if (kind === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const k of keys) {
      parts.push(`${escapeJcsString(k)}:${canonicalJson(value[k])}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new TypeError(`Unsupported type for RFC 8785 JCS canonicalization: ${kind}`);
}

/**
 * Return UTF-8 encoded RFC 8785 JCS canonical JSON bytes.
 * @param {unknown} value
 * @returns {Buffer}
 */
export function canonicalJsonBytes(value) {
  return Buffer.from(canonicalJson(value), "utf8");
}

/**
 * Return lowercase hex SHA-256 digest of raw bytes, UTF-8 string, or canonical JSON value.
 * @param {Buffer | Uint8Array | string | unknown} value
 * @returns {string}
 */
export function sha256Hex(value) {
  let raw;
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    raw = Buffer.from(value);
  } else if (typeof value === "string") {
    raw = Buffer.from(value, "utf8");
  } else {
    raw = canonicalJsonBytes(value);
  }
  return createHash("sha256").update(raw).digest("hex");
}

/**
 * RFC 6962 leaf digest: SHA256(0x00 || leaf_bytes).
 * @param {Buffer | Uint8Array | string | object} leafInput
 * @returns {Buffer}
 */
export function hashLeaf(leafInput) {
  let raw;
  if (Buffer.isBuffer(leafInput) || leafInput instanceof Uint8Array) {
    raw = Buffer.from(leafInput);
  } else if (typeof leafInput === "string") {
    raw = Buffer.from(leafInput, "utf8");
  } else if (leafInput !== null && typeof leafInput === "object") {
    raw = canonicalJsonBytes(leafInput);
  } else {
    throw new TypeError("Leaf input must be Buffer, Uint8Array, string, or object.");
  }
  return createHash("sha256").update(LEAF_PREFIX).update(raw).digest();
}

/**
 * RFC 6962 interior node digest: SHA256(0x01 || left || right).
 * @param {Buffer | Uint8Array} left
 * @param {Buffer | Uint8Array} right
 * @returns {Buffer}
 */
export function hashChildren(left, right) {
  return createHash("sha256").update(NODE_PREFIX).update(left).update(right).digest();
}

/**
 * Compute RFC 6962 Merkle root with odd-node carry-up matching Python `MerkleLog`.
 * @param {Array<Buffer | Uint8Array | string>} leafDigests
 * @returns {string}
 */
export function computeMerkleRoot(leafDigests) {
  if (!Array.isArray(leafDigests) || leafDigests.length === 0) {
    return EMPTY_TREE_ROOT;
  }
  let level = leafDigests.map((d) => {
    if (typeof d === "string") {
      if (!HEX_64_RE.test(d)) {
        throw new RangeError("Leaf digest hex string must be 64 hex characters.");
      }
      return Buffer.from(d, "hex");
    }
    return Buffer.from(d);
  });
  while (level.length > 1) {
    const nextLevel = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        nextLevel.push(hashChildren(level[i], level[i + 1]));
      } else {
        nextLevel.push(level[i]);
      }
    }
    level = nextLevel;
  }
  return level[0].toString("hex");
}

/**
 * Independent offline RFC 6962 SHA-256 Merkle inclusion proof verifier.
 *
 * Accepts `receipt` (canonical JSON object, UTF-8 canonical string, or Buffer),
 * `proof` (array of `{ position: "left"|"right", hash: "<64hex>" }` or wrapper `{ proof: [...] }`),
 * and `expectedRoot` (64-char hex SHA-256 root).
 *
 * Uses constant-time digest comparison (`crypto.timingSafeEqual`).
 *
 * @param {Buffer | Uint8Array | string | object} receipt
 * @param {Array<{ position?: string, side?: string, hash: string }> | { proof?: Array<unknown>, merkle_root?: string, root?: string }} proof
 * @param {string} [expectedRoot]
 * @returns {{ ok: boolean, leaf_hash?: string, computed_root?: string, expected_root?: string, steps_verified?: number, reason?: string }}
 */
export function verifyMerkleProofOffline(receipt, proof, expectedRoot) {
  const proofSteps = Array.isArray(proof)
    ? proof
    : proof && typeof proof === "object" && Array.isArray(proof.inclusion_proof)
      ? proof.inclusion_proof
      : proof && typeof proof === "object" && Array.isArray(proof.proof)
        ? proof.proof
        : null;

  const targetRoot =
    typeof expectedRoot === "string" && expectedRoot.length > 0
      ? expectedRoot
      : proof && typeof proof === "object" && typeof (proof.merkle_root || proof.root) === "string"
        ? proof.merkle_root || proof.root
        : null;

  if (typeof targetRoot !== "string" || !HEX_64_RE.test(targetRoot)) {
    return { ok: false, reason: "invalid_expected_root" };
  }
  if (!Array.isArray(proofSteps)) {
    return { ok: false, reason: "invalid_proof_array" };
  }

  let current;
  try {
    current = hashLeaf(receipt);
  } catch (err) {
    return { ok: false, reason: `invalid_receipt: ${err.message}` };
  }
  const leafHashHex = current.toString("hex");

  for (let i = 0; i < proofSteps.length; i += 1) {
    const step = proofSteps[i];
    if (!step || typeof step !== "object") {
      return { ok: false, reason: `invalid_proof_step_${i}` };
    }
    const position = step.position ?? step.side;
    const siblingHex = step.hash;
    if ((position !== "left" && position !== "right") || typeof siblingHex !== "string" || !HEX_64_RE.test(siblingHex)) {
      return { ok: false, reason: `malformed_proof_step_${i}` };
    }
    const sibling = Buffer.from(siblingHex, "hex");
    current = position === "left" ? hashChildren(sibling, current) : hashChildren(current, sibling);
  }

  const expectedBuf = Buffer.from(targetRoot.toLowerCase(), "hex");
  const matched = current.length === expectedBuf.length && timingSafeEqual(current, expectedBuf);
  const computedHex = current.toString("hex");

  if (!matched) {
    return {
      ok: false,
      reason: "merkle_root_mismatch",
      leaf_hash: leafHashHex,
      computed_root: computedHex,
      expected_root: targetRoot.toLowerCase(),
      steps_verified: proofSteps.length,
    };
  }

  return {
    ok: true,
    leaf_hash: leafHashHex,
    computed_root: computedHex,
    expected_root: targetRoot.toLowerCase(),
    steps_verified: proofSteps.length,
  };
}

export class AgentRailApiError extends Error {
  /**
   * @param {number} status
   * @param {string} code
   * @param {string} message
   * @param {unknown} [body]
   */
  constructor(status, code, message, body = null) {
    super(`AgentRail API Error [${status} ${code}]: ${message}`);
    this.name = "AgentRailApiError";
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

function resolveIdAndPayload(idOrPayload, maybePayload, idKeys) {
  if (typeof idOrPayload === "string" && idOrPayload.length > 0) {
    return { id: idOrPayload, payload: maybePayload ?? {} };
  }
  if (idOrPayload && typeof idOrPayload === "object") {
    for (const key of idKeys) {
      if (typeof idOrPayload[key] === "string" && idOrPayload[key].length > 0) {
        return { id: idOrPayload[key], payload: idOrPayload };
      }
    }
  }
  throw new TypeError(`Expected string identifier or object with one of: ${idKeys.join(", ")}`);
}

export class AgentRailClient {
  /**
   * @param {{ baseUrl?: string, token?: string, timeoutMs?: number, fetchImpl?: typeof globalThis.fetch }} [options]
   */
  constructor(options = {}) {
    const rawUrl = options.baseUrl || DEFAULT_BASE_URL;
    this.baseUrl = String(rawUrl).replace(/\/+$/, "");
    this.token = options.token || "";
    this.timeoutMs = Number.isFinite(options.timeoutMs) ? Number(options.timeoutMs) : 15000;
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
  }

  /**
   * @param {string} path
   * @param {{ method?: string, body?: unknown, query?: Record<string, string | number | boolean | undefined> }} [opts]
   */
  async _request(path, opts = {}) {
    let url = `${this.baseUrl}${path}`;
    if (opts.query) {
      const qs = new URLSearchParams();
      for (const [key, val] of Object.entries(opts.query)) {
        if (val !== undefined && val !== null && val !== "") {
          qs.set(key, String(val));
        }
      }
      const encoded = qs.toString();
      if (encoded) {
        url += `?${encoded}`;
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers = { Accept: "application/json" };
      if (this.token) {
        headers.Authorization = `Bearer ${this.token}`;
      }
      const fetchInit = {
        method: opts.method || "GET",
        headers,
        redirect: "error",
        signal: controller.signal,
      };
      if (opts.body !== undefined) {
        headers["Content-Type"] = "application/json";
        fetchInit.body = JSON.stringify(opts.body);
      }

      const response = await this.fetchImpl(url, fetchInit);
      const text = await response.text();
      let payload = null;
      try {
        payload = text ? JSON.parse(text) : {};
      } catch {
        payload = { raw: text };
      }

      if (!response.ok) {
        const errCode =
          (payload && typeof payload.error === "object" && payload.error?.code) ||
          (payload && typeof payload.error === "string" && payload.error) ||
          (payload && payload.code) ||
          `HTTP_${response.status}`;
        const errMsg =
          (payload && typeof payload.error === "object" && payload.error?.message) ||
          (payload && payload.message) ||
          response.statusText ||
          "Request failed";
        throw new AgentRailApiError(response.status, String(errCode), String(errMsg), payload);
      }
      return payload;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request("/api/health");
  }

  state() {
    return this._request("/api/state");
  }

  reset(payload = {}) {
    return this._request("/api/reset", { method: "POST", body: payload });
  }

  policyCheck(payload) {
    return this._request("/api/policy/check", { method: "POST", body: payload });
  }

  stageSaas(branchIdOrPayload = {}, maybePayload = undefined) {
    const body =
      typeof branchIdOrPayload === "string"
        ? { branch_id: branchIdOrPayload, ...(maybePayload || {}) }
        : branchIdOrPayload;
    return this._request("/api/branches/stage-saas", { method: "POST", body });
  }

  stageFiles(branchIdOrPayload = {}, maybePayload = undefined) {
    const body =
      typeof branchIdOrPayload === "string"
        ? { branch_id: branchIdOrPayload, ...(maybePayload || {}) }
        : branchIdOrPayload;
    return this._request("/api/branches/stage-files", { method: "POST", body });
  }

  previewDiff(branchIdOrOpts, query = {}) {
    const { id } = resolveIdAndPayload(branchIdOrOpts, undefined, ["branch_id", "branchId"]);
    return this._request(`/api/branches/${encodeURIComponent(id)}/diff`, { query });
  }

  injectDrift(branchIdOrPayload, maybePayload = undefined) {
    const { id, payload } = resolveIdAndPayload(branchIdOrPayload, maybePayload, ["branch_id", "branchId"]);
    return this._request(`/api/branches/${encodeURIComponent(id)}/inject-drift`, {
      method: "POST",
      body: payload,
    });
  }

  rebase(branchIdOrPayload, maybePayload = undefined) {
    const { id, payload } = resolveIdAndPayload(branchIdOrPayload, maybePayload, ["branch_id", "branchId"]);
    return this._request(`/api/branches/${encodeURIComponent(id)}/rebase`, {
      method: "POST",
      body: payload,
    });
  }

  injectFault(branchIdOrPayload, maybePayload = undefined) {
    const { id, payload } = resolveIdAndPayload(branchIdOrPayload, maybePayload, ["branch_id", "branchId"]);
    return this._request(`/api/branches/${encodeURIComponent(id)}/inject-fault`, {
      method: "POST",
      body: payload,
    });
  }

  openHumanGate(branchIdOrPayload, maybePayload = undefined) {
    const { id, payload } = resolveIdAndPayload(branchIdOrPayload, maybePayload, ["branch_id", "branchId"]);
    return this._request(`/api/branches/${encodeURIComponent(id)}/human-gate`, {
      method: "POST",
      body: payload,
    });
  }

  resolveHumanGate(tokenOrPayload, maybePayload = undefined) {
    const { id, payload } = resolveIdAndPayload(tokenOrPayload, maybePayload, ["token", "gate_token", "gateToken"]);
    return this._request(`/api/human-gate/${encodeURIComponent(id)}/resolve`, {
      method: "POST",
      body: payload,
    });
  }

  commit(branchIdOrPayload, maybePayload = undefined) {
    const { id, payload } = resolveIdAndPayload(branchIdOrPayload, maybePayload, ["branch_id", "branchId"]);
    return this._request(`/api/branches/${encodeURIComponent(id)}/commit`, {
      method: "POST",
      body: payload,
    });
  }

  undo(branchIdOrPayload, maybePayload = undefined) {
    const { id, payload } = resolveIdAndPayload(branchIdOrPayload, maybePayload, ["branch_id", "branchId"]);
    return this._request(`/api/branches/${encodeURIComponent(id)}/undo`, {
      method: "POST",
      body: payload,
    });
  }

  compileFastpath(payload = {}) {
    return this._request("/api/fastpath/compile", { method: "POST", body: payload });
  }

  executeFastpath(payload = {}) {
    return this._request("/api/fastpath/execute", { method: "POST", body: payload });
  }

  listReceipts(query = {}) {
    return this._request("/api/receipts", { query });
  }

  getMerkleProof(receiptIdOrOpts) {
    const { id } = resolveIdAndPayload(receiptIdOrOpts, undefined, ["receipt_id", "receiptId"]);
    return this._request(`/api/receipts/${encodeURIComponent(id)}/proof`);
  }

  exportBundle(branchIdOrOpts = undefined) {
    if (typeof branchIdOrOpts === "string" && branchIdOrOpts.length > 0) {
      return this._request(`/api/branches/${encodeURIComponent(branchIdOrOpts)}/bundle`);
    }
    if (branchIdOrOpts && typeof branchIdOrOpts === "object") {
      const bid = branchIdOrOpts.branch_id || branchIdOrOpts.branchId;
      if (typeof bid === "string" && bid.length > 0) {
        return this._request(`/api/branches/${encodeURIComponent(bid)}/bundle`);
      }
    }
    return this._request("/api/bundle");
  }

  createCheckpoint(payload = {}) {
    return this._request("/api/checkpoints", { method: "POST", body: payload });
  }

  listCheckpoints() {
    return this._request("/api/checkpoints");
  }

  previewCheckpointDiff(checkpointIdOrOpts) {
    const { id } = resolveIdAndPayload(checkpointIdOrOpts, undefined, ["checkpoint_id", "checkpointId"]);
    return this._request(`/api/checkpoints/${encodeURIComponent(id)}/diff`);
  }

  rollbackCheckpoint(checkpointIdOrPayload, maybePayload = undefined) {
    const { id, payload } = resolveIdAndPayload(checkpointIdOrPayload, maybePayload, [
      "checkpoint_id",
      "checkpointId",
    ]);
    return this._request(`/api/checkpoints/${encodeURIComponent(id)}/rollback`, {
      method: "POST",
      body: payload,
    });
  }

  recoverJournals() {
    return this._request("/api/recovery/replay", { method: "POST", body: {} });
  }
}

export default AgentRailClient;
