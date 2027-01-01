/**
 * Nymrel AgentRail — Zero-Dependency Node 20+ ESM Transactional Workspace Engine
 *
 * Pure Node stdlib (`node:fs`, `node:path`, `node:crypto`, `node:perf_hooks`) providing:
 * - Content-addressed SHA-256 ObjectStore (`objects/<sha[:2]>/<sha>`) with dedup accounting
 * - Byte-identical workspace tree hashing (`rel_path:sha256:size`) matching Python CoWFileEngine
 * - Symlink / NTFS junction / traversal / Windows reserved name / sensitive path containment
 * - Zero-echo 9-family SecretGuard (`4...[REDACTED]...2`)
 * - Sub-5ms transactional workspace checkpoints, dry-run unified diff previews, and atomic rollback
 * - ShadowBranch copy-on-write multi-file staging (0 live writes until atomic commit) + UndoRail
 * - Durable Write-Ahead Crash-Recovery Journal (`wal-journal.json`) with deterministic startup replay
 * - Append-only RFC 6962 SHA-256 Merkle ledger verifiable offline in BOTH Node and Python
 */

import { randomBytes } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, normalize, relative, resolve } from "node:path";
import { performance } from "node:perf_hooks";

import {
  canonicalJson,
  computeMerkleRoot,
  EMPTY_TREE_ROOT,
  hashChildren,
  hashLeaf,
  sha256Hex,
  verifyMerkleProofOffline,
} from "./agentrail-client.mjs";

export const WORKSPACE_RECEIPT_SCHEMA = "nymrel.action-receipt.v1";
export const WORKSPACE_BUNDLE_SCHEMA = "nymrel.agentrail-bundle.v1";

const DEFAULT_IGNORED_DIRS = new Set([
  ".git",
  ".agentrail",
  ".agentrail-data",
  "node_modules",
  "__pycache__",
  ".venv",
]);

const WINDOWS_RESERVED_NAMES = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "CONIN$",
  "CONOUT$",
  "COM¹",
  "COM²",
  "COM³",
  "LPT¹",
  "LPT²",
  "LPT³",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
]);

const WINDOWS_SHORTNAME_RE = /~\d+(?:\.|$)/;

const SENSITIVE_FILENAMES = new Set([
  ".env",
  ".npmrc",
  ".pypirc",
  ".netrc",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
  "authorized_keys",
  "known_hosts",
  "credentials",
  "secrets.json",
]);

const SENSITIVE_SUFFIXES = [".pem", ".key", ".p12", ".pfx", ".kdbx"];

const SECRET_PATTERNS = [
  ["anthropic", /sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}/g],
  ["openai", /(?:sk-(?:proj-|svcacct-)[A-Za-z0-9_-]{20,}|(?<![A-Za-z0-9])sk-(?!ant-)[A-Za-z0-9_-]{20,})/g],
  ["aws", /(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}/g],
  ["github", /(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})/g],
  ["google", /AIza[0-9A-Za-z_-]{35,}/g],
  ["pem", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g],
  ["slack", /xox[baprs]-[0-9A-Za-z-]{10,}/g],
  ["stripe", /(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{12,}/g],
  ["jwt", /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g],
];

export class WorkspaceRailError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {number} [status]
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, status = 400, details = {}) {
    super(message);
    this.name = "WorkspaceRailError";
    this.code = code;
    this.status = status;
    this.details = details;
  }

  toJSON() {
    return {
      error: {
        code: this.code,
        message: this.message,
        status: this.status,
        details: this.details,
      },
    };
  }
}

export function redactSecretToken(secret) {
  const clean = String(secret || "").trim();
  if (clean.length >= 12) {
    return `${clean.slice(0, 4)}...[REDACTED]...${clean.slice(-2)}`;
  }
  return "[REDACTED]";
}

export class SecretGuard {
  /**
   * Recursively scan strings, Buffers, arrays, and objects for 9 secret families (0 raw echo).
   * @param {unknown} payload
   */
  scan(payload) {
    const findings = [];
    this._walk(payload, "$", findings);
    if (findings.length > 0) {
      return { blocked: true, code: "ERR_SECRET_EXFILTRATION_BLOCKED", findings };
    }
    return { blocked: false, code: null, findings: [] };
  }

  _scanText(text, path, findings, encoding = null) {
    for (const [provider, pattern] of SECRET_PATTERNS) {
      pattern.lastIndex = 0;
      let match;
      while ((match = pattern.exec(text)) !== null) {
        const item = {
          provider,
          path,
          redacted_preview: redactSecretToken(match[0]),
        };
        if (encoding) {
          item.encoding = encoding;
        }
        findings.push(item);
      }
    }
  }

  _scanStringAll(value, path, findings) {
    this._scanText(value, path, findings);
    if (value.includes("%")) {
      let cur = value;
      for (let i = 0; i < 2; i += 1) {
        try {
          const nxt = decodeURIComponent(cur);
          if (nxt === cur) break;
          cur = nxt;
          this._scanText(cur, path, findings, "url_encoded");
        } catch {
          break;
        }
      }
    }
  }

  _walk(value, path, findings) {
    if (typeof value === "string") {
      this._scanStringAll(value, path, findings);
    } else if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
      const buf = Buffer.from(value);
      this._scanStringAll(buf.toString("utf8"), path, findings);
      if (buf.length >= 16) {
        this._scanText(buf.toString("utf16le"), path, findings, "utf16le");
      }
    } else if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        this._walk(value[i], `${path}[${i}]`, findings);
      }
    } else if (value && typeof value === "object") {
      for (const [k, v] of Object.entries(value)) {
        this._walk(k, `${path}.<key>`, findings);
        this._walk(v, `${path}.${k}`, findings);
      }
    }
  }

  redactText(text) {
    let out = String(text ?? "");
    for (const [, pattern] of SECRET_PATTERNS) {
      pattern.lastIndex = 0;
      out = out.replace(pattern, (m) => redactSecretToken(m));
    }
    return out;
  }

  redactPayload(payload) {
    if (typeof payload === "string") return this.redactText(payload);
    if (Buffer.isBuffer(payload) || payload instanceof Uint8Array) {
      return this.redactText(Buffer.from(payload).toString("utf8"));
    }
    if (Array.isArray(payload)) return payload.map((item) => this.redactPayload(item));
    if (payload && typeof payload === "object") {
      const copy = {};
      for (const [k, v] of Object.entries(payload)) {
        copy[this.redactText(k)] = this.redactPayload(v);
      }
      return copy;
    }
    return payload;
  }
}

function utcNowIso() {
  return new Date().toISOString();
}

function randomId(prefix) {
  return `${prefix}_${randomBytes(6).toString("hex")}`;
}

function atomicWriteBytes(targetPath, data, { fsync = false } = {}) {
  const parent = dirname(targetPath);
  mkdirSync(parent, { recursive: true });
  const tmpPath = join(parent, `.rail_${process.pid}_${randomBytes(6).toString("hex")}.tmp`);
  try {
    if (fsync) {
      const fd = openSync(tmpPath, "w");
      try {
        writeFileSync(fd, data);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    } else {
      writeFileSync(tmpPath, data);
    }
    renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // best-effort cleanup
    }
    throw err;
  }
}

function isPathRedirect(absPath) {
  try {
    return lstatSync(absPath).isSymbolicLink();
  } catch (err) {
    if (err && err.code === "ENOENT") return false;
    return true;
  }
}

function inspectPathSegments(rawPath) {
  if (typeof rawPath !== "string" || !rawPath) {
    return { ok: false, code: "ERR_EMPTY_PATH", reason: "Path must be a non-empty string." };
  }
  for (let i = 0; i < rawPath.length; i += 1) {
    if (rawPath.charCodeAt(i) < 32) {
      return { ok: false, code: "ERR_CONTROL_BYTES", reason: "Path contains control or NUL bytes." };
    }
  }
  let once = rawPath;
  let twice = rawPath;
  try {
    once = decodeURIComponent(rawPath);
    twice = decodeURIComponent(once);
  } catch {
    return { ok: false, code: "ERR_INVALID_URI_ENCODING", reason: "Malformed URI encoding in path." };
  }
  if (twice !== once) {
    return { ok: false, code: "ERR_DOUBLE_URI_ENCODING", reason: "Double URI-encoded path rejected." };
  }

  for (const variant of [rawPath, once]) {
    if (isAbsolute(variant) || /^[a-zA-Z]:/.test(variant)) {
      return {
        ok: false,
        code: "ERR_ABSOLUTE_PATH_FORBIDDEN",
        reason: "Workspace operations require workspace-relative paths.",
      };
    }
    const slashes = variant.replace(/\\/g, "/");
    if (slashes.startsWith("//")) {
      return { ok: false, code: "ERR_PATH_TRAVERSAL", reason: "UNC network paths are forbidden." };
    }
    const rawParts = slashes.split("/").filter((p) => p.length > 0);
    const normParts = [];
    for (const part of rawParts) {
      if (part === "..") {
        return { ok: false, code: "ERR_PATH_TRAVERSAL", reason: "Parent directory traversal ('..') is forbidden." };
      }
      if (part.includes(":")) {
        return { ok: false, code: "ERR_WINDOWS_RESERVED_PATH", reason: "Colon/ADS segment is forbidden." };
      }
      if (WINDOWS_SHORTNAME_RE.test(part)) {
        return { ok: false, code: "ERR_WINDOWS_RESERVED_PATH", reason: "Windows 8.3 shortname segment is forbidden." };
      }
      const stem = part.split(".", 1)[0].replace(/[ .]+$/, "").toUpperCase();
      if (WINDOWS_RESERVED_NAMES.has(stem)) {
        return { ok: false, code: "ERR_WINDOWS_RESERVED_PATH", reason: "Windows reserved device name is forbidden." };
      }
      const norm = part.replace(/[ .]+$/, "").toLowerCase();
      normParts.push(norm);
      if (
        SENSITIVE_FILENAMES.has(norm) ||
        norm.startsWith(".env.") ||
        norm === ".ssh" ||
        SENSITIVE_SUFFIXES.some((s) => norm.endsWith(s))
      ) {
        return { ok: false, code: "ERR_SENSITIVE_PATH", reason: "Sensitive path segment is blocked by sandbox policy." };
      }
    }
    for (let i = 0; i < normParts.length; i += 1) {
      if (normParts[i] === ".git") {
        const nextSeg = normParts[i + 1] || "";
        if (nextSeg === "" || ["config", "credentials", "hooks", "head"].includes(nextSeg)) {
          return {
            ok: false,
            code: "ERR_SENSITIVE_PATH",
            reason: "Access to .git metadata/config is blocked by sandbox policy.",
          };
        }
      }
    }
  }
  return { ok: true, decoded: once };
}

function isWithinRoot(targetReal, rootReal) {
  const a = process.platform === "win32" ? targetReal.toLowerCase() : targetReal;
  const b = process.platform === "win32" ? rootReal.toLowerCase() : rootReal;
  if (a === b) return false;
  const rel = relative(b, a);
  return rel.length > 0 && !rel.startsWith("..") && !isAbsolute(rel);
}

/**
 * Pure-JS line-level unified diff generator (bounded LCS for crisp diffs without external deps).
 */
export function computeUnifiedDiff(oldText, newText, fromLabel, toLabel, contextLines = 3) {
  if (oldText === newText) return { diff: "", added: 0, removed: 0 };
  const a = oldText.length === 0 ? [] : oldText.replace(/\r\n/g, "\n").split("\n");
  const b = newText.length === 0 ? [] : newText.replace(/\r\n/g, "\n").split("\n");
  if (a.length > 0 && a[a.length - 1] === "") a.pop();
  if (b.length > 0 && b[b.length - 1] === "") b.pop();

  let ops = [];
  if (a.length * b.length <= 250000) {
    const m = a.length;
    const n = b.length;
    const dp = new Array(m + 1);
    for (let i = 0; i <= m; i += 1) dp[i] = new Int32Array(n + 1);
    for (let i = m - 1; i >= 0; i -= 1) {
      for (let j = n - 1; j >= 0; j -= 1) {
        dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (a[i] === b[j]) {
        ops.push({ kind: " ", line: a[i], oldNo: i + 1, newNo: j + 1 });
        i += 1;
        j += 1;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        ops.push({ kind: "-", line: a[i], oldNo: i + 1, newNo: j + 1 });
        i += 1;
      } else {
        ops.push({ kind: "+", line: b[j], oldNo: i + 1, newNo: j + 1 });
        j += 1;
      }
    }
    while (i < m) {
      ops.push({ kind: "-", line: a[i], oldNo: i + 1, newNo: n + 1 });
      i += 1;
    }
    while (j < n) {
      ops.push({ kind: "+", line: b[j], oldNo: m + 1, newNo: j + 1 });
      j += 1;
    }
  } else {
    ops = [
      ...a.map((line, idx) => ({ kind: "-", line, oldNo: idx + 1, newNo: 1 })),
      ...b.map((line, idx) => ({ kind: "+", line, oldNo: a.length + 1, newNo: idx + 1 })),
    ];
  }

  let added = 0;
  let removed = 0;
  const changedIndices = [];
  for (let idx = 0; idx < ops.length; idx += 1) {
    if (ops[idx].kind === "+") {
      added += 1;
      changedIndices.push(idx);
    } else if (ops[idx].kind === "-") {
      removed += 1;
      changedIndices.push(idx);
    }
  }
  if (changedIndices.length === 0) return { diff: "", added: 0, removed: 0 };

  const hunks = [];
  let hunkStart = Math.max(0, changedIndices[0] - contextLines);
  let hunkEnd = Math.min(ops.length - 1, changedIndices[0] + contextLines);
  for (let k = 1; k < changedIndices.length; k += 1) {
    const s = Math.max(0, changedIndices[k] - contextLines);
    const e = Math.min(ops.length - 1, changedIndices[k] + contextLines);
    if (s <= hunkEnd + 1) {
      hunkEnd = Math.max(hunkEnd, e);
    } else {
      hunks.push([hunkStart, hunkEnd]);
      hunkStart = s;
      hunkEnd = e;
    }
  }
  hunks.push([hunkStart, hunkEnd]);

  const lines = [`--- ${fromLabel}`, `+++ ${toLabel}`];
  for (const [start, end] of hunks) {
    const slice = ops.slice(start, end + 1);
    const oldCount = slice.filter((o) => o.kind !== "+").length;
    const newCount = slice.filter((o) => o.kind !== "-").length;
    const oldStart = oldCount === 0 ? 0 : slice.find((o) => o.kind !== "+")?.oldNo ?? 1;
    const newStart = newCount === 0 ? 0 : slice.find((o) => o.kind !== "-")?.newNo ?? 1;
    lines.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const op of slice) {
      lines.push(`${op.kind}${op.line}`);
    }
  }
  return { diff: lines.join("\n") + "\n", added, removed };
}

export class ContentObjectStore {
  /**
   * @param {string} storeDir
   * @param {{ fsync?: boolean }} [options]
   */
  constructor(storeDir, options = {}) {
    this.storeDir = resolve(storeDir);
    this.objectsDir = join(this.storeDir, "objects");
    this.fsync = Boolean(options.fsync);
    this._known = new Set();
    mkdirSync(this.objectsDir, { recursive: true });
  }

  _blobPath(sha) {
    if (typeof sha !== "string" || !/^[0-9a-f]{64}$/i.test(sha)) {
      throw new WorkspaceRailError("ERR_INVALID_SHA", `Invalid SHA-256 digest: ${String(sha)}`, 400);
    }
    const lower = sha.toLowerCase();
    return join(this.objectsDir, lower.slice(0, 2), lower);
  }

  exists(sha) {
    const lower = String(sha || "").toLowerCase();
    if (this._known.has(lower)) return true;
    try {
      const p = this._blobPath(lower);
      if (existsSync(p)) {
        this._known.add(lower);
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  put(data) {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const digest = sha256Hex(buf);
    if (this._known.has(digest)) {
      return { sha: digest, created: false, bytes: buf.length };
    }
    const target = this._blobPath(digest);
    if (existsSync(target)) {
      this._known.add(digest);
      return { sha: digest, created: false, bytes: buf.length };
    }
    atomicWriteBytes(target, buf, { fsync: this.fsync });
    this._known.add(digest);
    return { sha: digest, created: true, bytes: buf.length };
  }

  get(sha) {
    const lower = String(sha || "").toLowerCase();
    const target = this._blobPath(lower);
    if (!existsSync(target)) {
      throw new WorkspaceRailError("ERR_OBJECT_MISSING", `Content-addressed object '${lower}' not found.`, 500);
    }
    const data = readFileSync(target);
    const actual = sha256Hex(data);
    if (actual !== lower) {
      throw new WorkspaceRailError(
        "ERR_OBJECT_CORRUPT",
        `Object integrity mismatch: expected ${lower}, got ${actual}.`,
        500
      );
    }
    return data;
  }

  stats() {
    let blobCount = 0;
    let totalBytes = 0;
    if (!existsSync(this.objectsDir)) return { blob_count: 0, total_bytes: 0 };
    for (const prefix of readdirSync(this.objectsDir)) {
      const sub = join(this.objectsDir, prefix);
      if (!statSync(sub).isDirectory()) continue;
      for (const name of readdirSync(sub)) {
        if (name.startsWith(".")) continue;
        const st = statSync(join(sub, name));
        if (st.isFile()) {
          blobCount += 1;
          totalBytes += st.size;
        }
      }
    }
    return { blob_count: blobCount, total_bytes: totalBytes };
  }
}

export class LocalMerkleLedger {
  /**
   * Append-only RFC 6962 SHA-256 Merkle log matching Python `MerkleLog` byte-for-byte.
   * @param {string} ledgerPath
   * @param {{ fsync?: boolean }} [options]
   */
  constructor(ledgerPath, options = {}) {
    this.ledgerPath = ledgerPath;
    this.fsync = Boolean(options.fsync);
    /** @type {Array<{ receipt_id: string, leaf_index: number, leaf_hash: string, merkle_root: string, payload: Record<string, unknown>, canonical_json: string, created_at: string }>} */
    this._entries = [];
    /** @type {Array<Buffer>} */
    this._digests = [];
    /** @type {Map<string, number>} */
    this._byId = new Map();
    this._load();
  }

  _load() {
    if (!existsSync(this.ledgerPath)) return;
    const text = readFileSync(this.ledgerPath, "utf8").trim();
    if (!text) return;
    const raw = text.startsWith("[")
      ? JSON.parse(text)
      : text
          .split(/\r?\n/)
          .filter((l) => l.trim().length > 0)
          .map((l) => JSON.parse(l));
    if (!Array.isArray(raw)) return;
    for (let idx = 0; idx < raw.length; idx += 1) {
      const entry = raw[idx];
      if (entry.leaf_index !== idx) {
        throw new WorkspaceRailError("ERR_LEDGER_CORRUPT", `Non-contiguous Merkle leaf_index at ${idx}.`, 500);
      }
      const computed = hashLeaf(Buffer.from(entry.canonical_json, "utf8"));
      if (computed.toString("hex") !== String(entry.leaf_hash).toLowerCase()) {
        throw new WorkspaceRailError("ERR_LEDGER_TAMPERED", `Persisted Merkle leaf tampered at index ${idx}.`, 500);
      }
      this._entries.push(entry);
      this._digests.push(computed);
      this._byId.set(entry.receipt_id, idx);
    }
  }

  _appendDisk(entry) {
    const line = JSON.stringify(entry) + "\n";
    if (this.fsync) {
      const fd = openSync(this.ledgerPath, "a");
      try {
        writeFileSync(fd, line, "utf8");
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    } else {
      appendFileSync(this.ledgerPath, line, "utf8");
    }
  }

  get size() {
    return this._entries.length;
  }

  root() {
    return this._digests.length === 0 ? EMPTY_TREE_ROOT : computeMerkleRoot(this._digests);
  }

  entries() {
    return this._entries.map((e) => structuredClone(e));
  }

  get(receiptId) {
    const idx = this._byId.get(receiptId);
    return idx === undefined ? null : structuredClone(this._entries[idx]);
  }

  append(payload) {
    const frozen = structuredClone(payload);
    const receiptId = String(frozen.receipt_id || randomId("rcpt"));
    if (this._byId.has(receiptId)) {
      throw new WorkspaceRailError("ERR_DUPLICATE_RECEIPT", `Duplicate receipt_id '${receiptId}'.`, 409);
    }
    const createdAt = String(frozen.timestamp || utcNowIso());
    const canonicalStr = canonicalJson(frozen);
    const digest = hashLeaf(Buffer.from(canonicalStr, "utf8"));
    const leafIndex = this._digests.length;
    this._digests.push(digest);
    const merkleRoot = computeMerkleRoot(this._digests);
    const entry = {
      receipt_id: receiptId,
      leaf_index: leafIndex,
      leaf_hash: digest.toString("hex"),
      merkle_root: merkleRoot,
      payload: frozen,
      canonical_json: canonicalStr,
      created_at: createdAt,
    };
    this._entries.push(entry);
    this._byId.set(receiptId, leafIndex);
    this._appendDisk(entry);
    return entry;
  }

  inclusionProof(index) {
    if (index < 0 || index >= this._digests.length) {
      throw new RangeError(`Leaf index ${index} out of range (size=${this._digests.length})`);
    }
    const proof = [];
    let idx = index;
    let level = [...this._digests];
    while (level.length > 1) {
      if (idx % 2 === 0) {
        if (idx + 1 < level.length) {
          proof.push({ position: "right", hash: level[idx + 1].toString("hex") });
        }
      } else {
        proof.push({ position: "left", hash: level[idx - 1].toString("hex") });
      }
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        if (i + 1 < level.length) {
          next.push(hashChildren(level[i], level[i + 1]));
        } else {
          next.push(level[i]);
        }
      }
      level = next;
      idx = Math.floor(idx / 2);
    }
    return proof;
  }
}

export function treeHashFromManifest(manifest) {
  const lines = Object.keys(manifest)
    .sort()
    .map((rel) => `${rel}:${manifest[rel].sha256}:${manifest[rel].size}`);
  return sha256Hex(lines.join("\n"));
}

export class WorkspaceRail {
  /**
   * @param {{ workspaceDir: string, storeDir?: string, durability?: "atomic" | "fsync", autoRecover?: boolean, ignoredDirs?: Iterable<string> }} options
   */
  constructor(options) {
    if (!options || !options.workspaceDir) {
      throw new WorkspaceRailError("ERR_WORKSPACE_REQUIRED", "workspaceDir is required.", 400);
    }
    this.workspaceDir = resolve(options.workspaceDir);
    mkdirSync(this.workspaceDir, { recursive: true });
    if (isPathRedirect(this.workspaceDir)) {
      throw new WorkspaceRailError("ERR_SYMLINK_ESCAPE", "Workspace root cannot be a symlink or junction.", 403);
    }
    this.workspaceReal = realpathSync(this.workspaceDir);
    this.storeDir = resolve(options.storeDir || join(this.workspaceDir, ".agentrail"));
    mkdirSync(this.storeDir, { recursive: true });

    this.durability = options.durability === "fsync" ? "fsync" : "atomic";
    this.ignoredDirs = new Set(options.ignoredDirs || DEFAULT_IGNORED_DIRS);
    this.secretGuard = new SecretGuard();
    this.objectStore = new ContentObjectStore(this.storeDir, { fsync: this.durability === "fsync" });
    this.ledger = new LocalMerkleLedger(join(this.storeDir, "ledger.ndjson"), { fsync: this.durability === "fsync" });

    this._checkpointsPath = join(this.storeDir, "checkpoints.ndjson");
    this._journalPath = join(this.storeDir, "wal-journal.json");
    this._stagesPath = join(this.storeDir, "stages.json");
    this._commitsPath = join(this.storeDir, "commits.json");

    this._checkpoints = this._loadCheckpoints();
    this._journals = this._loadJsonObject(this._journalPath);
    this._stages = this._loadJsonObject(this._stagesPath);
    this._commits = this._loadJsonObject(this._commitsPath);

    this.startupRecoveries = [];
    if (options.autoRecover !== false) {
      this.startupRecoveries = this.recover().recovered;
    }
  }

  _loadCheckpoints() {
    const map = {};
    if (!existsSync(this._checkpointsPath)) return map;
    const text = readFileSync(this._checkpointsPath, "utf8").trim();
    if (!text) return map;
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const rec = JSON.parse(line);
      if (rec && rec.checkpoint_id) map[rec.checkpoint_id] = rec;
    }
    return map;
  }

  _appendCheckpoint(record) {
    const line = JSON.stringify(record) + "\n";
    if (this.durability === "fsync") {
      const fd = openSync(this._checkpointsPath, "a");
      try {
        writeFileSync(fd, line, "utf8");
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    } else {
      appendFileSync(this._checkpointsPath, line, "utf8");
    }
  }

  _loadJsonObject(filePath) {
    if (!existsSync(filePath)) return {};
    try {
      const parsed = JSON.parse(readFileSync(filePath, "utf8"));
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }

  _saveJsonObject(filePath, data, { forceFsync = false } = {}) {
    atomicWriteBytes(filePath, Buffer.from(JSON.stringify(data), "utf8"), {
      fsync: forceFsync || this.durability === "fsync",
    });
  }

  _validateRelPath(relPath) {
    const check = inspectPathSegments(relPath);
    if (!check.ok) {
      const status = check.code === "ERR_ABSOLUTE_PATH_FORBIDDEN" || check.code === "ERR_EMPTY_PATH" ? 400 : 403;
      throw new WorkspaceRailError(check.code, check.reason, status);
    }
    const normRel = check.decoded.replace(/\\/g, "/").replace(/^\/+/, "");
    const parts = normRel.split("/").filter((p) => p.length > 0 && p !== ".");
    if (parts.length === 0) {
      throw new WorkspaceRailError("ERR_INVALID_PATH", "Target path cannot be the workspace root.", 400);
    }
    let walk = this.workspaceReal;
    for (const part of parts) {
      const parentReal = walk;
      walk = join(walk, part);
      if (isPathRedirect(walk, parentReal)) {
        throw new WorkspaceRailError(
          "ERR_SYMLINK_ESCAPE",
          "Symlink or junction redirect rejected inside workspace path.",
          403
        );
      }
    }
    const absTarget = resolve(this.workspaceReal, ...parts);
    if (!isWithinRoot(absTarget, this.workspaceReal)) {
      throw new WorkspaceRailError("ERR_SANDBOX_ESCAPE", "Resolved path escapes workspace root.", 403);
    }
    return { relPosix: parts.join("/"), absPath: absTarget };
  }

  _assertSafeMutationTarget(absPath) {
    if (isPathRedirect(absPath)) {
      throw new WorkspaceRailError("ERR_SYMLINK_ESCAPE", "Refused mutation on symlink or junction.", 403);
    }
    const real = existsSync(absPath) ? realpathSync(absPath) : absPath;
    if (!isWithinRoot(real, this.workspaceReal)) {
      throw new WorkspaceRailError("ERR_SANDBOX_ESCAPE", "Refused mutation outside workspace root.", 403);
    }
  }

  scanWorkspace() {
    if (isPathRedirect(this.workspaceDir)) {
      throw new WorkspaceRailError("ERR_SYMLINK_ESCAPE", "Workspace root cannot be a symlink or junction.", 403);
    }
    /** @type {Record<string, { sha256: string, size: number }>} */
    const manifest = {};
    const skippedSensitive = [];
    const storeNorm = process.platform === "win32" ? this.storeDir.toLowerCase() : this.storeDir;

    const walkDir = (absDir, relPrefix) => {
      const dirents = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const dirent of dirents) {
        const name = dirent.name;
        if (name.startsWith(".rail_") && name.endsWith(".tmp")) continue;
        const absChild = join(absDir, name);
        if (dirent.isSymbolicLink()) {
          throw new WorkspaceRailError(
            "ERR_SYMLINK_ESCAPE",
            `Symlink or junction rejected during workspace scan: '${name}'.`,
            403
          );
        }
        const relPosix = relPrefix ? `${relPrefix}/${name}` : name;
        if (dirent.isDirectory()) {
          const childNorm = process.platform === "win32" ? absChild.toLowerCase() : absChild;
          if (this.ignoredDirs.has(name) || childNorm === storeNorm) continue;
          walkDir(absChild, relPosix);
        } else if (dirent.isFile()) {
          const segCheck = inspectPathSegments(relPosix);
          if (!segCheck.ok) {
            if (segCheck.code === "ERR_SENSITIVE_PATH") {
              skippedSensitive.push(relPosix);
              continue;
            }
            throw new WorkspaceRailError(segCheck.code, segCheck.reason, 403);
          }
          const raw = readFileSync(absChild);
          manifest[relPosix] = {
            sha256: sha256Hex(raw),
            size: raw.length,
          };
        }
      }
    };

    walkDir(this.workspaceReal, "");
    return {
      tree_hash: treeHashFromManifest(manifest),
      manifest,
      skipped_sensitive: skippedSensitive,
    };
  }

  _emitReceipt({ actionType, status, summary, branchId = null, details = {} }) {
    const receiptId = randomId("rcpt");
    const timestamp = utcNowIso();
    const payload = {
      schema: WORKSPACE_RECEIPT_SCHEMA,
      receipt_id: receiptId,
      timestamp,
      action_type: actionType,
      branch_id: branchId,
      status,
      summary: this.secretGuard.redactText(summary),
      policy_digest: null,
      plan_digest: null,
      details: this.secretGuard.redactPayload(details),
    };
    const entry = this.ledger.append(payload);
    return {
      receipt_id: entry.receipt_id,
      leaf_index: entry.leaf_index,
      leaf_hash: entry.leaf_hash,
      merkle_root: entry.merkle_root,
    };
  }

  _openJournal({ kind, refId, state, preTreeHash, targetTreeHash, plan }) {
    const now = utcNowIso();
    const entry = {
      journal_id: randomId("wal"),
      kind,
      ref_id: refId,
      state,
      pre_tree_hash: preTreeHash,
      target_tree_hash: targetTreeHash,
      plan,
      created_at: now,
      updated_at: now,
    };
    this._journals[entry.journal_id] = entry;
    // Persist ONLY active in-flight journals in wal-journal.json so WAL writes stay O(1)
    const activeStates = new Set(["COMMITTING", "ROLLING_BACK", "RESTORING"]);
    const activeOnly = {};
    for (const [k, v] of Object.entries(this._journals)) {
      if (activeStates.has(v.state)) activeOnly[k] = v;
    }
    this._saveJsonObject(this._journalPath, activeOnly, { forceFsync: this.durability === "fsync" });
    return entry;
  }

  _finishJournal(entry, newState) {
    entry.state = newState;
    entry.updated_at = utcNowIso();
    delete this._journals[entry.journal_id];
    const activeStates = new Set(["COMMITTING", "ROLLING_BACK", "RESTORING"]);
    const activeOnly = {};
    for (const [k, v] of Object.entries(this._journals)) {
      if (activeStates.has(v.state)) activeOnly[k] = v;
    }
    if (Object.keys(activeOnly).length === 0) {
      try {
        if (existsSync(this._journalPath)) unlinkSync(this._journalPath);
      } catch {
        this._saveJsonObject(this._journalPath, {});
      }
    } else {
      this._saveJsonObject(this._journalPath, activeOnly);
    }
  }

  _pruneEmptyDirsForPaths(deletedRelPaths) {
    const pruned = [];
    const checked = new Set();
    for (const relPosix of deletedRelPaths) {
      let curRel = dirname(relPosix).replace(/\\/g, "/");
      while (curRel && curRel !== "." && curRel !== "/") {
        if (checked.has(curRel)) break;
        checked.add(curRel);
        const absDir = resolve(this.workspaceReal, curRel);
        if (!existsSync(absDir) || !isWithinRoot(absDir, this.workspaceReal) || isPathRedirect(absDir)) {
          break;
        }
        try {
          if (readdirSync(absDir).length === 0) {
            rmdirSync(absDir);
            pruned.push(curRel);
          } else {
            break;
          }
        } catch {
          break;
        }
        curRel = dirname(curRel).replace(/\\/g, "/");
      }
    }
    return pruned.sort();
  }

  _pruneEmptyDirs() {
    const pruned = [];
    const pruneRecursive = (absDir, relPrefix) => {
      const entries = readdirSync(absDir);
      let remaining = 0;
      for (const name of entries) {
        const absChild = join(absDir, name);
        if (isPathRedirect(absChild)) {
          remaining += 1;
          continue;
        }
        const st = lstatSync(absChild);
        if (st.isDirectory()) {
          if (this.ignoredDirs.has(name)) {
            remaining += 1;
            continue;
          }
          const childReal = realpathSync(absChild);
          const a = process.platform === "win32" ? childReal.toLowerCase() : childReal;
          const b = process.platform === "win32" ? this.storeDir.toLowerCase() : this.storeDir;
          if (a === b) {
            remaining += 1;
            continue;
          }
          const childRel = relPrefix ? `${relPrefix}/${name}` : name;
          const childEmpty = pruneRecursive(absChild, childRel);
          if (childEmpty) {
            this._assertSafeMutationTarget(absChild);
            rmdirSync(absChild);
            pruned.push(childRel);
          } else {
            remaining += 1;
          }
        } else {
          remaining += 1;
        }
      }
      return remaining === 0;
    };
    pruneRecursive(this.workspaceReal, "");
    return pruned.sort();
  }

  // ------------------------------------------------------------------
  // 1. Transactional Workspace Checkpoints, Dry-Run Diff & Atomic Rollback
  // ------------------------------------------------------------------

  checkpoint(label = "") {
    const t0 = performance.now();
    const { tree_hash, manifest, skipped_sensitive } = this.scanWorkspace();
    let newBlobs = 0;
    let reusedBlobs = 0;
    let totalBytes = 0;
    let dedupBytesSaved = 0;

    for (const relPosix of Object.keys(manifest).sort()) {
      const meta = manifest[relPosix];
      totalBytes += meta.size;
      if (this.objectStore.exists(meta.sha256)) {
        reusedBlobs += 1;
        dedupBytesSaved += meta.size;
      } else {
        const { absPath } = this._validateRelPath(relPosix);
        const putRes = this.objectStore.put(readFileSync(absPath));
        if (putRes.sha !== meta.sha256) {
          throw new WorkspaceRailError("ERR_CHECKPOINT_DRIFT", `File '${relPosix}' changed mid-checkpoint.`, 409);
        }
        newBlobs += 1;
      }
    }

    const checkpointId = randomId("chk");
    const createdAt = utcNowIso();
    const safeLabel = this.secretGuard.redactText(String(label || "").trim());
    const record = {
      checkpoint_id: checkpointId,
      label: safeLabel,
      tree_hash,
      file_count: Object.keys(manifest).length,
      total_bytes: totalBytes,
      manifest,
      created_at: createdAt,
    };
    this._checkpoints[checkpointId] = record;
    this._appendCheckpoint(record);

    const receiptMeta = this._emitReceipt({
      actionType: "checkpoint.create",
      status: "CAPTURED",
      summary: `Captured checkpoint '${checkpointId}' (${Object.keys(manifest).length} files, tree=${tree_hash.slice(0, 16)}...)`,
      details: {
        checkpoint_id: checkpointId,
        label: safeLabel,
        tree_hash,
        file_count: Object.keys(manifest).length,
        total_bytes: totalBytes,
        new_blobs_written: newBlobs,
        reused_blobs: reusedBlobs,
      },
    });
    const latencyMs = Number((performance.now() - t0).toFixed(3));
    return {
      checkpoint_id: checkpointId,
      label: safeLabel,
      tree_hash,
      file_count: Object.keys(manifest).length,
      total_bytes: totalBytes,
      new_blobs_written: newBlobs,
      reused_blobs: reusedBlobs,
      dedup_bytes_saved: dedupBytesSaved,
      skipped_sensitive_count: skipped_sensitive.length,
      created_at: createdAt,
      latency_ms: latencyMs,
      ...receiptMeta,
    };
  }

  listCheckpoints() {
    return Object.values(this._checkpoints)
      .sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
      .map((c) => ({
        checkpoint_id: c.checkpoint_id,
        label: c.label,
        tree_hash: c.tree_hash,
        file_count: c.file_count,
        total_bytes: c.total_bytes,
        created_at: c.created_at,
      }));
  }

  previewRollback(checkpointId) {
    const t0 = performance.now();
    const chk = this._checkpoints[checkpointId];
    if (!chk) {
      throw new WorkspaceRailError("ERR_CHECKPOINT_NOT_FOUND", `Checkpoint '${checkpointId}' not found.`, 404);
    }
    const { tree_hash: liveTreeHash, manifest: liveManifest } = this.scanWorkspace();
    const targetManifest = chk.manifest;
    const allPaths = Array.from(new Set([...Object.keys(targetManifest), ...Object.keys(liveManifest)])).sort();

    const filesToDelete = [];
    const filesToRestore = [];
    const filesToRecreate = [];
    const diffs = [];
    let addedLines = 0;
    let removedLines = 0;

    for (const relPosix of allPaths) {
      const chkMeta = targetManifest[relPosix];
      const liveMeta = liveManifest[relPosix];
      if (chkMeta && liveMeta && chkMeta.sha256 === liveMeta.sha256) continue;

      const liveText = liveMeta ? readFileSync(join(this.workspaceReal, relPosix), "utf8") : "";
      const chkText = chkMeta ? this.objectStore.get(chkMeta.sha256).toString("utf8") : "";

      let op;
      if (!chkMeta && liveMeta) {
        op = "delete_extra";
        filesToDelete.push(relPosix);
      } else if (chkMeta && !liveMeta) {
        op = "recreate_deleted";
        filesToRecreate.push(relPosix);
      } else {
        op = "restore_modified";
        filesToRestore.push(relPosix);
      }

      const d = computeUnifiedDiff(liveText, chkText, `live/${relPosix}`, `checkpoint/${relPosix}`);
      addedLines += d.added;
      removedLines += d.removed;
      diffs.push({
        op,
        rel_path: relPosix,
        live_sha: liveMeta ? liveMeta.sha256 : null,
        checkpoint_sha: chkMeta ? chkMeta.sha256 : null,
        unified_diff: d.diff,
      });
    }

    return {
      checkpoint_id: checkpointId,
      label: chk.label,
      checkpoint_tree_hash: chk.tree_hash,
      live_tree_hash: liveTreeHash,
      clean: liveTreeHash === chk.tree_hash,
      files_to_delete: filesToDelete,
      files_to_restore: filesToRestore,
      files_to_recreate: filesToRecreate,
      changed_file_count: diffs.length,
      added_lines: addedLines,
      removed_lines: removedLines,
      diffs,
      latency_ms: Number((performance.now() - t0).toFixed(3)),
    };
  }

  _applyCheckpointManifest(targetManifest, expectedTreeHash, preScannedLive = null) {
    const liveManifest = preScannedLive || this.scanWorkspace().manifest;

    // 1. Identify exact delta & SHA-verify every required blob BEFORE mutating live disk
    const toDelete = [];
    for (const relPosix of Object.keys(liveManifest).sort()) {
      if (!Object.prototype.hasOwnProperty.call(targetManifest, relPosix)) {
        toDelete.push(this._validateRelPath(relPosix));
      }
    }

    const toRestore = [];
    let skippedUnchanged = 0;
    for (const relPosix of Object.keys(targetManifest).sort()) {
      const meta = targetManifest[relPosix];
      const liveMeta = liveManifest[relPosix];
      if (liveMeta && liveMeta.sha256 === meta.sha256) {
        skippedUnchanged += 1;
        continue;
      }
      const validated = this._validateRelPath(relPosix);
      const blob = this.objectStore.get(meta.sha256); // SHA-256 verified on load
      toRestore.push({ relPosix: validated.relPosix, absPath: validated.absPath, sha: meta.sha256, blob });
    }

    // 2. Apply deletions & atomic restores
    const deletedExtra = [];
    for (const { relPosix, absPath } of toDelete) {
      if (existsSync(absPath)) {
        this._assertSafeMutationTarget(absPath);
        unlinkSync(absPath);
        deletedExtra.push(relPosix);
      }
    }

    const restoredFiles = [];
    for (const item of toRestore) {
      if (existsSync(item.absPath)) {
        this._assertSafeMutationTarget(item.absPath);
      }
      atomicWriteBytes(item.absPath, item.blob, { fsync: this.durability === "fsync" });
      const diskSha = sha256Hex(readFileSync(item.absPath));
      if (diskSha !== item.sha) {
        throw new WorkspaceRailError(
          "ERR_ROLLBACK_SHA_MISMATCH",
          `Post-restore SHA mismatch for '${item.relPosix}': expected ${item.sha}, got ${diskSha}.`,
          500
        );
      }
      restoredFiles.push({ rel_path: item.relPosix, verified_sha: diskSha });
    }

    const prunedDirs = deletedExtra.length > 0 ? this._pruneEmptyDirsForPaths(deletedExtra) : [];
    const { tree_hash: restoredTreeHash } = this.scanWorkspace();
    return {
      deleted_extra: deletedExtra,
      restored_files: restoredFiles,
      skipped_unchanged: skippedUnchanged,
      pruned_dirs: prunedDirs,
      expected_tree_hash: expectedTreeHash,
      restored_tree_hash: restoredTreeHash,
      tree_hash_verified: restoredTreeHash === expectedTreeHash,
    };
  }

  rollback(checkpointId, { dryRun = false } = {}) {
    const t0 = performance.now();
    const chk = this._checkpoints[checkpointId];
    if (!chk) {
      throw new WorkspaceRailError("ERR_CHECKPOINT_NOT_FOUND", `Checkpoint '${checkpointId}' not found.`, 404);
    }
    if (dryRun) {
      return { ...this.previewRollback(checkpointId), dry_run: true, rolled_back: false };
    }

    const { tree_hash: liveTreeHash, manifest: liveManifest } = this.scanWorkspace();
    const journal = this._openJournal({
      kind: "checkpoint_restore",
      refId: checkpointId,
      state: "RESTORING",
      preTreeHash: liveTreeHash,
      targetTreeHash: chk.tree_hash,
      plan: {
        checkpoint_id: checkpointId,
        target_tree_hash: chk.tree_hash,
        manifest: chk.manifest,
      },
    });

    const result = this._applyCheckpointManifest(chk.manifest, chk.tree_hash, liveManifest);
    if (!result.tree_hash_verified) {
      throw new WorkspaceRailError(
        "ERR_ROLLBACK_TREE_MISMATCH",
        "Restored workspace tree hash did not match checkpoint tree hash.",
        500,
        result
      );
    }
    this._finishJournal(journal, "RESTORED");

    const receiptMeta = this._emitReceipt({
      actionType: "checkpoint.rollback",
      status: "ROLLED_BACK",
      summary: `Rolled back workspace to '${checkpointId}' (restored=${result.restored_files.length}, deleted=${result.deleted_extra.length}, verified=true)`,
      details: {
        checkpoint_id: checkpointId,
        journal_id: journal.journal_id,
        pre_rollback_tree_hash: liveTreeHash,
        restored_tree_hash: result.restored_tree_hash,
        expected_tree_hash: result.expected_tree_hash,
        tree_hash_verified: result.tree_hash_verified,
      },
    });

    return {
      checkpoint_id: checkpointId,
      label: chk.label,
      dry_run: false,
      rolled_back: true,
      journal_id: journal.journal_id,
      pre_rollback_tree_hash: liveTreeHash,
      ...result,
      latency_ms: Number((performance.now() - t0).toFixed(3)),
      ...receiptMeta,
    };
  }

  // ------------------------------------------------------------------
  // 2. ShadowBranch CoW Multi-File Staging (0 Live Writes Until Commit)
  // ------------------------------------------------------------------

  stageFiles(changes, branchId = null) {
    if (!Array.isArray(changes) || changes.length === 0) {
      throw new WorkspaceRailError("ERR_EMPTY_CHANGES", "changes must be a non-empty array.", 400);
    }
    const bid = branchId || randomId("br");
    const stagedBranch = this._stages[bid] || {};
    const ops = [];

    for (const item of changes) {
      if (!item || typeof item !== "object") {
        throw new WorkspaceRailError("ERR_INVALID_FILE_OP", "Each staged change must be an object.", 400);
      }
      const opKind = String(item.op || "update").trim().toLowerCase();
      const rawPath = String(item.path || item.rel_path || "").trim();
      const { relPosix, absPath } = this._validateRelPath(rawPath);

      const liveExists = existsSync(absPath) && lstatSync(absPath).isFile();
      let baseSha = null;
      let baseSize = 0;
      if (liveExists) {
        this._assertSafeMutationTarget(absPath);
        const baseBytes = readFileSync(absPath);
        baseSha = this.objectStore.put(baseBytes).sha;
        baseSize = baseBytes.length;
      }

      if (opKind === "delete") {
        if (!liveExists && !stagedBranch[relPosix]) {
          throw new WorkspaceRailError("ERR_FILE_NOT_FOUND", `Cannot stage delete for missing file '${relPosix}'.`, 404);
        }
        const op = { op: "delete", rel_path: relPosix, base_sha: baseSha, base_size: baseSize, new_sha: null, new_size: 0 };
        stagedBranch[relPosix] = op;
        ops.push(op);
      } else if (opKind === "create" || opKind === "update") {
        const rawBytes = Buffer.isBuffer(item.content) ? item.content : Buffer.from(String(item.content ?? ""), "utf8");
        const scan = this.secretGuard.scan({ path: relPosix, content: rawBytes });
        if (scan.blocked) {
          this._emitReceipt({
            actionType: "files.stage",
            status: "DENY",
            branchId: bid,
            summary: `Blocked staged file write on '${bid}': ERR_SECRET_EXFILTRATION_BLOCKED`,
            details: { code: "ERR_SECRET_EXFILTRATION_BLOCKED", findings: scan.findings },
          });
          throw new WorkspaceRailError(
            "ERR_SECRET_EXFILTRATION_BLOCKED",
            "File write blocked: detected credential material (redacted).",
            403,
            { findings: scan.findings }
          );
        }
        const newSha = this.objectStore.put(rawBytes).sha;
        const effectiveOp = opKind || (liveExists ? "update" : "create");
        const op = {
          op: effectiveOp,
          rel_path: relPosix,
          base_sha: baseSha,
          base_size: baseSize,
          new_sha: newSha,
          new_size: rawBytes.length,
        };
        stagedBranch[relPosix] = op;
        ops.push(op);
      } else {
        throw new WorkspaceRailError("ERR_INVALID_FILE_OP", `Unsupported file op '${opKind}'.`, 400);
      }
    }

    this._stages[bid] = stagedBranch;
    this._saveJsonObject(this._stagesPath, this._stages);
    const preview = this.previewStage(bid);
    const receiptMeta = this._emitReceipt({
      actionType: "files.stage",
      status: "STAGED",
      branchId: bid,
      summary: `Staged ${ops.length} CoW file op(s) on '${bid}' (0 live writes)`,
      details: { staged_file_count: ops.length, paths: ops.map((o) => o.rel_path) },
    });
    return { ...preview, staged_ops: ops, ...receiptMeta };
  }

  previewStage(branchId) {
    const staged = this._stages[branchId];
    if (!staged) {
      throw new WorkspaceRailError("ERR_BRANCH_NOT_FOUND", `Staged branch '${branchId}' not found.`, 404);
    }
    const { tree_hash: baseTreeHash, manifest: liveManifest } = this.scanWorkspace();
    const projected = { ...liveManifest };
    const diffs = [];
    const driftedPaths = [];
    let addedLines = 0;
    let removedLines = 0;

    for (const relPosix of Object.keys(staged).sort()) {
      const op = staged[relPosix];
      const liveEntry = liveManifest[relPosix];
      const liveSha = liveEntry ? liveEntry.sha256 : null;
      if (liveSha !== op.base_sha) driftedPaths.push(relPosix);

      const oldText = op.base_sha ? this.objectStore.get(op.base_sha).toString("utf8") : "";
      const newText = op.new_sha ? this.objectStore.get(op.new_sha).toString("utf8") : "";
      const d = computeUnifiedDiff(oldText, newText, `a/${relPosix}`, `b/${relPosix}`);
      addedLines += d.added;
      removedLines += d.removed;

      if (op.op === "delete") {
        delete projected[relPosix];
      } else {
        projected[relPosix] = { sha256: op.new_sha, size: op.new_size };
      }

      diffs.push({
        op: op.op,
        rel_path: relPosix,
        base_sha: op.base_sha,
        new_sha: op.new_sha,
        unified_diff: d.diff,
      });
    }

    return {
      branch_id: branchId,
      staged_count: Object.keys(staged).length,
      base_tree_hash: baseTreeHash,
      projected_tree_hash: treeHashFromManifest(projected),
      drifted_paths: driftedPaths,
      added_lines: addedLines,
      removed_lines: removedLines,
      diffs,
    };
  }

  commitStage(branchId) {
    const t0 = performance.now();
    const staged = this._stages[branchId];
    if (!staged) {
      throw new WorkspaceRailError("ERR_BRANCH_NOT_FOUND", `Staged branch '${branchId}' not found.`, 404);
    }
    const { tree_hash: preTreeHash, manifest: preManifest } = this.scanWorkspace();
    const validated = [];
    for (const relPosix of Object.keys(staged).sort()) {
      const op = staged[relPosix];
      const { absPath } = this._validateRelPath(relPosix);
      if (op.new_sha) this.objectStore.get(op.new_sha);
      if (op.base_sha) this.objectStore.get(op.base_sha);
      const liveSha = existsSync(absPath) && lstatSync(absPath).isFile() ? sha256Hex(readFileSync(absPath)) : null;
      if (liveSha !== op.base_sha) {
        throw new WorkspaceRailError("ERR_DRIFT", `Live file '${relPosix}' drifted since staging.`, 409, {
          rel_path: relPosix,
          expected_base_sha: op.base_sha,
          actual_live_sha: liveSha,
        });
      }
      validated.push({ relPosix, absPath, op });
    }

    // Ensure every pre-commit workspace blob is in ObjectStore so WAL rollback is 100% self-contained
    for (const relPosix of Object.keys(preManifest)) {
      if (!this.objectStore.exists(preManifest[relPosix].sha256)) {
        this.objectStore.put(readFileSync(join(this.workspaceReal, relPosix)));
      }
    }

    const journal = this._openJournal({
      kind: "stage_commit",
      refId: branchId,
      state: "COMMITTING",
      preTreeHash,
      targetTreeHash: null,
      plan: { branch_id: branchId, pre_tree_hash: preTreeHash, pre_manifest: preManifest },
    });

    try {
      for (const { absPath, op } of validated) {
        if (op.op === "delete") {
          if (existsSync(absPath)) {
            this._assertSafeMutationTarget(absPath);
            unlinkSync(absPath);
          }
        } else {
          if (existsSync(absPath)) this._assertSafeMutationTarget(absPath);
          atomicWriteBytes(absPath, this.objectStore.get(op.new_sha), { fsync: this.durability === "fsync" });
        }
      }
      this._pruneEmptyDirs();
    } catch (err) {
      this._applyCheckpointManifest(preManifest, preTreeHash);
      this._finishJournal(journal, "ROLLED_BACK");
      throw err;
    }

    const { tree_hash: postTreeHash } = this.scanWorkspace();
    this._commits[branchId] = {
      branch_id: branchId,
      pre_tree_hash: preTreeHash,
      post_tree_hash: postTreeHash,
      pre_manifest: preManifest,
      rolled_back: false,
      journal_id: journal.journal_id,
    };
    this._saveJsonObject(this._commitsPath, this._commits);
    this._finishJournal(journal, "COMMITTED");
    delete this._stages[branchId];
    this._saveJsonObject(this._stagesPath, this._stages);

    const receiptMeta = this._emitReceipt({
      actionType: "branch.commit",
      status: "COMMITTED",
      branchId,
      summary: `Committed staged branch '${branchId}' (${validated.length} file(s))`,
      details: { pre_tree_hash: preTreeHash, post_tree_hash: postTreeHash, files_changed: validated.length },
    });
    return {
      branch_id: branchId,
      committed: true,
      files_changed: validated.length,
      pre_tree_hash: preTreeHash,
      post_tree_hash: postTreeHash,
      journal_id: journal.journal_id,
      latency_ms: Number((performance.now() - t0).toFixed(3)),
      ...receiptMeta,
    };
  }

  undoStage(branchId) {
    const t0 = performance.now();
    const rec = this._commits[branchId];
    if (!rec) {
      throw new WorkspaceRailError("ERR_BRANCH_NOT_COMMITTED", `No committed branch '${branchId}'.`, 404);
    }
    if (rec.rolled_back) {
      throw new WorkspaceRailError("ERR_ALREADY_ROLLED_BACK", `Branch '${branchId}' was already rolled back.`, 409);
    }
    const journal = this._openJournal({
      kind: "stage_rollback",
      refId: branchId,
      state: "ROLLING_BACK",
      preTreeHash: rec.post_tree_hash,
      targetTreeHash: rec.pre_tree_hash,
      plan: { branch_id: branchId, target_tree_hash: rec.pre_tree_hash, manifest: rec.pre_manifest },
    });
    const res = this._applyCheckpointManifest(rec.pre_manifest, rec.pre_tree_hash);
    rec.rolled_back = true;
    this._saveJsonObject(this._commitsPath, this._commits);
    this._finishJournal(journal, "ROLLED_BACK");

    const receiptMeta = this._emitReceipt({
      actionType: "branch.undo",
      status: "FULL_UNDO_COMPLETE",
      branchId,
      summary: `Rolled back committed branch '${branchId}' (tree_hash_verified=${res.tree_hash_verified})`,
      details: {
        journal_id: journal.journal_id,
        restored_tree_hash: res.restored_tree_hash,
        tree_hash_verified: res.tree_hash_verified,
      },
    });
    return {
      branch_id: branchId,
      rolled_back: true,
      journal_id: journal.journal_id,
      ...res,
      latency_ms: Number((performance.now() - t0).toFixed(3)),
      ...receiptMeta,
    };
  }

  // ------------------------------------------------------------------
  // 3. Crash-Recovery WAL Journal Replay & RFC 6962 Proof Export
  // ------------------------------------------------------------------

  recover() {
    const activeStates = new Set(["COMMITTING", "ROLLING_BACK", "RESTORING"]);
    const recovered = [];
    for (const entry of Object.values(this._journals)) {
      if (!activeStates.has(entry.state)) continue;
      if (entry.kind === "stage_commit") {
        const res = this._applyCheckpointManifest(entry.plan.pre_manifest, entry.plan.pre_tree_hash);
        if (!res.tree_hash_verified) {
          throw new WorkspaceRailError("ERR_CRASH_RECOVERY_FAILED", "Stage commit recovery failed tree-hash check.", 500, res);
        }
        this._finishJournal(entry, "RECOVERED_ROLLED_BACK");
        const receiptMeta = this._emitReceipt({
          actionType: "cow.crash_recovery",
          status: "RECOVERED_ROLLED_BACK",
          branchId: entry.ref_id,
          summary: `Crash-recovered interrupted commit '${entry.journal_id}' back to verified pre_tree_hash`,
          details: { journal_id: entry.journal_id, restored_tree_hash: res.restored_tree_hash },
        });
        recovered.push({ journal_id: entry.journal_id, kind: entry.kind, ...res, ...receiptMeta });
      } else if (entry.kind === "checkpoint_restore" || entry.kind === "stage_rollback") {
        const res = this._applyCheckpointManifest(entry.plan.manifest, entry.plan.target_tree_hash);
        if (!res.tree_hash_verified) {
          throw new WorkspaceRailError("ERR_CRASH_RECOVERY_FAILED", "Rollback journal recovery failed tree-hash check.", 500, res);
        }
        this._finishJournal(entry, "RECOVERED_RESTORED");
        const receiptMeta = this._emitReceipt({
          actionType: "cow.crash_recovery",
          status: "RECOVERED_RESTORED",
          summary: `Crash-recovered interrupted ${entry.kind} '${entry.journal_id}' to verified target tree hash`,
          details: { journal_id: entry.journal_id, restored_tree_hash: res.restored_tree_hash },
        });
        recovered.push({ journal_id: entry.journal_id, kind: entry.kind, ...res, ...receiptMeta });
      }
    }
    return {
      recovered_count: recovered.length,
      recovered,
      active_journals: Object.values(this._journals).filter((j) => activeStates.has(j.state)),
    };
  }

  getMerkleProof(receiptId) {
    const entry = this.ledger.get(receiptId);
    if (!entry) {
      throw new WorkspaceRailError("ERR_RECEIPT_NOT_FOUND", `Receipt '${receiptId}' not found.`, 404);
    }
    const currentRoot = this.ledger.root();
    const proof = this.ledger.inclusionProof(entry.leaf_index);
    const verified = verifyMerkleProofOffline(entry.payload, proof, currentRoot);
    return {
      receipt_id: entry.receipt_id,
      leaf_index: entry.leaf_index,
      leaf_hash: entry.leaf_hash,
      merkle_root: currentRoot,
      receipt: entry.payload,
      inclusion_proof: proof,
      verified: verified.ok,
    };
  }

  exportBundle() {
    const currentRoot = this.ledger.root();
    const entries = this.ledger.entries();
    const receipts = entries.map((entry) => {
      const proof = this.ledger.inclusionProof(entry.leaf_index);
      const check = verifyMerkleProofOffline(entry.payload, proof, currentRoot);
      return {
        receipt_id: entry.receipt_id,
        leaf_index: entry.leaf_index,
        leaf_hash: entry.leaf_hash,
        receipt: entry.payload,
        inclusion_proof: proof,
        verified: check.ok,
      };
    });
    const { tree_hash } = this.scanWorkspace();
    const body = {
      schema: WORKSPACE_BUNDLE_SCHEMA,
      exported_at: utcNowIso(),
      version: "1.0.0",
      merkle_root: currentRoot,
      total_ledger_receipts: entries.length,
      included_receipts_count: receipts.length,
      workspace_tree_hash: tree_hash,
      receipts,
    };
    return { ...body, bundle_sha256: sha256Hex(body) };
  }

  getStorageStats() {
    return this.objectStore.stats();
  }
}

export default WorkspaceRail;
