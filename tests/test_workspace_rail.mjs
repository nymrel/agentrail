/**
 * Nymrel AgentRail — Node 20+ WorkspaceRail, Crash-Recovery WAL, Node MCP Stdio &
 * Cross-Runtime Python <-> Node RFC 6962 Cryptographic Parity Test Suite.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { verifyMerkleProofOffline } from "../sdk/node/agentrail-client.mjs";
import { WorkspaceRail, WorkspaceRailError } from "../sdk/node/workspace-rail.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

function writeRel(root, rel, content) {
  const abs = join(root, rel);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, "utf8");
}

function frameMcp(obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii"), body]);
}

test("WorkspaceRail checkpoint, dedup, dry-run diff, atomic rollback & ShadowBranch CoW staging", () => {
  const tmp = mkdtempSync(join(tmpdir(), "agentrail-ws-unit-"));
  const ws = join(tmp, "repo");
  const store = join(tmp, "store");
  try {
    writeRel(ws, ".git/config", "[core]\n\tbare = false\n");
    writeRel(ws, ".env", "LOCAL_ONLY=1\n");
    writeRel(ws, "src/app.js", "export const ok = true;\n");
    writeRel(ws, "src/math.js", "export const add = (a, b) => a + b;\n");

    const rail = new WorkspaceRail({ workspaceDir: ws, storeDir: store });
    const chk1 = rail.checkpoint("initial");
    assert.equal(chk1.file_count, 2);
    assert.equal(chk1.new_blobs_written, 2);
    assert.equal(chk1.skipped_sensitive_count, 1);

    // Dedup check: second checkpoint reuses 100% of blobs
    const chk2 = rail.checkpoint("dedup");
    assert.equal(chk2.new_blobs_written, 0);
    assert.equal(chk2.reused_blobs, 2);
    assert.equal(chk2.tree_hash, chk1.tree_hash);

    // Corrupt workspace
    writeRel(ws, "src/app.js", "export const ok = false; // broken\n");
    unlinkSync(join(ws, "src/math.js"));
    writeRel(ws, "nested/rogue.js", "rogue();\n");

    // Dry-run rollback must NOT touch disk
    const dry = rail.rollback(chk1.checkpoint_id, { dryRun: true });
    assert.equal(dry.dry_run, true);
    assert.equal(dry.rolled_back, false);
    assert.equal(dry.changed_file_count, 3);
    assert.equal(existsSync(join(ws, "nested/rogue.js")), true);

    // Real atomic rollback restores exact SHA-256 tree hash and prunes empty nested dir
    const rb = rail.rollback(chk1.checkpoint_id);
    assert.equal(rb.rolled_back, true);
    assert.equal(rb.tree_hash_verified, true);
    assert.equal(rb.restored_tree_hash, chk1.tree_hash);
    assert.equal(existsSync(join(ws, "nested")), false);
    assert.equal(readFileSync(join(ws, "src/math.js"), "utf8"), "export const add = (a, b) => a + b;\n");
    assert.equal(existsSync(join(ws, ".env")), true);
    assert.equal(existsSync(join(ws, ".git/config")), true);

    // ShadowBranch CoW staging -> 0 live disk writes until commit -> undoStage restores pre_tree_hash
    const staged = rail.stageFiles([
      { op: "update", path: "src/app.js", content: "export const ok = 'staged';\n" },
      { op: "create", path: "docs/notes.md", content: "# Notes\n" },
    ]);
    assert.equal(readFileSync(join(ws, "src/app.js"), "utf8"), "export const ok = true;\n");
    assert.equal(existsSync(join(ws, "docs/notes.md")), false);

    const committed = rail.commitStage(staged.branch_id);
    assert.equal(committed.committed, true);
    assert.equal(readFileSync(join(ws, "src/app.js"), "utf8"), "export const ok = 'staged';\n");
    assert.equal(existsSync(join(ws, "docs/notes.md")), true);

    const undone = rail.undoStage(staged.branch_id);
    assert.equal(undone.tree_hash_verified, true);
    assert.equal(undone.restored_tree_hash, chk1.tree_hash);
    assert.equal(existsSync(join(ws, "docs")), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("WorkspaceRail security guards: zero-echo secrets, traversal, Windows reserved names & symlink/junction escape", () => {
  const tmp = mkdtempSync(join(tmpdir(), "agentrail-ws-sec-"));
  const ws = join(tmp, "repo");
  const store = join(tmp, "store");
  const outside = join(tmp, "outside");
  try {
    writeRel(ws, "readme.txt", "clean\n");
    writeRel(outside, "victim.txt", "DO_NOT_TOUCH\n");
    const rail = new WorkspaceRail({ workspaceDir: ws, storeDir: store });

    // 1. Secret zero-echo block
    const synSecret = ["ghp", "_", "SyntheticNodeTestToken99887766"].join("");
    assert.throws(
      () => rail.stageFiles([{ op: "create", path: "notes/leak.txt", content: `tok=${synSecret}\n` }]),
      (err) => {
        assert.ok(err instanceof WorkspaceRailError);
        assert.equal(err.code, "ERR_SECRET_EXFILTRATION_BLOCKED");
        assert.equal(JSON.stringify(err.toJSON()).includes(synSecret), false);
        return true;
      }
    );

    // 2. Traversal, sensitive files & Windows reserved names
    for (const [badPath, expectedCode] of [
      ["../outside.txt", "ERR_PATH_TRAVERSAL"],
      ["sub/%252e%252e/pwn.txt", "ERR_DOUBLE_URI_ENCODING"],
      [".env.local", "ERR_SENSITIVE_PATH"],
      [".git/config", "ERR_SENSITIVE_PATH"],
      ["CON.txt", "ERR_WINDOWS_RESERVED_PATH"],
      ["sub/NUL", "ERR_WINDOWS_RESERVED_PATH"],
      ["notes.txt:ads", "ERR_WINDOWS_RESERVED_PATH"],
    ]) {
      assert.throws(
        () => rail.stageFiles([{ op: "create", path: badPath, content: "x" }]),
        (err) => {
          assert.ok(err instanceof WorkspaceRailError);
          assert.equal(err.code, expectedCode, `Wrong code for ${badPath}: ${err.code}`);
          return true;
        }
      );
    }

    // 3. Symlink (POSIX) / NTFS junction (Windows) redirect rejected fail-closed
    const linkPath = join(ws, "escaped_link");
    if (process.platform === "win32") {
      execFileSync("cmd", ["/c", "mklink", "/J", linkPath, outside], { stdio: "ignore" });
    } else {
      symlinkSync(outside, linkPath);
    }
    assert.throws(
      () => rail.stageFiles([{ op: "create", path: "escaped_link/pwn.txt", content: "bad" }]),
      (err) => {
        assert.ok(err instanceof WorkspaceRailError);
        assert.equal(err.code, "ERR_SYMLINK_ESCAPE");
        return true;
      }
    );
    assert.throws(
      () => rail.checkpoint("should_block_redirect"),
      (err) => {
        assert.ok(err instanceof WorkspaceRailError);
        assert.equal(err.code, "ERR_SYMLINK_ESCAPE");
        return true;
      }
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("WorkspaceRail WAL crash-recovery journal replays interrupted commit & restore on reboot", () => {
  const tmp = mkdtempSync(join(tmpdir(), "agentrail-ws-wal-"));
  const ws = join(tmp, "repo");
  const store = join(tmp, "store");
  try {
    writeRel(ws, "src/core.js", "export const v = 1;\n");
    const rail = new WorkspaceRail({ workspaceDir: ws, storeDir: store });
    const chk = rail.checkpoint("golden");
    const preManifest = rail.scanWorkspace().manifest;

    // Simulate SIGKILL during stage_commit leaving corrupted live disk + COMMITTING journal
    writeRel(ws, "src/core.js", "export const v = 'HALF_WRITTEN';\n");
    writeRel(ws, "orphan.js", "should_be_deleted\n");
    writeFileSync(
      join(store, "wal-journal.json"),
      JSON.stringify({
        wal_crash_commit: {
          journal_id: "wal_crash_commit",
          kind: "stage_commit",
          ref_id: "br_crashed",
          state: "COMMITTING",
          pre_tree_hash: chk.tree_hash,
          target_tree_hash: null,
          plan: { branch_id: "br_crashed", pre_tree_hash: chk.tree_hash, pre_manifest: preManifest },
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      }),
      "utf8"
    );

    // Reboot: auto-recovery heals workspace and emits RFC 6962 receipt
    const rebooted = new WorkspaceRail({ workspaceDir: ws, storeDir: store });
    assert.equal(rebooted.startupRecoveries.length, 1);
    assert.equal(rebooted.startupRecoveries[0].tree_hash_verified, true);
    assert.equal(rebooted.scanWorkspace().tree_hash, chk.tree_hash);
    assert.equal(existsSync(join(ws, "orphan.js")), false);
    assert.equal(existsSync(join(store, "wal-journal.json")), false);

    const proof = rebooted.getMerkleProof(rebooted.startupRecoveries[0].receipt_id);
    assert.equal(verifyMerkleProofOffline(proof.receipt, proof.inclusion_proof, proof.merkle_root).ok, true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Cross-runtime cryptographic parity: Node WorkspaceRail tree hash & RFC 6962 bundle verify in Python", () => {
  const tmp = mkdtempSync(join(tmpdir(), "agentrail-xrt-"));
  const ws = join(tmp, "repo");
  const store = join(tmp, "store");
  const bundlePath = join(tmp, "node-bundle.json");
  try {
    writeRel(ws, "a/alpha.txt", "Alpha line 1\n");
    writeRel(ws, "b/beta.json", '{"ok":true,"n":42}\n');

    const rail = new WorkspaceRail({ workspaceDir: ws, storeDir: store });
    const chk = rail.checkpoint("cross_runtime");
    writeRel(ws, "a/alpha.txt", "mutated\n");
    rail.rollback(chk.checkpoint_id);
    const bundle = rail.exportBundle();
    writeFileSync(bundlePath, JSON.stringify(bundle), "utf8");

    const pythonBin = process.env.AGENTRAIL_PYTHON || "python3";
    const pyScript = [
      "import json, sys",
      "from pathlib import Path",
      "from agentrail_app.core.cow_files import compute_workspace_tree_hash",
      "from agentrail_app.core.merkle import MerkleLog",
      "ws = Path(sys.argv[1])",
      "bundle = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))",
      "py_tree_hash, _ = compute_workspace_tree_hash(ws)",
      "assert py_tree_hash == bundle['workspace_tree_hash'], f'{py_tree_hash} != {bundle[\"workspace_tree_hash\"]}'",
      "root = bundle['merkle_root']",
      "for item in bundle['receipts']:",
      "    ok = MerkleLog.verify_inclusion_proof(item['receipt'], item['inclusion_proof'], root)",
      "    assert ok, f'Python Merkle verify failed for {item[\"receipt_id\"]}'",
      "print('CROSS_RUNTIME_OK', len(bundle['receipts']))",
    ].join("\n");

    const out = execFileSync(pythonBin, ["-B", "-c", pyScript, ws, bundlePath], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.ok(out.includes("CROSS_RUNTIME_OK"), `Unexpected Python output: ${out}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Node MCP stdio adapter handles NDJSON, Content-Length, checkpoint rollback & malformed -32700 recovery", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "agentrail-node-mcp-"));
  const ws = join(tmp, "repo");
  const store = join(tmp, "store");
  writeRel(ws, "app.ts", "export const safe = true;\n");

  const proc = spawn(
    process.execPath,
    [join(REPO_ROOT, "sdk/node/agentrail-mcp.mjs"), "--workspace-dir", ws, "--data-dir", store],
    { stdio: ["pipe", "pipe", "pipe"] }
  );

  try {
    const responses = [];
    let outBuf = Buffer.alloc(0);

    const nextMessage = (framing) =>
      new Promise((resolveMsg, rejectMsg) => {
        const timer = setTimeout(() => rejectMsg(new Error("Timed out waiting for Node MCP response")), 8000);
        const tryParse = () => {
          if (framing === "ndjson") {
            const nl = outBuf.indexOf(0x0a);
            if (nl !== -1) {
              const line = outBuf.subarray(0, nl).toString("utf8");
              outBuf = outBuf.subarray(nl + 1);
              clearTimeout(timer);
              proc.stdout.off("data", onData);
              resolveMsg(JSON.parse(line));
              return true;
            }
          } else {
            const sep = outBuf.indexOf("\r\n\r\n");
            if (sep !== -1) {
              const hdr = outBuf.subarray(0, sep).toString("ascii");
              const m = hdr.match(/content-length\s*:\s*(\d+)/i);
              const len = m ? Number(m[1]) : 0;
              if (outBuf.length >= sep + 4 + len) {
                const body = outBuf.subarray(sep + 4, sep + 4 + len).toString("utf8");
                outBuf = outBuf.subarray(sep + 4 + len);
                clearTimeout(timer);
                proc.stdout.off("data", onData);
                resolveMsg(JSON.parse(body));
                return true;
              }
            }
          }
          return false;
        };
        const onData = (chunk) => {
          outBuf = Buffer.concat([outBuf, chunk]);
          tryParse();
        };
        if (!tryParse()) {
          proc.stdout.on("data", onData);
        }
      });

    // 1. NDJSON initialize + tools/list
    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
    const rInit = await nextMessage("ndjson");
    assert.equal(rInit.id, 1);
    assert.equal(rInit.result.serverInfo.name, "nymrel-agentrail-node");

    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
    const rList = await nextMessage("ndjson");
    assert.equal(rList.result.tools.length, 9);

    // 2. Content-Length checkpoint -> corrupt -> rollback -> verify proof
    proc.stdin.write(
      frameMcp({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "agentrail_checkpoint_create", arguments: { label: "mcp_node" } },
      })
    );
    const rChk = await nextMessage("content-length");
    assert.equal(rChk.result.isError, false);
    const chkId = rChk.result.structuredContent.checkpoint_id;

    writeRel(ws, "app.ts", "export const safe = false;\n");
    proc.stdin.write(
      frameMcp({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "agentrail_checkpoint_rollback", arguments: { checkpoint_id: chkId } },
      })
    );
    const rRb = await nextMessage("content-length");
    assert.equal(rRb.result.isError, false);
    assert.equal(rRb.result.structuredContent.tree_hash_verified, true);
    assert.equal(readFileSync(join(ws, "app.ts"), "utf8"), "export const safe = true;\n");

    // 3. Malformed negative Content-Length -> -32700 without crashing, then ping succeeds!
    proc.stdin.write("Content-Length: -9\r\n\r\n");
    const rErr = await nextMessage("content-length");
    assert.equal(rErr.error.code, -32700);

    proc.stdin.write(frameMcp({ jsonrpc: "2.0", id: 5, method: "ping" }));
    const rPing = await nextMessage("content-length");
    assert.equal(rPing.id, 5);
    assert.deepEqual(rPing.result, {});
    responses.push(rPing);
    assert.equal(responses.length, 1);
  } finally {
    proc.stdin.end();
    await new Promise((r) => proc.once("exit", r));
    rmSync(tmp, { recursive: true, force: true });
  }
});
