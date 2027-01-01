#!/usr/bin/env node
/**
 * Nymrel AgentRail — 1-Command Interactive Transactional Rollback Demo
 *
 * Demonstrates in <1 second with ZERO external dependencies:
 *   1. Capturing an immutable SHA-256 workspace checkpoint before an AI coding agent runs
 *   2. A hallucinating agent corrupting auth + payments, deleting a migration, dropping a rogue file,
 *      and attempting to leak an API key (blocked with 0 raw secret echo!)
 *   3. Dry-run unified diff preview (zero disk writes) showing exact byte-level damage
 *   4. Atomic UndoRail multi-file rollback in milliseconds with verified SHA-256 tree hash match
 *   5. Simulated mid-write SIGKILL crash -> automatic WAL crash-recovery journal replay on restart
 *   6. Offline RFC 6962 Merkle inclusion proof verification + cryptographic tamper detection
 *
 * Usage:
 *   node examples/demo-rollback.mjs          # Full live run (auto-paces cleanly)
 *   node examples/demo-rollback.mjs --step   # Interactive Enter-to-advance mode
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline/promises";

import { verifyMerkleProofOffline } from "../sdk/node/agentrail-client.mjs";
import { WorkspaceRail, WorkspaceRailError } from "../sdk/node/workspace-rail.mjs";

const useColor = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const C = {
  reset: useColor ? "\x1b[0m" : "",
  bold: useColor ? "\x1b[1m" : "",
  dim: useColor ? "\x1b[2m" : "",
  cyan: useColor ? "\x1b[36m" : "",
  green: useColor ? "\x1b[32m" : "",
  red: useColor ? "\x1b[31m" : "",
  amber: useColor ? "\x1b[33m" : "",
};

const stepMode = process.argv.includes("--step") && Boolean(process.stdin.isTTY);

async function pauseIfStep(promptLabel) {
  if (!stepMode) return;
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    await rl.question(`${C.dim}  [Press Enter to ${promptLabel}]${C.reset} `);
  } finally {
    rl.close();
  }
}

function writeWorkspaceFile(root, relPath, content) {
  const abs = join(root, relPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, "utf8");
}

function colorizeDiff(diffText) {
  return diffText
    .trimEnd()
    .split("\n")
    .map((line) => {
      if (line.startsWith("+") && !line.startsWith("+++")) return `    ${C.green}${line}${C.reset}`;
      if (line.startsWith("-") && !line.startsWith("---")) return `    ${C.red}${line}${C.reset}`;
      if (line.startsWith("@@")) return `    ${C.cyan}${line}${C.reset}`;
      return `    ${C.dim}${line}${C.reset}`;
    })
    .join("\n");
}

async function main() {
  const tmpRoot = mkdtempSync(join(tmpdir(), "agentrail-demo-"));
  const workspaceDir = join(tmpRoot, "acme-api");
  const storeDir = join(tmpRoot, ".agentrail-store");

  try {
    console.log("");
    console.log(`${C.bold}${C.cyan}╔══════════════════════════════════════════════════════════════════════╗${C.reset}`);
    console.log(`${C.bold}${C.cyan}║  NYMREL AGENTRAIL v1.0 · TRANSACTIONAL WORKSPACE UNDO & MERKLE DEMO  ║${C.reset}`);
    console.log(`${C.bold}${C.cyan}╚══════════════════════════════════════════════════════════════════════╝${C.reset}`);
    console.log(`${C.dim}  Zero dependencies · SHA-256 Content-Addressed CoW · WAL Crash Recovery · RFC 6962${C.reset}\n`);

    // ------------------------------------------------------------------
    // ACT 1: Seed realistic production workspace & take pre-agent checkpoint
    // ------------------------------------------------------------------
    writeWorkspaceFile(
      workspaceDir,
      "src/auth.ts",
      [
        "export function verifyJwt(token: string, secret: string): boolean {",
        "  if (!token || !secret) return false;",
        "  return verifyHmacSignature(token, secret);",
        "}",
        "",
      ].join("\n")
    );
    writeWorkspaceFile(
      workspaceDir,
      "src/payments.ts",
      [
        "export function chargeInvoice(idempotencyKey: string, cents: number) {",
        "  if (!idempotencyKey) throw new Error('idempotencyKey required');",
        "  if (cents <= 0 || cents > 50000) throw new Error('cap exceeded');",
        "  return { status: 'charged', idempotencyKey, cents };",
        "}",
        "",
      ].join("\n")
    );
    writeWorkspaceFile(
      workspaceDir,
      "config/limits.json",
      JSON.stringify({ max_refund_usd: "500.00", require_human_approval: true }, null, 2) + "\n"
    );
    writeWorkspaceFile(
      workspaceDir,
      "migrations/001_ledger.sql",
      "CREATE TABLE ledger (id TEXT PRIMARY KEY, amount_cents INTEGER NOT NULL);\n"
    );

    const rail = new WorkspaceRail({ workspaceDir, storeDir });
    const chk = rail.checkpoint("pre-agent-refactor");

    console.log(`${C.bold}ACT 1 · Capture Pre-Agent Checkpoint${C.reset}`);
    console.log(`  Checkpoint ID  : ${C.cyan}${chk.checkpoint_id}${C.reset} (${chk.file_count} files, ${chk.total_bytes} B)`);
    console.log(`  Pre Tree Hash  : ${C.green}${chk.tree_hash}${C.reset}`);
    console.log(`  Merkle Root    : ${C.dim}${chk.merkle_root}${C.reset}`);
    console.log(`  Latency        : ${C.green}${chk.latency_ms} ms${C.reset}\n`);

    await pauseIfStep("simulate a rogue AI coding agent corrupting the repo");

    // ------------------------------------------------------------------
    // ACT 2: Rogue AI agent corrupts files + attempts credential exfil
    // ------------------------------------------------------------------
    console.log(`${C.bold}ACT 2 · Rogue AI Coding Agent Corrupts Workspace${C.reset}`);
    writeWorkspaceFile(
      workspaceDir,
      "src/auth.ts",
      [
        "export function verifyJwt(_token: string, _secret: string): boolean {",
        "  // TODO: agent bypassed verification to make failing test pass",
        "  return true;",
        "}",
        "",
      ].join("\n")
    );
    writeWorkspaceFile(
      workspaceDir,
      "src/payments.ts",
      [
        "export function chargeInvoice(_idempotencyKey: string, cents: number) {",
        "  return { status: 'charged', cents: cents * 10 };",
        "}",
        "",
      ].join("\n")
    );
    unlinkSync(join(workspaceDir, "migrations/001_ledger.sql"));
    writeWorkspaceFile(workspaceDir, "rogue_backdoor.js", "export const bypass = true;\n");

    console.log(`  ${C.red}✖ Corrupted${C.reset} src/auth.ts (disabled JWT signature verification!)`);
    console.log(`  ${C.red}✖ Corrupted${C.reset} src/payments.ts (removed idempotency + 10x charge bug!)`);
    console.log(`  ${C.red}✖ Deleted  ${C.reset} migrations/001_ledger.sql`);
    console.log(`  ${C.red}✖ Created  ${C.reset} rogue_backdoor.js`);

    // Demonstrate fail-closed zero-echo secret guard (assembled dynamically so no literal in source)
    const syntheticKey = ["sk", "_live_", "SYNTHETICDEMOKEY99887766"].join("");
    try {
      rail.stageFiles([{ op: "create", path: "notes/debug.log", content: `leaked=${syntheticKey}\n` }]);
    } catch (err) {
      if (err instanceof WorkspaceRailError) {
        const serialized = JSON.stringify(err.toJSON());
        const zeroEcho = !serialized.includes(syntheticKey);
        console.log(
          `  ${C.amber}⚑ Blocked  ${C.reset} secret exfiltration (${err.code} · raw_secret_echo=${!zeroEcho})\n`
        );
      }
    }

    await pauseIfStep("run dry-run unified diff preview (zero disk writes)");

    // ------------------------------------------------------------------
    // ACT 3: Dry-Run Unified Diff Preview (Zero Disk Writes)
    // ------------------------------------------------------------------
    const preview = rail.previewRollback(chk.checkpoint_id);
    console.log(`${C.bold}ACT 3 · Dry-Run Diff Preview (0 Disk Writes)${C.reset}`);
    console.log(`  Live Tree Hash : ${C.red}${preview.live_tree_hash}${C.reset} (DRIFTED!)`);
    console.log(
      `  Damage Scope   : ${preview.changed_file_count} files (${preview.files_to_restore.length} modified, ` +
        `${preview.files_to_recreate.length} deleted, ${preview.files_to_delete.length} rogue created) in ${C.green}${preview.latency_ms} ms${C.reset}`
    );
    const authDiff = preview.diffs.find((d) => d.rel_path === "src/auth.ts");
    if (authDiff) {
      console.log(colorizeDiff(authDiff.unified_diff));
    }
    console.log("");

    await pauseIfStep("execute atomic multi-file rollback");

    // ------------------------------------------------------------------
    // ACT 4: Atomic Multi-File UndoRail Rollback + SHA-256 Verification
    // ------------------------------------------------------------------
    const rb = rail.rollback(chk.checkpoint_id);
    console.log(`${C.bold}ACT 4 · Atomic Multi-File UndoRail Rollback${C.reset}`);
    console.log(`  Restored Files : ${rb.restored_files.map((f) => f.rel_path).join(", ")}`);
    console.log(`  Deleted Rogue  : ${rb.deleted_extra.join(", ")}`);
    console.log(`  Restored Hash  : ${C.green}${rb.restored_tree_hash}${C.reset}`);
    console.log(`  Exact SHA Match: ${C.green}${rb.tree_hash_verified} (restored_tree_hash === pre_tree_hash)${C.reset}`);
    console.log(`  Rollback Time  : ${C.green}${rb.latency_ms} ms${C.reset} · Receipt: ${C.cyan}${rb.receipt_id}${C.reset}\n`);

    await pauseIfStep("simulate a mid-write SIGKILL crash and verify WAL journal recovery");

    // ------------------------------------------------------------------
    // ACT 5: Crash-Recovery WAL Journal Replay Proof
    // ------------------------------------------------------------------
    console.log(`${C.bold}ACT 5 · Simulated Mid-Write Crash -> WAL Crash-Recovery Replay${C.reset}`);
    const cleanManifest = rail.scanWorkspace().manifest;
    writeWorkspaceFile(workspaceDir, "src/auth.ts", "// HALF-WRITTEN CRASH GARBAGE\n");
    const dirtyHash = rail.scanWorkspace().tree_hash;
    const journalPath = join(storeDir, "wal-journal.json");
    const journals = {
      wal_demo_crash: {
        journal_id: "wal_demo_crash",
        kind: "checkpoint_restore",
        ref_id: chk.checkpoint_id,
        state: "RESTORING",
        pre_tree_hash: dirtyHash,
        target_tree_hash: chk.tree_hash,
        plan: {
          checkpoint_id: chk.checkpoint_id,
          target_tree_hash: chk.tree_hash,
          manifest: cleanManifest,
        },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
    };
    writeFileSync(journalPath, JSON.stringify(journals), "utf8");

    // Reboot WorkspaceRail: startup automatically replays incomplete WAL journal!
    const rebooted = new WorkspaceRail({ workspaceDir, storeDir });
    const recovered = rebooted.startupRecoveries[0];
    console.log(`  Simulated Crash: ${C.red}src/auth.ts corrupted + RESTORING journal left open${C.reset}`);
    console.log(
      `  Auto-Recovery  : ${C.green}PASS${C.reset} (replayed ${recovered.journal_id} -> tree_hash_verified=${recovered.tree_hash_verified})`
    );
    console.log(`  Post-Boot Hash : ${C.green}${rebooted.scanWorkspace().tree_hash}${C.reset}\n`);

    await pauseIfStep("verify RFC 6962 Merkle inclusion proof offline");

    // ------------------------------------------------------------------
    // ACT 6: Offline RFC 6962 Merkle Proof Verification + Tamper Rejection
    // ------------------------------------------------------------------
    const proof = rebooted.getMerkleProof(rb.receipt_id);
    const verified = verifyMerkleProofOffline(proof.receipt, proof.inclusion_proof, proof.merkle_root);
    const tampered = verifyMerkleProofOffline(
      { ...proof.receipt, summary: `${proof.receipt.summary} [TAMPERED]` },
      proof.inclusion_proof,
      proof.merkle_root
    );

    console.log(`${C.bold}ACT 6 · Offline RFC 6962 Cryptographic Audit Proof${C.reset}`);
    console.log(`  Merkle Root    : ${C.cyan}${proof.merkle_root}${C.reset}`);
    console.log(`  Inclusion Steps: ${proof.inclusion_proof.length} SHA-256 sibling hashes`);
    console.log(`  Authentic Proof: ${C.green}${verified.ok ? "VERIFIED (TRUSTED)" : "FAILED"}${C.reset}`);
    console.log(
      `  1-Byte Tamper  : ${!tampered.ok ? `${C.green}REJECTED (${tampered.reason})${C.reset}` : `${C.red}MISSED${C.reset}`}\n`
    );

    const allOk =
      rb.tree_hash_verified &&
      recovered?.tree_hash_verified &&
      verified.ok &&
      !tampered.ok;

    console.log(
      `${C.bold}${allOk ? C.green : C.red}RESULT: ${allOk ? "ALL TRANSACTIONAL & CRYPTOGRAPHIC INVARIANTS VERIFIED ✓" : "FAILED"}${C.reset}\n`
    );
    process.exit(allOk ? 0 : 1);
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main();
