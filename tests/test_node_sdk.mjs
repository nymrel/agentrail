/**
 * Nymrel AgentRail — Live Node 20+ ESM SDK & Offline RFC 6962 Cross-Runtime E2E Suite
 *
 * Launches `agentrail_app.server --port 0` ephemerally, exercises the full 7-in-1
 * lifecycle through `AgentRailClient`, independently verifies Python's RFC 6962
 * Merkle inclusion proofs offline in pure Node JS (`verifyMerkleProofOffline`),
 * and proves cryptographic tamper rejection.
 */

import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  AgentRailApiError,
  AgentRailClient,
  DEFAULT_BASE_URL,
  verifyMerkleProofOffline,
} from "../sdk/node/agentrail-client.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

let serverProc = null;
let dataDir = null;
let baseUrl = "";
let client = null;

function startEphemeralServer() {
  return new Promise((resolvePromise, rejectPromise) => {
    dataDir = mkdtempSync(join(tmpdir(), "agentrail-node-e2e-"));
    const pythonBin = process.env.AGENTRAIL_PYTHON || "python3";

    serverProc = spawn(
      pythonBin,
      ["-B", "-m", "agentrail_app.server", "--port", "0", "--data-dir", dataDir],
      {
        cwd: REPO_ROOT,
        stdio: ["ignore", "pipe", "pipe"],
      }
    );

    let stdoutBuf = "";
    let stderrBuf = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        rejectPromise(
          new Error(`Timed out waiting for AgentRail server URL. stdout=${stdoutBuf} stderr=${stderrBuf}`)
        );
      }
    }, 15000);

    serverProc.stdout.on("data", (chunk) => {
      stdoutBuf += chunk.toString("utf8");
      const match = stdoutBuf.match(/http:\/\/127\.0\.0\.1:(\d+)/);
      if (match && !settled) {
        settled = true;
        clearTimeout(timer);
        resolvePromise(match[0]);
      }
    });

    serverProc.stderr.on("data", (chunk) => {
      stderrBuf += chunk.toString("utf8");
    });

    serverProc.on("error", (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        rejectPromise(err);
      }
    });

    serverProc.on("exit", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        rejectPromise(new Error(`Server exited early (code=${code}). stderr=${stderrBuf}`));
      }
    });
  });
}

before(async () => {
  baseUrl = await startEphemeralServer();
  client = new AgentRailClient({ baseUrl });
});

after(async () => {
  if (serverProc && !serverProc.killed) {
    serverProc.kill("SIGTERM");
    await new Promise((res) => {
      const fallback = setTimeout(() => {
        try {
          serverProc.kill("SIGKILL");
        } catch {
          // ignore
        }
        res();
      }, 3000);
      serverProc.once("exit", () => {
        clearTimeout(fallback);
        res();
      });
    });
  }
  if (dataDir) {
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("AgentRailClient defaults to http://127.0.0.1:4314 matching Python server DEFAULT_PORT", () => {
  const defaultClient = new AgentRailClient();
  assert.equal(DEFAULT_BASE_URL, "http://127.0.0.1:4314");
  assert.equal(defaultClient.baseUrl, "http://127.0.0.1:4314");

  const pythonBin = process.env.AGENTRAIL_PYTHON || "python3";
  const pyPort = execFileSync(
    pythonBin,
    ["-B", "-c", "from agentrail_app.server import DEFAULT_PORT; print(DEFAULT_PORT)"],
    { cwd: REPO_ROOT, encoding: "utf8" }
  ).trim();
  assert.equal(defaultClient.baseUrl, `http://127.0.0.1:${pyPort}`);
});

test("health and state endpoints respond cleanly on ephemeral port", async () => {
  const health = await client.health();
  assert.equal(health.ok, true);
  assert.equal(health.service, "nymrel-agentrail");
  assert.equal(health.synthetic_mock_only, true);
  assert.equal(health.live_external_systems_contacted, false);

  const state = await client.state();
  assert.equal(typeof state.merkle_root, "string");
  assert.equal(state.merkle_root.length, 64);
});

test("full 7-in-1 lifecycle + offline RFC 6962 Merkle proof verification & tamper rejection", async () => {
  // 1. PermitMesh policy refusal with zero raw secret echo (dynamically constructed)
  const syntheticSecret = ["sk", "_live_", "SYNTHETICNODESDK99887766"].join("");
  const pol = await client.policyCheck({
    action: "comms.send_email",
    operation: { body: `debug credential=${syntheticSecret}` },
  });
  assert.equal(pol.decision, "DENY");
  assert.equal(pol.code, "ERR_SECRET_EXFILTRATION_BLOCKED");
  assert.equal(JSON.stringify(pol).includes(syntheticSecret), false);

  // 2. Stage 6-step Multi-SaaS + local Sandstorm CoW file overlay
  const stagedSaas = await client.stageSaas({
    scenario_id: "sla_renewal_rescue",
    include_irreversible: true,
  });
  const branchId = stagedSaas.branch_id;
  assert.ok(branchId);

  const stagedFiles = await client.stageFiles(branchId, {
    changes: [
      {
        op: "create",
        path: "config.json",
        content: JSON.stringify({ sla_credit_cap_usd: 650, node_sdk_e2e: true }, null, 2) + "\n",
      },
    ],
  });
  assert.equal(stagedFiles.files.staged_count, 1);

  // 3. Inject upstream drift + 3-way rebase
  const drifted = await client.injectDrift(branchId, { kind: "non_conflicting" });
  assert.equal(drifted.drift.drift_class, "NON_CONFLICTING_DRIFT");
  const rebased = await client.rebase(branchId);
  assert.equal(rebased.new_drift_class, "CLEAN");

  const diff = await client.previewDiff(branchId);
  assert.equal(diff.plan_digest.length, 64);
  assert.equal(diff.preview_sha256.length, 64);

  // 4. Open HumanGate mobile token -> verify auto_approve=True refused (HTTP 403) -> approve as human
  const gate = await client.openHumanGate(branchId, {
    reason: "Node SDK E2E human approval test",
  });
  assert.ok(gate.token);
  assert.ok(gate.mobile_path.startsWith("/h/"));

  await assert.rejects(
    () =>
      client.resolveHumanGate(gate.token, {
        decision: "approve",
        approver: "rogue_node_bot",
        auto_approve: true,
        expected_plan_digest: diff.plan_digest,
        expected_preview_sha256: diff.preview_sha256,
      }),
    (err) => {
      assert.ok(err instanceof AgentRailApiError);
      assert.equal(err.status, 403);
      assert.equal(err.code, "AUTO_APPROVE_FORBIDDEN");
      return true;
    }
  );

  const approved = await client.resolveHumanGate(gate.token, {
    decision: "approve",
    actor_kind: "human",
    approver: "node_e2e_operator",
    quote: "Verified exact digests in Node ESM SDK",
    expected_plan_digest: diff.plan_digest,
    expected_preview_sha256: diff.preview_sha256,
  });
  assert.equal(approved.status, "APPROVED");

  // 5. Commit 2-phase CAS + 1-click UndoRail with CoW tree hash verification
  const committed = await client.commit(branchId);
  assert.equal(committed.status, "COMMITTED");
  assert.equal(committed.files.files_changed, 1);

  const undone = await client.undo(branchId);
  assert.equal(undone.undo_status, "PARTIAL_UNDO_WITH_IRREVERSIBLE_RESIDUAL");
  assert.equal(undone.files.tree_hash_verified, true);

  // 6. TraceForge <1ms fast-path compile, execute & drift circuit-breaker
  const compiled = await client.compileFastpath({ preset_id: "saas_ops_triage" });
  assert.equal(compiled.status, "PROMOTED");

  const executed = await client.executeFastpath({
    routine_id: compiled.routine_id,
    inputs: { account_id: "acct_acme_001", max_tickets: 5 },
    drift_mode: "none",
  });
  assert.equal(executed.status, "EXECUTED");
  assert.equal(executed.tokens_used, 0);

  const breaker = await client.executeFastpath({
    routine_id: compiled.routine_id,
    inputs: { account_id: "acct_acme_001", max_tickets: 5 },
    drift_mode: "type_mismatch",
  });
  assert.equal(breaker.status, "FALLBACK_TO_LLM");
  assert.equal(breaker.downstream_tool_calls, 0);

  // 7. Cross-runtime RFC 6962 offline Merkle verification in pure JS across ALL bundle receipts
  const bundle = await client.exportBundle();
  assert.ok(bundle.receipts.length >= 8);

  for (const item of bundle.receipts) {
    const check = verifyMerkleProofOffline(
      item.receipt,
      item.inclusion_proof,
      bundle.merkle_root
    );
    assert.equal(
      check.ok,
      true,
      `Offline RFC 6962 proof failed for ${item.receipt_id}: ${JSON.stringify(check)}`
    );
    assert.equal(check.computed_root, bundle.merkle_root);
  }

  // 8. Fetch single commit proof & verify sandboxed SVG badge endpoint
  const commitProof = await client.getMerkleProof(committed.receipt_id);
  const commitVerify = verifyMerkleProofOffline(
    commitProof.receipt,
    commitProof.inclusion_proof,
    commitProof.merkle_root
  );
  assert.equal(commitVerify.ok, true);

  const badgeResp = await fetch(`${baseUrl}/api/receipts/${encodeURIComponent(committed.receipt_id)}/badge.svg`);
  assert.equal(badgeResp.status, 200);
  assert.equal(badgeResp.headers.get("content-type"), "image/svg+xml; charset=utf-8");
  assert.equal(
    badgeResp.headers.get("content-security-policy"),
    "default-src 'none'; style-src 'unsafe-inline'; sandbox"
  );
  const svgText = await badgeResp.text();
  assert.ok(svgText.includes("<svg") && svgText.includes("TRUSTED"));

  // 9. Cryptographic tamper rejection tests (receipt mutation, proof mutation, root mutation)
  const tamperedReceipt = {
    ...commitProof.receipt,
    summary: `${commitProof.receipt.summary} [TAMPERED]`,
  };
  const badReceiptCheck = verifyMerkleProofOffline(
    tamperedReceipt,
    commitProof.inclusion_proof,
    commitProof.merkle_root
  );
  assert.equal(badReceiptCheck.ok, false);
  assert.equal(badReceiptCheck.reason, "merkle_root_mismatch");

  assert.ok(commitProof.inclusion_proof.length > 0, "Expected non-empty inclusion proof for multi-leaf tree");
  const tamperedProof = commitProof.inclusion_proof.map((step, idx) =>
    idx === 0
      ? {
          ...step,
          hash: (step.hash[0] === "a" ? "b" : "a") + step.hash.slice(1),
        }
      : step
  );
  const badProofCheck = verifyMerkleProofOffline(
    commitProof.receipt,
    tamperedProof,
    commitProof.merkle_root
  );
  assert.equal(badProofCheck.ok, false);
  assert.equal(badProofCheck.reason, "merkle_root_mismatch");

  const flippedRoot = (commitProof.merkle_root[0] === "0" ? "1" : "0") + commitProof.merkle_root.slice(1);
  const badRootCheck = verifyMerkleProofOffline(
    commitProof.receipt,
    commitProof.inclusion_proof,
    flippedRoot
  );
  assert.equal(badRootCheck.ok, false);
  assert.equal(badRootCheck.reason, "merkle_root_mismatch");
});
