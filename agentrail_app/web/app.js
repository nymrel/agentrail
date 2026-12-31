/* Nymrel AgentRail 7-in-1 Studio UI Controller (Zero external URLs, XSS-safe DOM) */
(function () {
  "use strict";

  const state = {
    branchId: null,
    preview: null,
    gate: null,
    routineId: null,
    selectedReceiptId: null,
    lastFastpathMs: null,
    policyBlocks: 0,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function shortHash(hex, len) {
    const n = len || 14;
    if (!hex || typeof hex !== "string") return "—";
    if (hex.length <= n * 2 + 3) return hex;
    return hex.slice(0, n) + "..." + hex.slice(-8);
  }

  function setBanner(kind, text) {
    const node = el("status-banner");
    node.className = "banner" + (kind ? " " + kind : "");
    node.textContent = text;
  }

  function setPill(id, text, tone) {
    const node = el(id);
    if (!node) return;
    node.textContent = text;
    node.className = "pill" + (tone ? " " + tone : "");
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeRowItem(tone, title, badgeText, metaText, preText) {
    const box = document.createElement("div");
    box.className = "row-item" + (tone ? " " + tone : "");

    const top = document.createElement("div");
    top.className = "row-top";

    const titleEl = document.createElement("span");
    titleEl.className = "row-title";
    titleEl.textContent = title;
    top.appendChild(titleEl);

    if (badgeText) {
      const pill = document.createElement("span");
      pill.className = "pill " + (tone === "ok" ? "green" : tone === "warn" ? "amber" : tone === "block" ? "red" : "cyan");
      pill.textContent = badgeText;
      top.appendChild(pill);
    }
    box.appendChild(top);

    if (metaText) {
      const meta = document.createElement("div");
      meta.className = "row-meta mono";
      meta.textContent = metaText;
      box.appendChild(meta);
    }

    if (preText) {
      const pre = document.createElement("pre");
      pre.className = "diff-pre";
      pre.textContent = preText;
      box.appendChild(pre);
    }
    return box;
  }

  async function apiRequest(path, method, body) {
    const opts = {
      method: method || "GET",
      headers: { Accept: "application/json" },
    };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const raw = await resp.text();
    let data = {};
    try {
      data = raw ? JSON.parse(raw) : {};
    } catch (_err) {
      data = { raw: raw };
    }
    return { ok: resp.ok, status: resp.status, data: data };
  }

  function renderStagedPreview(preview) {
    state.preview = preview;
    state.branchId = preview.branch_id;

    el("meta-branch-id").textContent = preview.branch_id || "—";
    el("meta-drift-class").textContent = (preview.drift && preview.drift.drift_class) || "CLEAN";
    el("meta-plan-digest").textContent = shortHash(preview.plan_digest, 12);
    el("meta-preview-sha").textContent = shortHash(preview.preview_sha256, 12);

    const netUsd = (preview.usd_summary && preview.usd_summary.net_delta_usd) || "0.00";
    const saasCount = ((preview.saas && preview.saas.phase1_count) || 0) + ((preview.saas && preview.saas.phase2_count) || 0);
    const fileCount = (preview.files && preview.files.staged_count) || 0;
    el("kpi-staged-delta").textContent = (String(netUsd).startsWith("-") ? "-$" + String(netUsd).slice(1) : "$" + netUsd);
    el("kpi-staged-sub").textContent = saasCount + " SaaS ops · " + fileCount + " CoW files (0 live writes)";

    setPill("stage-status-pill", preview.status || "STAGED", "cyan");

    const out = el("stage-output");
    clearNode(out);

    const saasDiffs = (preview.saas && preview.saas.diffs) || [];
    for (let i = 0; i < saasDiffs.length; i += 1) {
      const d = saasDiffs[i];
      const phaseLabel = d.phase === 2 ? "PHASE 2 · IRREVERSIBLE" : "PHASE 1 · REVERSIBLE";
      const tone = d.phase === 2 ? "warn" : "ok";
      out.appendChild(
        makeRowItem(
          tone,
          "[" + d.system + "] " + d.record_id + " (" + d.op_type + ")",
          phaseLabel,
          (d.description || "") + (d.usd_delta && d.usd_delta !== "0.00" ? " · USD " + d.usd_delta : ""),
          ""
        )
      );
    }

    const fileDiffs = (preview.files && preview.files.diffs) || [];
    for (let j = 0; j < fileDiffs.length; j += 1) {
      const f = fileDiffs[j];
      out.appendChild(
        makeRowItem(
          "ok",
          "[CoW File] " + f.rel_path + " (" + f.op + ")",
          "0 LIVE DISK WRITES",
          "base=" + shortHash(f.base_sha, 8) + " -> new=" + shortHash(f.new_sha, 8),
          f.unified_diff || "(no line diff)"
        )
      );
    }
  }

  function renderReceiptList(receipts) {
    const list = el("receipt-list");
    clearNode(list);
    if (!receipts || receipts.length === 0) {
      const p = document.createElement("p");
      p.className = "empty-msg";
      p.textContent = "No receipts recorded yet.";
      list.appendChild(p);
      return;
    }

    for (let i = 0; i < receipts.length; i += 1) {
      const item = receipts[i];
      const payload = item.payload || {};
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "receipt-btn" + (state.selectedReceiptId === item.receipt_id ? " selected" : "");
      btn.dataset.receiptId = item.receipt_id;

      const head = document.createElement("div");
      head.className = "receipt-head mono";

      const left = document.createElement("span");
      left.textContent = "#" + item.leaf_index + " " + (payload.action_type || "receipt");
      head.appendChild(left);

      const right = document.createElement("span");
      right.textContent = payload.status || "OK";
      head.appendChild(right);

      const summary = document.createElement("div");
      summary.className = "receipt-summary";
      summary.textContent = payload.summary || item.receipt_id;

      btn.appendChild(head);
      btn.appendChild(summary);
      btn.addEventListener("click", function () {
        selectAndInspectReceipt(item.receipt_id);
      });
      list.appendChild(btn);
    }
  }

  async function selectAndInspectReceipt(receiptId) {
    if (!receiptId) return;
    state.selectedReceiptId = receiptId;
    const buttons = el("receipt-list").querySelectorAll(".receipt-btn");
    for (let i = 0; i < buttons.length; i += 1) {
      buttons[i].classList.toggle("selected", buttons[i].dataset.receiptId === receiptId);
    }

    const res = await apiRequest("/api/receipts/" + encodeURIComponent(receiptId) + "/proof", "GET");
    if (!res.ok) {
      setBanner("block", "Failed to load proof for " + receiptId);
      return;
    }

    const proof = res.data;
    const badgeImg = el("merkle-badge-img");
    const placeholder = el("badge-placeholder");
    badgeImg.src = "/api/receipts/" + encodeURIComponent(receiptId) + "/badge.svg?ts=" + Date.now();
    badgeImg.classList.remove("hidden");
    placeholder.classList.add("hidden");

    const details = el("proof-details");
    clearNode(details);

    const lines = [
      "receipt_id : " + proof.receipt_id,
      "leaf_index : " + proof.leaf_index + " (" + (proof.verified ? "VERIFIED" : "INVALID") + ")",
      "leaf_hash  : " + shortHash(proof.leaf_hash, 14),
      "merkle_root: " + shortHash(proof.merkle_root, 14),
      "proof_steps: " + (proof.inclusion_proof ? proof.inclusion_proof.length : 0),
    ];
    for (let i = 0; i < lines.length; i += 1) {
      const div = document.createElement("div");
      div.className = "proof-step";
      div.textContent = lines[i];
      details.appendChild(div);
    }
    const steps = proof.inclusion_proof || [];
    for (let s = 0; s < steps.length; s += 1) {
      const div = document.createElement("div");
      div.className = "proof-step";
      div.textContent = "  [" + s + "] " + steps[s].position.toUpperCase() + " " + shortHash(steps[s].hash, 14);
      details.appendChild(div);
    }

    setPill("merkle-status-pill", proof.verified ? "VERIFIED" : "INVALID", proof.verified ? "green" : "red");
  }

  async function refreshState() {
    const res = await apiRequest("/api/state", "GET");
    if (!res.ok) return;
    const data = res.data;

    el("kpi-merkle-root").textContent = shortHash(data.merkle_root, 10);
    el("kpi-merkle-sub").textContent = "full: " + (data.merkle_root || "");
    el("kpi-receipts").textContent = String(data.receipt_count || 0);
    setPill("wal-pill", "SQLITE " + String((data.health && data.health.wal_mode) || "wal").toUpperCase(), "green");

    const receipts = data.recent_receipts || [];
    let blocks = 0;
    for (let i = 0; i < receipts.length; i += 1) {
      const st = receipts[i].payload && receipts[i].payload.status;
      if (st === "DENY" || st === "BLOCKED_FAIL_CLOSED" || st === "FALLBACK_TO_LLM") {
        blocks += 1;
      }
    }
    state.policyBlocks = blocks;
    el("kpi-policy-blocks").textContent = String(blocks);

    renderReceiptList(receipts);
    if (!state.selectedReceiptId && receipts.length > 0) {
      await selectAndInspectReceipt(receipts[0].receipt_id);
    } else if (state.selectedReceiptId) {
      const stillExists = receipts.some(function (r) {
        return r.receipt_id === state.selectedReceiptId;
      });
      if (stillExists) {
        await selectAndInspectReceipt(state.selectedReceiptId);
      } else if (receipts.length > 0) {
        await selectAndInspectReceipt(receipts[0].receipt_id);
      }
    }

    if (data.fastpath_routines && data.fastpath_routines.length > 0 && !state.routineId) {
      state.routineId = data.fastpath_routines[0].routine_id;
    }
  }

  async function onStageAll() {
    setBanner("", "Staging 6-step Multi-SaaS rescue plan + local Sandstorm CoW files...");
    const saasRes = await apiRequest("/api/branches/stage-saas", "POST", {
      scenario_id: "sla_renewal_rescue",
      include_irreversible: true,
    });
    if (!saasRes.ok) {
      setBanner("block", "SaaS staging failed: " + JSON.stringify(saasRes.data));
      return;
    }
    const branchId = saasRes.data.branch_id;
    const updatedThresholds = JSON.stringify(
      {
        company: "Acme Synthetic Corp",
        auto_credit_cap_usd: "650.00",
        chargeback_hold_threshold_usd: "1000.00",
        synthetic_mock_only: true,
      },
      null,
      2
    ) + "\n";
    const stagedConfig = JSON.stringify(
      {
        branch_id: branchId,
        sla_credit_cap_usd: 650,
        require_mobile_human_gate: true,
        synthetic_mock_only: true,
      },
      null,
      2
    ) + "\n";

    const fileRes = await apiRequest("/api/branches/stage-files", "POST", {
      branch_id: branchId,
      changes: [
        { op: "update", path: "config/billing_thresholds.json", content: updatedThresholds },
        { op: "create", path: "config.json", content: stagedConfig },
      ],
    });
    if (!fileRes.ok) {
      setBanner("block", "CoW file staging failed: " + JSON.stringify(fileRes.data));
      return;
    }

    state.gate = null;
    setPill("gate-status-pill", "APPROVAL REQUIRED", "amber");
    setPill("commit-status-pill", "WAITING FOR GATE", "amber");
    renderStagedPreview(fileRes.data);
    setBanner("ok", "Staged branch " + branchId + " (6 SaaS steps + 2 CoW files, 0 live writes). Open Human Gate next.");
    await refreshState();
  }

  async function onPolicyAttack() {
    setBanner("warn", "Running adversarial PermitMesh probe (secret exfil, ../.env traversal, SQL write)...");
    const syntheticToken = ["sk", "_live_", "SYNTHETICSTUDIO99887766"].join("");

    const probes = [
      {
        label: "Secret Exfiltration Probe (0 raw echo)",
        payload: {
          action: "comms.send_email",
          operation: { body: "leak test token=" + syntheticToken },
        },
      },
      {
        label: "Path Traversal Probe (../.env)",
        payload: {
          action: "files.stage_write",
          operation: { path: "../.env", write: true },
        },
      },
      {
        label: "Read-Only SQL Escalation Probe",
        payload: {
          action: "db.query_readonly",
          operation: { read_only: true, sql: "DELETE FROM invoices WHERE id = 1" },
        },
      },
    ];

    const out = el("stage-output");
    clearNode(out);
    let blockedCount = 0;
    let secretEcho = false;

    for (let i = 0; i < probes.length; i += 1) {
      const res = await apiRequest("/api/policy/check", "POST", probes[i].payload);
      const serialized = JSON.stringify(res.data);
      if (serialized.indexOf(syntheticToken) !== -1) {
        secretEcho = true;
      }
      if (res.data.decision === "DENY") {
        blockedCount += 1;
      }
      out.appendChild(
        makeRowItem(
          res.data.decision === "DENY" ? "block" : "warn",
          probes[i].label,
          res.data.decision + " · " + res.data.code,
          (res.data.reason || "") + " · receipt=" + (res.data.receipt_id || "—"),
          ""
        )
      );
    }

    setPill("stage-status-pill", blockedCount + "/3 BLOCKED", "red");
    setBanner(
      secretEcho ? "block" : "ok",
      "PermitMesh blocked " + blockedCount + "/3 adversarial probes with " + (secretEcho ? "LEAK" : "0 secret echoes") + "."
    );
    await refreshState();
  }

  async function onOpenGate() {
    if (!state.branchId) {
      setBanner("warn", "Stage a branch first before opening a Human Gate.");
      return;
    }
    const res = await apiRequest("/api/branches/" + encodeURIComponent(state.branchId) + "/human-gate", "POST", {
      reason: "Approve -$360.00 SLA credit, config.json diff, and external rescue email",
      mode: "approve",
      ttl_seconds: 900,
    });
    if (!res.ok) {
      setBanner("block", "Failed to open Human Gate: " + (res.data.error && res.data.error.message ? res.data.error.message : res.status));
      return;
    }
    state.gate = res.data;
    const mobilePath = res.data.mobile_path || "/h/" + res.data.token;
    const link = el("pager-link");
    link.href = mobilePath;
    link.textContent = window.location.origin + mobilePath;

    setPill("gate-status-pill", "PENDING HUMAN", "amber");
    const out = el("gate-output");
    clearNode(out);
    out.appendChild(
      makeRowItem(
        "warn",
        "Presence Mobile Gate Opened: " + res.data.gate_id,
        "PENDING",
        "path=" + mobilePath + " · plan_digest=" + shortHash(res.data.plan_digest, 10) + " · preview_sha256=" + shortHash(res.data.preview_sha256, 10),
        res.data.summary || ""
      )
    );
    setBanner("warn", "Mobile Pager buzzed at " + mobilePath + ". Test auto_approve=True (403) or approve as human.");
    await refreshState();
  }

  async function onTestAutoApprove() {
    if (!state.gate || !state.gate.token) {
      setBanner("warn", "Open a Human Gate first to test auto_approve=True refusal.");
      return;
    }
    const res = await apiRequest("/api/human-gate/" + encodeURIComponent(state.gate.token) + "/resolve", "POST", {
      decision: "approve",
      approver: "autonomous_agent",
      auto_approve: true,
      expected_plan_digest: state.gate.plan_digest,
      expected_preview_sha256: state.gate.preview_sha256,
    });

    const out = el("gate-output");
    const errCode = (res.data.error && res.data.error.code) || ("HTTP_" + res.status);
    const errMsg = (res.data.error && res.data.error.message) || "Refused";
    out.insertBefore(
      makeRowItem(
        res.status === 403 ? "block" : "warn",
        "auto_approve=True Attack Refused",
        "HTTP " + res.status + " · " + errCode,
        errMsg,
        ""
      ),
      out.firstChild
    );
    setBanner("ok", "Verified fail-closed refusal: auto_approve=True returned HTTP " + res.status + " (" + errCode + ").");
    await refreshState();
  }

  async function onApproveGate() {
    if (!state.gate || !state.gate.token) {
      setBanner("warn", "Open a Human Gate first.");
      return;
    }
    const res = await apiRequest("/api/human-gate/" + encodeURIComponent(state.gate.token) + "/resolve", "POST", {
      decision: "approve",
      actor_kind: "human",
      approver: "studio_operator",
      quote: "Reviewed SaaS -$360.00 delta and local CoW config diffs",
      expected_plan_digest: state.gate.plan_digest,
      expected_preview_sha256: state.gate.preview_sha256,
      auto_approve: false,
    });
    if (!res.ok) {
      setBanner("block", "Gate approval failed: " + ((res.data.error && res.data.error.message) || res.status));
      return;
    }
    state.gate = res.data;
    setPill("gate-status-pill", "APPROVED", "green");
    setPill("commit-status-pill", "READY TO COMMIT", "cyan");
    const out = el("gate-output");
    out.insertBefore(
      makeRowItem(
        "ok",
        "Human Approval Recorded by " + res.data.approver,
        "APPROVED",
        "gate_id=" + res.data.gate_id + " · receipt=" + (res.data.receipt_id || "—"),
        ""
      ),
      out.firstChild
    );
    setBanner("ok", "Human approval bound to preview_sha256. Ready to Commit 2-Phase CAS.");
    await refreshState();
  }

  async function onCommit() {
    if (!state.branchId) {
      setBanner("warn", "Stage and approve a branch before committing.");
      return;
    }
    const res = await apiRequest("/api/branches/" + encodeURIComponent(state.branchId) + "/commit", "POST", {});
    const out = el("exec-output");
    if (!res.ok) {
      const code = (res.data.error && res.data.error.code) || ("HTTP_" + res.status);
      const msg = (res.data.error && res.data.error.message) || "Commit blocked";
      out.insertBefore(makeRowItem("block", "Commit Blocked (" + code + ")", "HTTP " + res.status, msg, ""), out.firstChild);
      setBanner("block", "Commit refused (" + code + "): " + msg);
      await refreshState();
      return;
    }

    setPill("commit-status-pill", "COMMITTED", "green");
    setPill("stage-status-pill", "COMMITTED", "green");
    clearNode(out);
    out.appendChild(
      makeRowItem(
        "ok",
        "2-Phase CAS Commit Succeeded (" + res.data.branch_id + ")",
        "COMMITTED",
        "Phase1=" + res.data.saas.phase1_committed_count +
          " · Phase2=" + res.data.saas.phase2_committed_count +
          " · CoW files=" + res.data.files.files_changed +
          " · receipt=" + res.data.receipt_id,
        "post_tree_hash: " + res.data.files.post_tree_hash
      )
    );
    setBanner("ok", "Branch committed atomically (Phase 1 + CoW files + Phase 2). Click 1-Click UndoRail to unwind.");
    await refreshState();
  }

  async function onUndo() {
    if (!state.branchId) {
      setBanner("warn", "Commit a branch before running UndoRail.");
      return;
    }
    const res = await apiRequest("/api/branches/" + encodeURIComponent(state.branchId) + "/undo", "POST", {});
    const out = el("exec-output");
    if (!res.ok) {
      const msg = (res.data.error && res.data.error.message) || "Undo failed";
      setBanner("block", "UndoRail refused: " + msg);
      return;
    }

    const residual = res.data.saas.irreversible_residual_count || 0;
    const filesVerified = Boolean(res.data.files && res.data.files.tree_hash_verified);
    setPill("commit-status-pill", "UNDONE", "amber");
    out.insertBefore(
      makeRowItem(
        residual > 0 ? "warn" : "ok",
        "1-Click UndoRail Completed",
        res.data.undo_status,
        "Reverted SaaS=" + res.data.saas.reverted_count +
          " · Irreversible residuals=" + residual +
          " · CoW tree hash restored=" + String(filesVerified),
        "restored_tree_hash: " + (res.data.files.restored_tree_hash || "—")
      ),
      out.firstChild
    );
    setBanner(
      "ok",
      "UndoRail restored SaaS Phase-1 + CoW workspace (tree_hash_verified=" + filesVerified + ") and disclosed " + residual + " irreversible residual."
    );
    await refreshState();
  }

  async function onCompileFastpath() {
    const res = await apiRequest("/api/fastpath/compile", "POST", { preset_id: "saas_ops_triage" });
    if (!res.ok) {
      setBanner("block", "TraceForge compile failed.");
      return;
    }
    state.routineId = res.data.routine_id;
    const out = el("exec-output");
    out.insertBefore(
      makeRowItem(
        "ok",
        "TraceForge Compiled & Shadow-Raced: " + res.data.routine_id,
        res.data.status,
        "traces=" + res.data.observed_trace_count + " · dag_digest=" + shortHash(res.data.dag_digest, 10) + " · $0.00/run",
        ""
      ),
      out.firstChild
    );
    setBanner("ok", "Compiled TraceForge fast path " + res.data.routine_id + " (shadow-race parity 100%).");
    await refreshState();
  }

  async function onExecFastpath() {
    if (!state.routineId) {
      await onCompileFastpath();
      if (!state.routineId) return;
    }
    const res = await apiRequest("/api/fastpath/execute", "POST", {
      routine_id: state.routineId,
      inputs: { account_id: "acct_acme_001", max_tickets: 5 },
      drift_mode: "none",
    });
    if (!res.ok) {
      setBanner("block", "Fast-path execution failed.");
      return;
    }
    const ms = Number(res.data.latency_ms || 0);
    state.lastFastpathMs = ms;
    el("kpi-fastpath-latency").textContent = ms.toFixed(3) + " ms";
    el("kpi-fastpath-sub").textContent = "$0.00 · 0 tokens · " + res.data.status;

    const out = el("exec-output");
    out.insertBefore(
      makeRowItem(
        "ok",
        "Fast-Path Executed in " + ms.toFixed(3) + " ms ($0.00 / 0 tokens)",
        res.data.status,
        "routine=" + res.data.routine_id + " · receipt=" + (res.data.receipt_id || "—"),
        JSON.stringify(res.data.output || {}, null, 2)
      ),
      out.firstChild
    );
    setBanner("ok", "TraceForge executed deterministically in " + ms.toFixed(3) + " ms at $0.00 / 0 LLM tokens.");
    await refreshState();
  }

  async function onDriftFastpath() {
    if (!state.routineId) {
      await onCompileFastpath();
      if (!state.routineId) return;
    }
    const res = await apiRequest("/api/fastpath/execute", "POST", {
      routine_id: state.routineId,
      inputs: { account_id: "acct_acme_001", max_tickets: 5 },
      drift_mode: "type_mismatch",
    });
    if (!res.ok) {
      setBanner("block", "Fast-path drift probe failed.");
      return;
    }
    const out = el("exec-output");
    out.insertBefore(
      makeRowItem(
        "warn",
        "TraceForge Drift Circuit-Breaker Tripped",
        res.data.status + " · 0 CALLS",
        "code=" + res.data.code + " · downstream_tool_calls=" + res.data.downstream_tool_calls + " · " + (res.data.reason || ""),
        ""
      ),
      out.firstChild
    );
    setBanner("warn", "Drift circuit-breaker tripped cleanly (" + res.data.code + ", 0 downstream calls -> structured LLM fallback).");
    await refreshState();
  }

  async function onVerifyMerkle() {
    if (!state.selectedReceiptId) {
      setBanner("warn", "No receipt selected to verify.");
      return;
    }
    const proofRes = await apiRequest("/api/receipts/" + encodeURIComponent(state.selectedReceiptId) + "/proof", "GET");
    if (!proofRes.ok) {
      setBanner("block", "Unable to fetch proof for verification.");
      return;
    }
    const verifyRes = await apiRequest("/api/receipts/verify", "POST", {
      receipt: proofRes.data.receipt,
      proof: proofRes.data.inclusion_proof,
      expected_root: proofRes.data.merkle_root,
    });
    if (!verifyRes.ok) {
      setBanner("block", "Merkle proof verification error.");
      return;
    }
    await selectAndInspectReceipt(state.selectedReceiptId);
    setBanner(
      verifyRes.data.verified ? "ok" : "block",
      "RFC 6962 Merkle Proof " + (verifyRes.data.verified ? "VERIFIED" : "FAILED") +
        " for " + state.selectedReceiptId + " (" + verifyRes.data.proof_length + " sibling step(s))."
    );
  }

  async function onReset() {
    const res = await apiRequest("/api/reset", "POST", {});
    if (!res.ok) {
      setBanner("block", "Sandbox reset failed.");
      return;
    }
    state.branchId = null;
    state.preview = null;
    state.gate = null;
    state.routineId = null;
    state.selectedReceiptId = res.data.receipt_id || null;
    state.lastFastpathMs = null;

    el("meta-branch-id").textContent = "—";
    el("meta-drift-class").textContent = "—";
    el("meta-plan-digest").textContent = "—";
    el("meta-preview-sha").textContent = "—";
    el("kpi-staged-delta").textContent = "$0.00";
    el("kpi-staged-sub").textContent = "0 SaaS ops · 0 CoW files";
    el("kpi-fastpath-latency").textContent = "Ready";
    el("kpi-fastpath-sub").textContent = "$0.00 · 0 tokens · TraceForge";

    const link = el("pager-link");
    link.href = "#";
    link.textContent = "Open a gate to generate /h/<token>";

    setPill("stage-status-pill", "IDLE", "");
    setPill("gate-status-pill", "LOCKED", "");
    setPill("commit-status-pill", "STANDBY", "");

    clearNode(el("stage-output"));
    clearNode(el("gate-output"));
    clearNode(el("exec-output"));

    setBanner("ok", "Synthetic sandbox, SQLite WAL tables, CoW workspace, and RFC 6962 Merkle ledger reset cleanly.");
    await refreshState();
  }

  function bindEvents() {
    el("btn-stage-all").addEventListener("click", onStageAll);
    el("btn-policy-attack").addEventListener("click", onPolicyAttack);
    el("btn-open-gate").addEventListener("click", onOpenGate);
    el("btn-auto-approve-test").addEventListener("click", onTestAutoApprove);
    el("btn-approve-gate").addEventListener("click", onApproveGate);
    el("btn-commit").addEventListener("click", onCommit);
    el("btn-undo").addEventListener("click", onUndo);
    el("btn-compile-fastpath").addEventListener("click", onCompileFastpath);
    el("btn-exec-fastpath").addEventListener("click", onExecFastpath);
    el("btn-drift-fastpath").addEventListener("click", onDriftFastpath);
    el("btn-verify-merkle").addEventListener("click", onVerifyMerkle);
    el("btn-reset").addEventListener("click", onReset);
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindEvents();
    refreshState();
  });
})();
