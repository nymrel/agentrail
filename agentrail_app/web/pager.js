/* Nymrel AgentRail Mobile Tap-to-Approve Pager Controller (Zero external URLs, XSS-safe DOM) */
(function () {
  "use strict";

  const pagerState = {
    token: "",
    gate: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function extractToken() {
    const path = window.location.pathname || "";
    const parts = path.split("/").filter(Boolean);
    if (parts.length >= 2 && parts[0] === "h") {
      return decodeURIComponent(parts[1]);
    }
    return "";
  }

  function setBanner(kind, text) {
    const node = el("pager-banner");
    node.className = "banner" + (kind ? " " + kind : "");
    node.textContent = text;
  }

  function setStatusPill(status) {
    const pill = el("pager-status-pill");
    pill.textContent = status;
    const tone =
      status === "APPROVED"
        ? "green"
        : status === "PENDING"
          ? "amber"
          : status === "REJECTED" || status === "EXPIRED" || status === "INVALIDATED"
            ? "red"
            : "";
    pill.className = "pill" + (tone ? " " + tone : "");
  }

  function setActionButtonsDisabled(disabled) {
    el("pager-btn-approve").disabled = disabled;
    el("pager-btn-reject").disabled = disabled;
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

  function renderGate(gate) {
    pagerState.gate = gate;
    setStatusPill(gate.status || "UNKNOWN");

    const usd = String(gate.usd_delta || "0.00");
    el("pager-usd").textContent = usd.startsWith("-") ? "-$" + usd.slice(1) : "$" + usd;
    el("pager-summary").textContent = gate.summary || "—";
    el("pager-branch").textContent = gate.branch_id || "—";
    el("pager-gate-id").textContent = gate.gate_id || "—";
    el("pager-plan-digest").textContent = gate.plan_digest || "—";
    el("pager-preview-sha").textContent = gate.preview_sha256 || "—";
    el("pager-reason").textContent = gate.reason || "—";

    const isPending = gate.status === "PENDING";
    setActionButtonsDisabled(!isPending);
    if (isPending) {
      setBanner("warn", "Awaiting explicit human tap bound to exact preview_sha256.");
    } else if (gate.status === "APPROVED") {
      setBanner("ok", "Approved by " + (gate.approver || "operator") + ". You may commit in AgentRail Studio.");
    } else {
      setBanner("block", "Gate is " + gate.status + " and can no longer be resolved.");
    }
  }

  async function loadGate() {
    pagerState.token = extractToken();
    if (!pagerState.token) {
      setStatusPill("INVALID");
      setActionButtonsDisabled(true);
      setBanner("block", "Missing mobile approval token in URL path.");
      return;
    }

    const res = await apiRequest("/api/human-gate/" + encodeURIComponent(pagerState.token), "GET");
    if (!res.ok) {
      setStatusPill("NOT FOUND");
      setActionButtonsDisabled(true);
      const msg = (res.data.error && res.data.error.message) || "Approval token not found.";
      setBanner("block", msg);
      return;
    }
    renderGate(res.data);
  }

  async function resolveGate(decision, autoApprove) {
    if (!pagerState.gate) return;
    const approver = String(el("pager-approver").value || "").trim() || "mobile_operator";
    const quote = String(el("pager-quote").value || "").trim();

    const res = await apiRequest(
      "/api/human-gate/" + encodeURIComponent(pagerState.token) + "/resolve",
      "POST",
      {
        decision: decision,
        actor_kind: "human",
        approver: approver,
        quote: quote,
        expected_plan_digest: pagerState.gate.plan_digest,
        expected_preview_sha256: pagerState.gate.preview_sha256,
        auto_approve: Boolean(autoApprove),
      }
    );

    if (!res.ok) {
      const code = (res.data.error && res.data.error.code) || ("HTTP_" + res.status);
      const msg = (res.data.error && res.data.error.message) || "Refused";
      setBanner("block", "HTTP " + res.status + " (" + code + "): " + msg);
      return;
    }

    renderGate(res.data);
    setBanner(
      res.data.status === "APPROVED" ? "ok" : "warn",
      "Recorded " + res.data.status + " by " + res.data.approver + " (receipt: " + (res.data.receipt_id || "—") + ")."
    );
  }

  document.addEventListener("DOMContentLoaded", function () {
    el("pager-btn-approve").addEventListener("click", function () {
      resolveGate("approve", false);
    });
    el("pager-btn-reject").addEventListener("click", function () {
      resolveGate("reject", false);
    });
    el("pager-btn-auto-approve").addEventListener("click", function () {
      resolveGate("approve", true);
    });
    loadGate();
  });
})();
