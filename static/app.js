/* ReconDiff — Minimalist Dashboard Frontend (zero dependencies) */

(function () {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const esc = (s) =>
    String(s ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");

  const VIEW_META = {
    diff: ["Diff Viewer", "Compare snapshots to spot new subdomains, routes, and header changes."],
    monitors: ["Monitors & Alerts", "Schedule automatic local re-scans and review detected changes."],
    scan: ["New Scan", "Capture an on-demand snapshot of an authorized target."],
    history: ["Snapshots", "Browse, inspect, or remove saved local scan snapshots."],
    how: ["How It Works", "Architecture overview and local-first privacy notes."],
  };

  let toastTimer = null;
  function toast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2800);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, opts);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function formatTs(ts) {
    if (!ts) return "—";
    return ts.replace("T", " ").slice(0, 16);
  }

  function formatInterval(mins) {
    const m = Number(mins);
    if (m >= 1440) return `${m / 1440}d`;
    if (m >= 60) return `${m / 60}h`;
    return `${m}m`;
  }

  /* ----------------------------------------------------------
     Navigation
     ---------------------------------------------------------- */
  function switchView(name) {
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
    const meta = VIEW_META[name] || ["ReconDiff", ""];
    $("#page-title").textContent = meta[0];
    $("#page-sub").textContent = meta[1];

    if (name === "history") loadHistory();
    if (name === "monitors") loadMonitorsAndAlerts();
  }

  $$(".nav-item").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
  $("#header-scan-btn").addEventListener("click", () => switchView("scan"));
  $("#empty-scan-btn").addEventListener("click", () => switchView("scan"));

  /* ----------------------------------------------------------
     Alerts badge refresh
     ---------------------------------------------------------- */
  async function refreshAlertBadge() {
    try {
      const { unread_count } = await api("/api/alerts");
      const badge = $("#alert-badge");
      if (unread_count > 0) {
        badge.textContent = String(unread_count);
        badge.hidden = false;
      } else {
        badge.hidden = true;
      }
    } catch {
      // silent
    }
  }

  /* ----------------------------------------------------------
     Targets & Diff Viewer
     ---------------------------------------------------------- */
  async function loadTargetsAndSelect(preferredTarget = null, oldId = null, newId = null) {
    const data = await api("/api/targets");
    const targets = data.targets || [];
    const sel = $("#diff-target-select");

    if (!targets.length) {
      sel.innerHTML = `<option value="">No targets</option>`;
      $("#diff-old-select").innerHTML = "";
      $("#diff-new-select").innerHTML = "";
      $("#diff-empty").hidden = false;
      $("#diff-results").hidden = true;
      return;
    }

    sel.innerHTML = targets
      .map((t) => `<option value="${esc(t.target)}">${esc(t.target)} (${t.snapshot_count})</option>`)
      .join("");

    if (preferredTarget && targets.some((t) => t.target === preferredTarget)) {
      sel.value = preferredTarget;
    }

    await loadSnapshotsForTarget(sel.value, true, oldId, newId);
  }

  async function loadSnapshotsForTarget(target, autoDiff = false, oldOverride = null, newOverride = null) {
    if (!target) return;
    const data = await api(`/api/snapshots?target=${encodeURIComponent(target)}`);
    const list = data.snapshots || [];

    const fmt = (s) => `#${s.id} · ${s.label || "Snapshot"} (${formatTs(s.created_at)})${s.scan_health?.complete === false ? " — Incomplete" : ""}`;
    $("#diff-old-select").innerHTML = list.map((s) => `<option value="${s.id}">${esc(fmt(s))}</option>`).join("");
    $("#diff-new-select").innerHTML = list.map((s) => `<option value="${s.id}">${esc(fmt(s))}</option>`).join("");

    if (oldOverride && newOverride) {
      $("#diff-old-select").value = String(oldOverride);
      $("#diff-new-select").value = String(newOverride);
    } else if (list.length >= 2) {
      $("#diff-new-select").value = String(list[0].id);
      $("#diff-old-select").value = String(list[1].id);
    } else if (list.length === 1) {
      $("#diff-old-select").value = String(list[0].id);
      $("#diff-new-select").value = String(list[0].id);
    }
    if (autoDiff && list.length) await runDiff().catch((e) => toast(e.message));
  }

  $("#diff-target-select").addEventListener("change", (e) => loadSnapshotsForTarget(e.target.value, true));

  async function runDiff() {
    const oldId = $("#diff-old-select").value;
    const newId = $("#diff-new-select").value;
    if (!oldId || !newId) return;

    $("#diff-results").hidden = true;
    $("#diff-empty").hidden = false;
    const { diff } = await api(`/api/diff?old=${oldId}&new=${newId}`);
    $("#diff-empty").hidden = true;
    $("#diff-results").hidden = false;

    const kpis = [
      { label: "Total Changes", value: diff.total_changes, cls: "blue" },
      { label: "New Subdomains", value: diff.subdomains.added.length, cls: "green" },
      { label: "New Routes / Paths", value: diff.endpoints.added.length + diff.js_routes.added.length, cls: "green" },
      { label: "Probe / Header Changes", value: (diff.subdomain_probe_changes?.length || 0) + diff.security_header_changes.length + diff.tech_header_changes.length, cls: "amber" },
      { label: "Secret Alerts", value: diff.secret_alerts.added.length, cls: "red" },
    ];

    $("#kpi-grid").innerHTML = kpis
      .map(
        (k) => `
        <div class="kpi-card">
          <div class="kpi-val ${k.cls}">${k.value}</div>
          <div class="kpi-lbl">${esc(k.label)}</div>
        </div>`
      )
      .join("");

    const pPanel = $("#priority-panel");
    const reviewNotes = [...(diff.comparison_warnings || []), ...(diff.priority_notes || [])];
    if (reviewNotes.length) {
      pPanel.hidden = false;
      $("#priority-list").innerHTML = reviewNotes.map((n) => `<li>${esc(n)}</li>`).join("");
    } else {
      pPanel.hidden = true;
    }

    const setCard = (title, pillClass, bucket) => {
      const items = [
        ...bucket.added.map((x) => ({ type: "added", sign: "+", text: x })),
        ...bucket.removed.map((x) => ({ type: "removed", sign: "−", text: x })),
      ];
      return `
        <div class="card">
          <div class="card-head">
            <span>${esc(title)}</span>
            <span class="pill ${items.length ? pillClass : "pill-gray"}">${items.length}</span>
          </div>
          ${
            items.length
              ? `<div class="diff-list">${items
                  .map((i) => `<div class="diff-item ${i.type}"><span class="diff-sign">${i.sign}</span><span>${esc(i.text)}</span></div>`)
                  .join("")}</div>`
              : `<div class="diff-none">No changes detected.</div>`
          }
        </div>`;
    };

    const kvCard = (title, rows, keyProp) => `
      <div class="card">
        <div class="card-head">
          <span>${esc(title)}</span>
          <span class="pill ${rows.length ? "pill-amber" : "pill-gray"}">${rows.length}</span>
        </div>
        ${
          rows.length
            ? `<div class="diff-list">${rows
                .map(
                  (r) => `
                <div class="diff-item changed">
                  <span class="diff-sign">~</span>
                  <div>
                    <strong>${esc(r[keyProp])}</strong>
                    <div class="delta-vals">${esc(r.old || "(empty)")} → ${esc(r.new || "(empty)")}</div>
                  </div>
                </div>`
                )
                .join("")}</div>`
            : `<div class="diff-none">No changes detected.</div>`
        }
      </div>`;

    $("#diff-grid").innerHTML = [
      setCard("Subdomains", "pill-green", diff.subdomains),
      kvCard("Subdomain Live Probes", diff.subdomain_probe_changes || [], "key"),
      setCard("Extracted JS / API Routes", "pill-green", diff.js_routes),
      setCard("Endpoints & Paths", "pill-blue", diff.endpoints),
      setCard("Secret-Shaped Alerts (Redacted)", "pill-red", diff.secret_alerts),
      kvCard("Security Header Changes", diff.security_header_changes, "key"),
      kvCard("HTTP Fingerprint Changes", diff.http_changes, "field"),
      kvCard("Tech / CORS Header Changes", diff.tech_header_changes, "key"),
    ].join("");
  }

  $("#run-diff-btn").addEventListener("click", () => runDiff().catch((e) => toast(e.message)));

  function downloadExport(fmt) {
    const oldId = $("#diff-old-select").value;
    const newId = $("#diff-new-select").value;
    if (!oldId || !newId) return toast("Select two snapshots first.");
    window.location.href = `/api/export?old=${oldId}&new=${newId}&format=${fmt}`;
  }
  $("#export-md-btn").addEventListener("click", () => downloadExport("md"));
  $("#export-json-btn").addEventListener("click", () => downloadExport("json"));

  /* ----------------------------------------------------------
     Demo Loader
     ---------------------------------------------------------- */
  async function seedDemo() {
    try {
      await api("/api/demo", { method: "POST" });
      toast("Loaded offline demo snapshots and a sample alert.");
      await refreshAlertBadge();
      switchView("diff");
      await loadTargetsAndSelect("demo-app.example.local");
    } catch (e) {
      toast(e.message);
    }
  }
  $("#seed-demo-btn").addEventListener("click", seedDemo);
  $("#empty-demo-btn").addEventListener("click", seedDemo);

  /* ----------------------------------------------------------
     Monitors & Alerts
     ---------------------------------------------------------- */
  function statusPill(status) {
    if (status === "changed") return `<span class="pill pill-amber">Changed</span>`;
    if (status === "no-change") return `<span class="pill pill-green">No Change</span>`;
    if (status === "baseline") return `<span class="pill pill-blue">Baseline</span>`;
    if (status === "incomplete") return `<span class="pill pill-amber">Incomplete</span>`;
    if (status === "error") return `<span class="pill pill-red">Error</span>`;
    return `<span class="pill pill-gray">${esc(status || "Pending")}</span>`;
  }

  async function loadMonitorsAndAlerts() {
    const [{ watches }, { alerts, unread_count }] = await Promise.all([
      api("/api/watches"),
      api("/api/alerts"),
    ]);

    const badge = $("#alert-badge");
    badge.textContent = String(unread_count);
    badge.hidden = unread_count === 0;

    const aList = $("#alerts-list");
    if (!alerts.length) {
      aList.innerHTML = `<div class="diff-none">No change alerts yet. Create a monitor or load demo data.</div>`;
    } else {
      aList.innerHTML = alerts
        .map(
          (a) => `
          <div class="alert-item ${a.seen ? "" : "unread"}" data-open-diff="${esc(a.target)}|${a.old_snapshot_id}|${a.new_snapshot_id}">
            <div class="alert-top">
              <strong>${esc(a.target)}</strong>
              <span class="pill pill-amber">${a.total_changes} change${a.total_changes === 1 ? "" : "s"}</span>
            </div>
            <div class="alert-meta">Snapshots #${a.old_snapshot_id} → #${a.new_snapshot_id} · ${esc(formatTs(a.created_at))} UTC</div>
            ${a.notes.length ? `<div class="alert-notes">${esc(a.notes[0])}</div>` : ""}
          </div>`
        )
        .join("");
    }

    const tbody = $("#watches-tbody");
    if (!watches.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="color:var(--text-muted);padding:18px 16px;">No active monitors yet.</td></tr>`;
    } else {
      tbody.innerHTML = watches
        .map(
          (w) => `
          <tr>
            <td><strong>${esc(w.target)}</strong></td>
            <td>Every ${formatInterval(w.interval_minutes)}</td>
            <td>${w.enabled ? statusPill(w.last_status) : `<span class="pill pill-gray">Paused</span>`}</td>
            <td>${w.last_changes}</td>
            <td>${esc(formatTs(w.last_run_at))}</td>
            <td>${w.enabled ? esc(formatTs(w.next_run_at)) : "—"}</td>
            <td>
              <button class="btn btn-secondary btn-sm" type="button" data-run-watch="${w.id}">Run now</button>
              <button class="btn btn-secondary btn-sm" type="button" data-toggle-watch="${w.id}">${w.enabled ? "Pause" : "Resume"}</button>
              <button class="btn btn-danger btn-sm" type="button" data-del-watch="${w.id}">Delete</button>
            </td>
          </tr>`
        )
        .join("");
    }
  }

  $("#refresh-watches-btn").addEventListener("click", loadMonitorsAndAlerts);
  $("#mark-read-btn").addEventListener("click", async () => {
    await api("/api/alerts/read-all", { method: "POST" });
    toast("Marked all alerts as read.");
    await loadMonitorsAndAlerts();
  });

  $("#alerts-list").addEventListener("click", async (e) => {
    const item = e.target.closest("[data-open-diff]");
    if (!item) return;
    const [target, oldId, newId] = item.dataset.openDiff.split("|");
    switchView("diff");
    await loadTargetsAndSelect(target, oldId, newId);
  });

  $("#watch-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("#watch-submit-btn");
    btn.disabled = true;
    btn.textContent = "Creating & running baseline...";
    try {
      const created = await api("/api/watches", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: $("#watch-target").value.trim(),
          interval_minutes: Number($("#watch-interval").value),
          webhook_url: $("#watch-webhook").value.trim(),
          use_crtsh: $("#watch-crtsh").checked,
          probe_subs: $("#watch-probe").checked,
          fetch_js: $("#watch-js").checked,
          authorized: $("#watch-auth").checked,
          run_now: true,
        }),
      });
      $("#watch-form").reset();
      $("#watch-crtsh").checked = true;
      $("#watch-probe").checked = false;
      $("#watch-js").checked = true;
      toast(created.run_result?.ok === false
        ? `Monitor saved: ${created.run_result.error || "baseline incomplete"}`
        : "Monitor created and baseline scan completed.");
      await loadMonitorsAndAlerts();
      await loadTargetsAndSelect();
    } catch (err) {
      toast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Start Monitoring";
    }
  });

  $("#watches-tbody").addEventListener("click", async (e) => {
    const runBtn = e.target.closest("[data-run-watch]");
    if (runBtn) {
      runBtn.disabled = true;
      runBtn.textContent = "Running...";
      try {
        const res = await api(`/api/watches/${runBtn.dataset.runWatch}/run`, { method: "POST" });
        toast(res.result.ok
          ? `Check complete (${res.result.status}, ${res.result.total_changes} changes).`
          : res.result.error || "Monitor scan incomplete.");
        await loadMonitorsAndAlerts();
        await loadTargetsAndSelect();
      } catch (err) {
        toast(err.message);
      }
      return;
    }

    const togBtn = e.target.closest("[data-toggle-watch]");
    if (togBtn) {
      await api(`/api/watches/${togBtn.dataset.toggleWatch}/toggle`, { method: "POST" });
      await loadMonitorsAndAlerts();
      return;
    }

    const delBtn = e.target.closest("[data-del-watch]");
    if (delBtn) {
      await api(`/api/watches/${delBtn.dataset.delWatch}`, { method: "DELETE" });
      toast("Monitor deleted.");
      await loadMonitorsAndAlerts();
    }
  });

  /* ----------------------------------------------------------
     New Scan Form
     ---------------------------------------------------------- */
  $("#scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("#scan-submit-btn");
    const out = $("#scan-output");
    btn.disabled = true;
    btn.textContent = "Scanning target...";
    out.hidden = true;
    out.classList.remove("error");

    try {
      const res = await api("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: $("#scan-target").value.trim(),
          label: $("#scan-label").value.trim(),
          use_crtsh: $("#opt-crtsh").checked,
          probe_subs: $("#opt-probe").checked,
          fetch_js: $("#opt-js").checked,
          authorized: $("#opt-auth").checked,
        }),
      });
      const lines = [
        `Saved Snapshot #${res.snapshot_id} for ${res.target}`,
        `HTTP Status   : ${res.summary.status_code ?? "n/a"}`,
        `Subdomains    : ${res.summary.subdomains} (${res.summary.probed_live} live probed)`,
        `Endpoints     : ${res.summary.endpoints}`,
        `JS Routes     : ${res.summary.js_routes}`,
        `Secret Alerts : ${res.summary.secret_alerts}`,
      ];
      if (res.scan_health?.complete === false) {
        lines.push("", "Incomplete evidence — not eligible for change comparison.", ...res.scan_health.errors.map((e) => `• ${e}`));
      }
      if (res.notes?.length) lines.push("", "Notes:", ...res.notes.map((n) => `• ${n}`));
      out.textContent = lines.join("\n");
      out.hidden = false;
      toast(`Saved snapshot #${res.snapshot_id}.`);
      await loadTargetsAndSelect(res.target);
    } catch (err) {
      out.classList.add("error");
      out.textContent = `Error: ${err.message}`;
      out.hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Snapshot Scan";
    }
  });

  /* ----------------------------------------------------------
     Snapshots History
     ---------------------------------------------------------- */
  async function loadHistory() {
    const { snapshots } = await api("/api/snapshots");
    const tbody = $("#history-tbody");

    if (!snapshots.length) {
      tbody.innerHTML = `<tr><td colspan="10" style="color:var(--text-muted);padding:18px 16px;">No snapshots saved yet.</td></tr>`;
      return;
    }

    tbody.innerHTML = snapshots
      .map(
        (s) => `
        <tr>
          <td>#${s.id}</td>
          <td><strong>${esc(s.target)}</strong></td>
          <td>${esc(s.label || "—")}</td>
          <td><span class="pill pill-gray">${esc(s.mode)}</span></td>
          <td>${esc(formatTs(s.created_at))}</td>
          <td>${esc(s.summary.status_code ?? "n/a")}</td>
          <td>${s.summary.subdomains} (${s.summary.probed_live})</td>
          <td>${s.summary.js_routes}</td>
          <td>${s.summary.secret_alerts}</td>
          <td>
            <button class="btn btn-secondary btn-sm" type="button" data-inspect="${s.id}">Inspect</button>
            <button class="btn btn-danger btn-sm" type="button" data-del="${s.id}">Delete</button>
          </td>
        </tr>`
      )
      .join("");
  }

  $("#refresh-history-btn").addEventListener("click", loadHistory);
  $("#close-inspector-btn").addEventListener("click", () => {
    $("#inspector-panel").hidden = true;
  });

  $("#history-tbody").addEventListener("click", async (e) => {
    const inspectBtn = e.target.closest("[data-inspect]");
    if (inspectBtn) {
      const { snapshot } = await api(`/api/snapshots/${inspectBtn.dataset.inspect}`);
      $("#inspector-title").textContent = `Snapshot #${snapshot.id} — ${snapshot.target}`;
      $("#inspector-json").textContent = JSON.stringify(snapshot.data, null, 2);
      $("#inspector-panel").hidden = false;
      return;
    }

    const delBtn = e.target.closest("[data-del]");
    if (delBtn) {
      await api(`/api/snapshots/${delBtn.dataset.del}`, { method: "DELETE" });
      toast("Snapshot deleted.");
      await loadHistory();
      await loadTargetsAndSelect();
    }
  });

  /* ----------------------------------------------------------
     Init
     ---------------------------------------------------------- */
  loadTargetsAndSelect().catch((e) => toast(e.message));
  refreshAlertBadge();
})();
