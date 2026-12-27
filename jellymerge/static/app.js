(() => {
  "use strict";

  const state = {
    csrf: null,
    user: null,
    tab: "topology",
    topology: null,
    jobTimer: null,
  };

  function showProgressBanner(label, message = "Working...", percent = null, status = "running") {
    const el = $("#jobs-banner");
    el.classList.remove("hidden");
    const width = percent === null ? 40 : Math.max(0, Math.min(100, percent));
    const cls = percent === null && status === "running" ? "progress-fill indeterminate" : "progress-fill";
    const pillCls = status === "done" ? "online" : (status === "error" ? "offline" : "warn");
    const pctTxt = percent === null ? "…" : `${width}%`;
    el.innerHTML = `
      <div class="job-row ${esc(status)}">
        <div class="job-top">
          <span><strong>${esc(label)}</strong> · <span class="muted">${esc(message)}</span></span>
          <span class="pill ${pillCls}">${esc(status === "running" ? pctTxt : status)}</span>
        </div>
        <div class="progress-track"><div class="${cls}" style="width:${width}%"></div></div>
      </div>`;
  }

  async function pollJobs() {
    try {
      const jobs = await api("/api/jobs?limit=5");
      const active = jobs.filter((j) => j.status === "running");
      const recentDone = jobs.filter((j) => j.status !== "running" && (Date.now() / 1000 - (j.finished_at || 0)) < 8);
      const shown = [...active, ...recentDone].slice(0, 3);
      const el = $("#jobs-banner");
      if (!shown.length) {
        el.classList.add("hidden");
        if (state.jobTimer) { clearInterval(state.jobTimer); state.jobTimer = null; }
        return;
      }
      el.classList.remove("hidden");
      el.innerHTML = shown.map((j) => {
        const indet = j.status === "running" && (!j.total || j.total <= 1);
        const pct = j.percent ?? 0;
        const pillCls = j.status === "done" ? "online" : (j.status === "error" ? "offline" : "warn");
        const countTxt = j.total > 1 ? ` (${j.current}/${j.total})` : "";
        return `
          <div class="job-row ${esc(j.status)}">
            <div class="job-top">
              <span><strong>${esc(j.label)}</strong> · <span class="muted">${esc(j.message)}${esc(countTxt)}</span></span>
              <span class="pill ${pillCls}">${esc(j.status === "running" ? (indet ? "running…" : `${pct}%`) : j.status)}</span>
            </div>
            <div class="progress-track"><div class="progress-fill ${indet ? "indeterminate" : ""}" style="width:${indet ? 40 : pct}%"></div></div>
          </div>`;
      }).join("");
      if (!active.length && state.jobTimer) {
        clearInterval(state.jobTimer);
        state.jobTimer = null;
        setTimeout(() => { if (!state.jobTimer) el.classList.add("hidden"); }, 8000);
      }
    } catch (_) {}
  }

  function startJobPolling() {
    if (!state.jobTimer) {
      state.jobTimer = setInterval(pollJobs, 900);
    }
    pollJobs();
  }

  const $ = (sel) => document.querySelector(sel);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));

  function toast(msg, isErr = false) {
    const el = $("#toast");
    el.textContent = msg;
    el.style.borderColor = isErr ? "var(--err)" : "var(--accent)";
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 3500);
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (state.csrf && opts.method && opts.method !== "GET") {
      headers["X-CSRF-Token"] = state.csrf;
    }
    const resp = await fetch(path, Object.assign({ credentials: "same-origin", headers }, opts));
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || `HTTP ${resp.status}`);
    }
    return data;
  }

  function fmtBytes(b) {
    if (!b) return "0 B";
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0, v = b;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    return new Date(ts * 1000).toLocaleString();
  }

  async function boot() {
    const status = await api("/api/auth/status");
    const verLabel = status.build && status.build !== status.version ? `v${status.version} · ${status.build}` : `v${status.version || "0.1.0"}`;
    const vc = $("#version-corner"); if (vc) vc.textContent = verLabel;
    const vp = $("#version-pill"); if (vp) vp.textContent = verLabel;
    if (!status.authenticated) {
      $("#app-view").classList.add("hidden");
      $("#auth-view").classList.remove("hidden");
      if (!status.initialized) {
        $("#setup-form-wrap").classList.remove("hidden");
        $("#login-form-wrap").classList.add("hidden");
      } else {
        $("#setup-form-wrap").classList.add("hidden");
        $("#login-form-wrap").classList.remove("hidden");
      }
      return;
    }
    state.csrf = status.csrf_token;
    state.user = status.user;
    $("#auth-view").classList.add("hidden");
    $("#app-view").classList.remove("hidden");
    $("#sidebar-node").textContent = status.node_name;
    $("#whoami").textContent = `${status.user.username} (${status.user.role})`;
    const initialTab = _tabFromHash();
    if (initialTab) {
      await switchTab(initialTab, false);
    } else {
      history.replaceState(null, "", `#${state.tab}`);
      await refreshTab();
    }
  }

  const VALID_TABS = ["topology", "nodes", "invites", "storage", "jellyfin", "seerr", "audit", "settings"];
  function _tabFromHash() {
    const h = (window.location.hash || "").replace(/^#\/?/, "").trim();
    return VALID_TABS.includes(h) ? h : null;
  }

  async function switchTab(tab, pushHistory = true) {
    if (!VALID_TABS.includes(tab)) tab = "topology";
    state.tab = tab;
    if (pushHistory && window.location.hash !== `#${tab}`) {
      history.pushState({ tab }, "", `#${tab}`);
    }
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
    const labels = {
      topology: "Swarm Visualizer",
      nodes: "Nodes & Permissions",
      invites: "Invites & Pairing",
      storage: "Storage & Virtual Drive",
      jellyfin: "Jellyfin Merge & Sync",
      seerr: "Seerr Bridge",
      audit: "Audit Log",
      settings: "Settings",
    };
    $("#page-title").textContent = labels[tab] || tab;
    await refreshTab();
  }

  window.addEventListener("popstate", () => {
    const t = _tabFromHash() || "topology";
    if (t !== state.tab && state.user) switchTab(t, false);
  });
  window.addEventListener("hashchange", () => {
    const t = _tabFromHash();
    if (t && t !== state.tab && state.user) switchTab(t, false);
  });

  async function refreshTab() {
    const btn = $("#refresh-btn");
    btn.disabled = true;
    showProgressBanner("Refreshing view", `Loading ${state.tab}...`, null, "running");
    try {
      if (state.tab === "topology") await loadTopology();
      else if (state.tab === "nodes") await loadNodes();
      else if (state.tab === "invites") await loadInvites();
      else if (state.tab === "storage") await loadStorage();
      else if (state.tab === "jellyfin") await loadJellyfin();
      else if (state.tab === "seerr") await loadSeerr();
      else if (state.tab === "audit") await loadAudit();
      else if (state.tab === "settings") await loadSettings();
      showProgressBanner("Up to date", `Loaded ${state.tab}`, 100, "done");
      setTimeout(() => { if (!state.jobTimer) $("#jobs-banner").classList.add("hidden"); }, 1500);
    } catch (e) {
      showProgressBanner("Refresh failed", e.message, 100, "error");
      toast(e.message, true);
    } finally {
      btn.disabled = false;
    }
  }

  // -------------------------------------------------------------------------
  // Interactive SVG Node Topology Visualizer
  // -------------------------------------------------------------------------
  async function loadTopology() {
    const topo = await api("/api/swarm/topology");
    state.topology = topo;
    const s = topo.summary;
    $("#stats-row").innerHTML = [
      ["Total Nodes", s.total_nodes],
      ["Online", s.online_nodes],
      ["Offline (isolated)", s.offline_nodes],
      ["Shares", s.total_shares],
      ["Available Items", `${s.available_items} / ${s.total_items}`],
    ].map(([k, v]) => `<div class="stat-card"><div class="stat-label">${esc(k)}</div><div class="stat-value">${esc(v)}</div></div>`).join("");

    renderTopologySVG(topo);
  }

  function renderTopologySVG(topo) {
    const svg = $("#topo-svg");
    const ns = "http://www.w3.org/2000/svg";
    svg.innerHTML = "";
    const W = 920, H = 400;
    const cx = W / 2, cy = H / 2;
    const nodes = topo.nodes || [];
    const pos = {};
    const localIdx = nodes.findIndex((n) => n.is_local);
    const others = nodes.filter((_, i) => i !== localIdx);
    if (localIdx >= 0) pos[nodes[localIdx].id] = { x: cx, y: cy };
    const radius = Math.min(280, Math.max(150, others.length * 48));
    others.forEach((n, i) => {
      const ang = (2 * Math.PI * i) / Math.max(1, others.length) - Math.PI / 2;
      pos[n.id] = { x: cx + radius * Math.cos(ang), y: cy + (radius * 0.58) * Math.sin(ang) };
    });

    // Subtle grid rings
    [95, 195].forEach((r) => {
      const c = document.createElementNS(ns, "ellipse");
      c.setAttribute("cx", cx); c.setAttribute("cy", cy);
      c.setAttribute("rx", r * 1.45); c.setAttribute("ry", r * 0.85);
      c.setAttribute("fill", "none"); c.setAttribute("stroke", "#1c273b");
      c.setAttribute("stroke-dasharray", "4 6");
      svg.appendChild(c);
    });

    // Edges
    (topo.edges || []).forEach((e) => {
      const a = pos[e.source], b = pos[e.target];
      if (!a || !b) return;
      const line = document.createElementNS(ns, "line");
      line.setAttribute("x1", a.x); line.setAttribute("y1", a.y);
      line.setAttribute("x2", b.x); line.setAttribute("y2", b.y);
      const color = e.status === "offline" ? "#f87171" : (e.kind === "storage_rw" ? "#4dd0e1" : (e.kind === "storage_ro" ? "#6c8cff" : "#34d399"));
      line.setAttribute("stroke", color);
      line.setAttribute("stroke-width", e.kind.startsWith("storage") ? "2.6" : "1.8");
      if (e.status === "offline") line.setAttribute("stroke-dasharray", "6 5");
      line.setAttribute("opacity", "0.75");
      svg.appendChild(line);

      const lbl = document.createElementNS(ns, "text");
      lbl.setAttribute("x", (a.x + b.x) / 2);
      lbl.setAttribute("y", (a.y + b.y) / 2 - 6);
      lbl.setAttribute("fill", "#8b9bb8");
      lbl.setAttribute("font-size", "10");
      lbl.setAttribute("text-anchor", "middle");
      lbl.textContent = e.kind.replace("_", " ");
      svg.appendChild(lbl);
    });

    // Nodes
    nodes.forEach((n) => {
      const p = pos[n.id];
      const g = document.createElementNS(ns, "g");
      g.setAttribute("transform", `translate(${p.x}, ${p.y})`);
      g.style.cursor = "pointer";

      const stColor = n.status === "online" ? "#34d399" : (n.status === "degraded" ? "#fbbf24" : "#f87171");
      const box = document.createElementNS(ns, "rect");
      box.setAttribute("x", -82); box.setAttribute("y", -34);
      box.setAttribute("width", 164); box.setAttribute("height", 68);
      box.setAttribute("rx", 12);
      box.setAttribute("fill", n.is_local ? "#1c2842" : "#131a27");
      box.setAttribute("stroke", stColor);
      box.setAttribute("stroke-width", n.is_local ? "2.5" : "1.8");
      g.appendChild(box);

      const dot = document.createElementNS(ns, "circle");
      dot.setAttribute("cx", -64); dot.setAttribute("cy", -12); dot.setAttribute("r", 5);
      dot.setAttribute("fill", stColor);
      g.appendChild(dot);

      const name = document.createElementNS(ns, "text");
      name.setAttribute("x", -52); name.setAttribute("y", -8);
      name.setAttribute("fill", "#e6edf7"); name.setAttribute("font-size", "13"); name.setAttribute("font-weight", "700");
      name.textContent = n.name.length > 16 ? n.name.slice(0, 15) + "…" : n.name;
      g.appendChild(name);

      const meta = document.createElementNS(ns, "text");
      meta.setAttribute("x", -64); meta.setAttribute("y", 10);
      meta.setAttribute("fill", "#8b9bb8"); meta.setAttribute("font-size", "10.5");
      meta.textContent = `${n.role} · ${n.jellyfin_mode} · ${n.network_mode}`;
      g.appendChild(meta);

      const sub = document.createElementNS(ns, "text");
      sub.setAttribute("x", -64); sub.setAttribute("y", 25);
      sub.setAttribute("fill", "#6c8cff"); sub.setAttribute("font-size", "10");
      sub.textContent = `${(n.shares || []).length} shares · ${n.available_items}/${n.catalog_items} items`;
      g.appendChild(sub);

      g.addEventListener("click", () => showNodeInspector(n));
      svg.appendChild(g);
    });
  }

  function showNodeInspector(n) {
    const el = $("#topo-inspector");
    el.classList.remove("hidden");
    el.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <strong>${esc(n.name)}</strong>
        <span class="pill ${esc(n.status)}">${esc(n.status)}</span>
      </div>
      <div><span class="muted">Role:</span> ${esc(n.role)} ${n.can_admin_swarm ? "(swarm admin)" : ""}</div>
      <div><span class="muted">Jellyfin mode:</span> ${esc(n.jellyfin_mode)}</div>
      <div><span class="muted">Network:</span> ${esc(n.network_mode)}</div>
      <div><span class="muted">Storage:</span> ${esc(fmtBytes(n.total_bytes))} (${esc(n.available_items)}/${esc(n.catalog_items)})</div>
      <div><span class="muted">Last seen:</span> ${esc(fmtTime(n.last_seen))}</div>
      ${n.last_error ? `<div class="error-box">${esc(n.last_error)}</div>` : ""}
      <button class="btn ghost small-btn" id="close-insp" style="margin-top:8px;width:100%;">Close</button>
    `;
    $("#close-insp").onclick = () => el.classList.add("hidden");
  }

  // -------------------------------------------------------------------------
  // Nodes & Permissions
  // -------------------------------------------------------------------------
  async function loadNodes() {
    const nodes = await api("/api/swarm/nodes");
    const rows = nodes.map((n) => `
      <tr>
        <td><strong>${esc(n.name)}</strong> ${n.is_local ? '<span class="pill">local</span>' : ""}</td>
        <td><span class="pill ${esc(n.status)}">${esc(n.status)}</span></td>
        <td>${esc(n.role)} ${n.can_admin_swarm ? "★" : ""}</td>
        <td>${esc(n.jellyfin_mode)}</td>
        <td>${esc(n.network_mode)}</td>
        <td class="tiny muted">${esc(n.fingerprint ? n.fingerprint.slice(0, 12) + "…" : "—")}</td>
        <td>
          ${!n.is_local && !n.revoked && state.user.role === "admin"
            ? `<button class="btn small-btn" data-check="${esc(n.id)}">Check</button>
               <button class="btn small-btn" data-edit-node="${esc(n.id)}" data-node-name="${esc(n.name)}" data-node-url="${esc(n.url)}">Edit</button>
               <button class="btn danger small-btn" data-revoke="${esc(n.id)}">Revoke</button>`
            : ""}
        </td>
      </tr>`).join("");
    $("#nodes-table").innerHTML = `<table><thead><tr><th>Name</th><th>Status</th><th>Role</th><th>Jellyfin</th><th>Network</th><th>Key FP</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table>`;
    document.querySelectorAll("[data-check]").forEach((b) => {
      b.onclick = async () => {
        b.disabled = true;
        b.textContent = "Checking…";
        showProgressBanner("Checking peer node", "Sending health probe...", null, "running");
        try {
          const res = await api(`/api/swarm/nodes/${b.dataset.check}/check`, { method: "POST" });
          showProgressBanner("Peer check done", `Status: ${res.status}`, 100, res.status === "online" ? "done" : "error");
          toast(`Status: ${res.status}`);
          await loadNodes();
        } finally { b.disabled = false; b.textContent = "Check"; }
      };
    });
    document.querySelectorAll("[data-edit-node]").forEach((b) => {
      b.onclick = async () => {
        const newName = prompt("Node display name:", b.dataset.nodeName);
        if (newName === null) return;
        const newUrl = prompt("Peer reachable URL:", b.dataset.nodeUrl);
        if (newUrl === null) return;
        try {
          await api(`/api/swarm/nodes/${b.dataset.editNode}`, {
            method: "PATCH",
            body: JSON.stringify({ name: newName.trim(), url: newUrl.trim() }),
          });
          toast("Node updated");
          await loadNodes();
        } catch (err) { toast(err.message, true); }
      };
    });
    document.querySelectorAll("[data-revoke]").forEach((b) => {
      b.onclick = async () => {
        if (!confirm("Revoke this node's credentials immediately?")) return;
        await api(`/api/swarm/nodes/${b.dataset.revoke}/revoke`, { method: "POST" });
        toast("Node revoked");
        loadNodes();
      };
    });
  }

  // -------------------------------------------------------------------------
  // Invites
  // -------------------------------------------------------------------------
  async function loadInvites() {
    if (state.user.role !== "admin") {
      $("#invites-table").innerHTML = '<p class="muted">Admin role required to view invites.</p>';
      return;
    }
    const list = await api("/api/swarm/invites");
    const rows = list.map((i) => `
      <tr>
        <td>${esc(i.target_role)}</td>
        <td>${esc(i.target_jellyfin_mode)}</td>
        <td>${esc(i.note || "—")}</td>
        <td>${esc(fmtTime(i.expires_at))}</td>
        <td>${i.used_at ? '<span class="pill">used</span>' : (i.expires_at * 1000 < Date.now() ? '<span class="pill offline">expired</span>' : '<span class="pill ok">active</span>')}</td>
      </tr>`).join("");
    $("#invites-table").innerHTML = `<table><thead><tr><th>Role</th><th>Jellyfin</th><th>Note</th><th>Expires</th><th>State</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  // -------------------------------------------------------------------------
  // Storage & Virtual Drive
  // -------------------------------------------------------------------------
  async function loadStorage() {
    const shares = await api("/api/storage/shares");
    const srows = shares.map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong> ${!s.local_path && s.node_status ? '<span class="pill">remote</span>' : ""}</td>
        <td>${esc(s.virtual_root)}</td>
        <td>${esc(s.media_type)} ${s.media_type === "downloads" ? '<span class="pill warn">unmerged · seed</span>' : ""}</td>
        <td>${esc(s.node_name)} <span class="pill ${esc(s.node_status)}">${esc(s.node_status)}</span></td>
        <td>${esc(s.item_count)} (${esc(fmtBytes(s.total_bytes))})</td>
        <td>${s.read_only_default ? "RO" : "RW"} · ${s.hide_origin_default ? "Virtual" : "Direct"}</td>
        <td>${s.local_path ? `<button class="btn small-btn" data-idx="${esc(s.id)}">Re-index</button>` : `<button class="btn small-btn" data-idx="${esc(s.id)}">Re-sync</button>`}</td>
      </tr>`).join("");
    $("#shares-table").innerHTML = `<table><thead><tr><th>Name</th><th>Virtual Root</th><th>Type</th><th>Origin</th><th>Size</th><th>Policy</th><th></th></tr></thead><tbody>${srows || '<tr><td colspan="7" class="muted">No shares yet.</td></tr>'}</tbody></table>`;
    document.querySelectorAll("[data-idx]").forEach((b) => {
      b.onclick = async () => {
        const orig = b.textContent;
        b.disabled = true;
        b.textContent = "Working…";
        showProgressBanner("Indexing share", "Scanning files...", null, "running");
        startJobPolling();
        try {
          const res = await api(`/api/storage/shares/${b.dataset.idx}/index`, { method: "POST" });
          toast(`Indexed ${res.indexed} items`);
          await loadStorage();
        } catch (err) {
          toast(err.message, true);
        } finally {
          b.disabled = false;
          b.textContent = orig;
          pollJobs();
        }
      };
    });
    await loadCatalog();
  }

  async function loadCatalog() {
    const q = ($("#catalog-search").value || "").trim();
    const items = await api(`/api/storage/catalog?q=${encodeURIComponent(q)}&limit=100`);
    const rows = items.map((it) => `
      <tr>
        <td>${esc(it.virtual_path)}</td>
        <td>${esc(it.media_type)}</td>
        <td>${esc(fmtBytes(it.size_bytes))}</td>
        <td>${esc(it.origin)}</td>
        <td><span class="pill ${it.available ? "online" : "offline"}">${it.available ? "available" : "offline"}</span></td>
      </tr>`).join("");
    $("#catalog-table").innerHTML = `<table><thead><tr><th>Virtual Path</th><th>Type</th><th>Size</th><th>Origin</th><th>State</th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="muted">Catalog empty.</td></tr>'}</tbody></table>`;
  }

  // -------------------------------------------------------------------------
  // Jellyfin & Seerr & Audit
  // -------------------------------------------------------------------------
  async function loadJellyfin() {
    const info = await api("/api/jellyfin");
    const box = $("#jf-status");
    if (info.configured) {
      box.classList.remove("hidden");
      box.textContent = `Connected: ${info.url} — status: ${info.status}${info.last_error ? ` (${info.last_error})` : ""}`;
    } else {
      box.classList.add("hidden");
    }
    try {
      const nodes = await api("/api/swarm/nodes");
      const sel = $("#jf-backup-node");
      if (sel) {
        sel.innerHTML = nodes.filter((n) => !n.revoked).map((n) =>
          `<option value="${esc(n.id)}">${esc(n.name)}${n.is_local ? " (local)" : ""} — ${esc(n.status)}</option>`
        ).join("");
      }
    } catch (_) {}
  }

  async function loadSeerr() {
    const info = await api("/api/seerr");
    const box = $("#seerr-status");
    if (info.configured) {
      box.classList.remove("hidden");
      box.textContent = `Seerr: ${info.url} — status: ${info.status}`;
    } else {
      box.classList.add("hidden");
    }
    const reqs = await api("/api/seerr/requests");
    const rows = reqs.map((r) => `<tr><td>${esc(r.title)}</td><td>${esc(r.media_type)}</td><td>${esc(r.tmdb_id)}</td><td>${esc(r.requested_by_user)}</td><td><span class="pill">${esc(r.status)}</span></td></tr>`).join("");
    $("#seerr-requests").innerHTML = `<table><thead><tr><th>Title</th><th>Type</th><th>TMDB</th><th>By</th><th>Status</th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="muted">No requests yet.</td></tr>'}</tbody></table>`;
  }

  async function loadAudit() {
    if (state.user.role !== "admin") {
      $("#audit-table").innerHTML = '<p class="muted">Admin role required.</p>';
      return;
    }
    const rows = await api("/api/swarm/audit?limit=150");
    const trs = rows.map((r) => `
      <tr>
        <td class="tiny">${esc(fmtTime(r.ts))}</td>
        <td>${esc(r.actor_type)}:${esc((r.actor_id || "—").slice(0, 10))}</td>
        <td><strong>${esc(r.action)}</strong></td>
        <td class="tiny">${esc(r.target || "—")}</td>
        <td><span class="pill ${r.ok ? "ok" : "offline"}">${r.ok ? "ok" : "denied"}</span></td>
        <td class="tiny muted">${esc(r.detail || "")}</td>
      </tr>`).join("");
    $("#audit-table").innerHTML = `<table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Result</th><th>Detail</th></tr></thead><tbody>${trs}</tbody></table>`;
  }

  async function loadSettings() {
    const f = $("#settings-form");
    if (state.user.role !== "admin") {
      $("#settings-meta").classList.remove("hidden");
      $("#settings-meta").textContent = "Only admins can edit node settings or run resets. You can still change your own password.";
      f.querySelectorAll("input,button").forEach((el) => { el.disabled = true; });
      return;
    }
    const s = await api("/api/settings");
    const setField = (el, val) => {
      el.value = val ?? "";
      el.placeholder = String(val ?? "");
    };
    setField(f.node_name, s.node_name);
    setField(f.public_url, s.public_url);
    setField(f.session_ttl_seconds, s.session_ttl_seconds);
    setField(f.stream_token_ttl_seconds, s.stream_token_ttl_seconds);
    setField(f.strm_refresh_interval_hours, s.strm_refresh_interval_hours);
    setField(f.strm_token_ttl_seconds, s.strm_token_ttl_seconds);
    setField(f.invite_ttl_seconds, s.invite_ttl_seconds);
    setField(f.health_interval_seconds, s.health_interval_seconds);
    setField(f.auto_sync_interval_seconds, s.auto_sync_interval_seconds);
    setField(f.peer_clock_skew_seconds, s.peer_clock_skew_seconds);
    f.auto_sync_enabled.checked = !!s.auto_sync_enabled;
    f.strm_auto_refresh_enabled.checked = !!s.strm_auto_refresh_enabled;
    f.cookie_secure.checked = !!s.cookie_secure;
    f.allow_private_peer_urls.checked = !!s.allow_private_peer_urls;
    const meta = $("#settings-meta");
    meta.classList.remove("hidden");
    const lastStrm = s.last_strm_refresh_ts ? fmtTime(s.last_strm_refresh_ts) : "never";
    const lastSync = s.last_auto_sync_ts ? `${fmtTime(s.last_auto_sync_ts)} (${s.last_auto_sync_summary || "ok"})` : "pending";
    meta.textContent = `Node ID: ${s.node_id} · Last auto-sync: ${lastSync} · Last .strm refresh: ${lastStrm} · TLS: ${s.tls_enabled ? (s.mtls_enabled ? "mTLS" : "on") : "off (reverse proxy/overlay)"}`;
  }

  // -------------------------------------------------------------------------
  // Event Bindings
  // -------------------------------------------------------------------------
  document.querySelectorAll(".nav-btn").forEach((b) => { b.onclick = () => switchTab(b.dataset.tab); });
  $("#refresh-btn").onclick = refreshTab;
  $("#logout-btn").onclick = async () => { await api("/api/auth/logout", { method: "POST" }); boot(); };
  $("#catalog-search").oninput = () => loadCatalog();
  $("#sync-peers-btn").onclick = async () => {
    const btn = $("#sync-peers-btn");
    btn.disabled = true;
    showProgressBanner("Syncing peer drives", "Pulling remote catalogs...", null, "running");
    startJobPolling();
    try {
      const res = await api("/api/swarm/sync-catalogs", { method: "POST" });
      const entries = Object.entries(res.peers || {});
      if (!entries.length) {
        toast("No peer nodes paired yet");
      } else {
        const msg = entries.map(([k, v]) => v.status === "ok" ? `${k}: ${v.shares} shares, ${v.items} items` : `${k}: ${v.error || v.status}`).join(" | ");
        toast(msg, entries.some(([, v]) => v.status !== "ok"));
      }
      await loadStorage();
    } catch (err) { toast(err.message, true); }
    finally { btn.disabled = false; pollJobs(); }
  };

  $("#setup-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      await api("/api/auth/setup", {
        method: "POST",
        body: JSON.stringify({
          node_name: f.node_name.value,
          public_url: f.public_url.value || null,
          username: f.username.value,
          password: f.password.value,
        }),
      });
      await boot();
    } catch (err) {
      $("#setup-error").textContent = err.message;
      $("#setup-error").classList.remove("hidden");
    }
  };

  $("#login-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username: f.username.value, password: f.password.value }),
      });
      await boot();
    } catch (err) {
      $("#login-error").textContent = err.message;
      $("#login-error").classList.remove("hidden");
    }
  };

  $("#invite-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/swarm/invites", {
        method: "POST",
        body: JSON.stringify({
          target_role: f.target_role.value,
          target_jellyfin_mode: f.target_jellyfin_mode.value,
          ttl_seconds: Number(f.ttl_seconds.value),
          note: f.note.value || null,
          can_admin_swarm: f.can_admin_swarm.checked,
          can_write_default: f.can_write_default.checked,
          can_see_origin_default: f.can_see_origin_default.checked,
        }),
      });
      const box = $("#invite-result");
      box.classList.remove("hidden");
      box.textContent = `ONE-TIME INVITE TOKEN (copy now, expires ${fmtTime(res.expires_at)}): ${res.invite_token}`;
      loadInvites();
    } catch (err) { toast(err.message, true); }
  };

  $("#join-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/swarm/join", {
        method: "POST",
        body: JSON.stringify({
          hub_url: f.hub_url.value,
          invite_token: f.invite_token.value,
          network_mode: f.network_mode.value,
          bandwidth_hint_mbps: f.bandwidth_hint_mbps.value ? Number(f.bandwidth_hint_mbps.value) : null,
        }),
      });
      const box = $("#join-result");
      box.classList.remove("hidden");
      box.textContent = `Paired with hub: ${res.hub.name} (node ID: ${res.assigned_node_id})`;
      toast("Joined swarm!");
    } catch (err) { toast(err.message, true); }
  };

  $("#share-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const btn = f.querySelector("button[type=submit]");
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Indexing…";
    showProgressBanner("Adding & indexing share", f.name.value, null, "running");
    startJobPolling();
    try {
      const res = await api("/api/storage/shares", {
        method: "POST",
        body: JSON.stringify({
          name: f.name.value,
          local_path: f.local_path.value,
          virtual_root: f.virtual_root.value || null,
          media_type: f.media_type.value,
          read_only_default: f.read_only_default.checked,
          hide_origin_default: f.hide_origin_default.checked,
        }),
      });
      toast(`Share created (${res.index.indexed} items indexed)`);
      f.reset();
      await loadStorage();
    } catch (err) {
      toast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
      pollJobs();
    }
  };

  $("#strm-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const btn = f.querySelector("button[type=submit]");
    btn.disabled = true;
    showProgressBanner("Generating .strm files", "Starting...", null, "running");
    startJobPolling();
    try {
      const res = await api("/api/sync/strm", {
        method: "POST",
        body: JSON.stringify({
          stream_mode: f.stream_mode.value,
          token_ttl_seconds: Number(f.token_ttl_seconds.value),
        }),
      });
      const box = $("#strm-result");
      box.classList.remove("hidden");
      box.textContent = `Wrote ${res.written} .strm files (${res.skipped_offline_kept} offline preserved, ${res.failed || 0} failed) → ${res.target_dir}`;
      toast(`Generated ${res.written} .strm files`);
    } catch (err) { toast(err.message, true); }
    finally { btn.disabled = false; pollJobs(); }
  };

  $("#jf-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/jellyfin", {
        method: "PUT",
        body: JSON.stringify({
          url: f.url.value,
          api_key: f.api_key.value,
          db_path: f.db_path.value || null,
          playback_db_path: f.playback_db_path.value || null,
        }),
      });
      f.api_key.value = "";
      toast(`Jellyfin status: ${res.status}`);
      loadJellyfin();
    } catch (err) { toast(err.message, true); }
  };

  $("#jf-backup-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const btn = f.querySelector("button[type=submit]");
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Backing up…";
    showProgressBanner("Backing up Jellyfin DB", "Creating consistent SQLite snapshot...", null, "running");
    startJobPolling();
    try {
      const res = await api("/api/jellyfin/backup", {
        method: "POST",
        body: JSON.stringify({ node_id: f.node_id.value || null, include_playback: true }),
      });
      const mf = $("#merge-form");
      const uf = $("#merge-users-form");
      if (f.target.value === "src") {
        mf.src_db.value = res.db_path;
        if (res.playback_db_path) mf.src_playback_db.value = res.playback_db_path;
      } else if (f.target.value === "dst") {
        mf.dst_db.value = res.db_path;
        if (res.playback_db_path) mf.dst_playback_db.value = res.playback_db_path;
      } else if (f.target.value === "local_users") {
        uf.db_path.value = res.db_path;
        if (res.playback_db_path) uf.playback_db_path.value = res.playback_db_path;
      }
      const box = $("#jf-backup-result");
      box.classList.remove("hidden");
      box.textContent = `Backed up ${res.node_name} (${fmtBytes(res.size_bytes)}) → ${res.db_path}${res.playback_db_path ? ` + ${res.playback_db_path}` : ""} (autofilled!)`;
      toast(`Backup ready & autofilled (${fmtBytes(res.size_bytes)})`);
    } catch (err) {
      toast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
      pollJobs();
    }
  };

  let mergeApply = false;
  document.querySelectorAll("#merge-form button[type=submit]").forEach((b) => {
    b.onclick = () => { mergeApply = b.dataset.apply === "true"; };
  });
  $("#merge-form").onsubmit = async (e) => {
    e.preventDefault();
    if (mergeApply && !confirm("Back up destination DB and apply offline merge? Make sure both Jellyfin instances are stopped.")) return;
    const f = e.target;
    const userMap = {};
    (f.user_map.value || "").split("\n").forEach((line) => {
      const trimmed = line.trim();
      if (!trimmed || !trimmed.includes("=")) return;
      const [src, dst] = trimmed.split("=", 2);
      if (src.trim() && dst.trim()) userMap[src.trim()] = dst.trim();
    });
    try {
      const res = await api("/api/jellyfin/merge", {
        method: "POST",
        body: JSON.stringify({
          src_db: f.src_db.value,
          dst_db: f.dst_db.value,
          src_playback_db: f.src_playback_db.value || null,
          dst_playback_db: f.dst_playback_db.value || null,
          path_maps: f.path_map.value ? [f.path_map.value] : [],
          user_map: userMap,
          ignore_accents: f.ignore_accents.checked,
          apply: mergeApply,
        }),
      });
      const out = $("#merge-output");
      out.classList.remove("hidden");
      out.textContent = JSON.stringify(res, null, 2);
      toast(mergeApply ? "Merge applied with backup!" : "Dry-run preview ready");
    } catch (err) { toast(err.message, true); }
  };

  let mergeUsersApply = false;
  document.querySelectorAll("#merge-users-form button[type=submit]").forEach((b) => {
    b.onclick = () => { mergeUsersApply = b.dataset.uapply === "true"; };
  });
  $("#merge-users-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    if (mergeUsersApply && !confirm(`Merge "${f.src_username.value}" into "${f.dst_username.value}"? Stop Jellyfin first!`)) return;
    try {
      const res = await api("/api/jellyfin/merge-users", {
        method: "POST",
        body: JSON.stringify({
          db_path: f.db_path.value,
          playback_db_path: f.playback_db_path.value || null,
          src_username: f.src_username.value,
          dst_username: f.dst_username.value,
          delete_source: f.delete_source.checked,
          ignore_accents: f.ignore_accents.checked,
          apply: mergeUsersApply,
        }),
      });
      const out = $("#merge-users-output");
      out.classList.remove("hidden");
      out.textContent = JSON.stringify(res, null, 2);
      toast(mergeUsersApply ? "Users merged with backup!" : "User merge dry-run ready");
    } catch (err) { toast(err.message, true); }
  };

  $("#seerr-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/seerr", {
        method: "PUT",
        body: JSON.stringify({ url: f.url.value, api_key: f.api_key.value }),
      });
      f.api_key.value = "";
      toast(`Seerr status: ${res.status}`);
      loadSeerr();
    } catch (err) { toast(err.message, true); }
  };

  $("#seerr-search-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const q = e.target.q.value;
      const items = await api(`/api/seerr/search?q=${encodeURIComponent(q)}`);
      const rows = items.map((it) => `<tr><td>${esc(it.title)} (${esc(it.year)})</td><td>${esc(it.media_type)}</td><td><button class="btn small-btn" data-req="${esc(it.media_type)}:${esc(it.tmdb_id)}" data-title="${esc(it.title)}">Request</button></td></tr>`).join("");
      $("#seerr-results").innerHTML = `<table><thead><tr><th>Title</th><th>Type</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="muted">No results.</td></tr>'}</tbody></table>`;
      document.querySelectorAll("[data-req]").forEach((b) => {
        b.onclick = async () => {
          const [media_type, tmdb_id] = b.dataset.req.split(":");
          await api("/api/seerr/requests", {
            method: "POST",
            body: JSON.stringify({ media_type, tmdb_id: Number(tmdb_id), title: b.dataset.title }),
          });
          toast(`Requested: ${b.dataset.title}`);
          loadSeerr();
        };
      });
    } catch (err) { toast(err.message, true); }
  };

  $("#settings-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const strVal = (el) => el.value.trim() || el.placeholder;
    const numVal = (el) => Number(el.value || el.placeholder);
    try {
      await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          node_name: strVal(f.node_name),
          public_url: strVal(f.public_url),
          session_ttl_seconds: numVal(f.session_ttl_seconds),
          stream_token_ttl_seconds: numVal(f.stream_token_ttl_seconds),
          strm_refresh_interval_hours: numVal(f.strm_refresh_interval_hours),
          strm_token_ttl_seconds: numVal(f.strm_token_ttl_seconds),
          invite_ttl_seconds: numVal(f.invite_ttl_seconds),
          health_interval_seconds: numVal(f.health_interval_seconds),
          auto_sync_interval_seconds: numVal(f.auto_sync_interval_seconds),
          peer_clock_skew_seconds: numVal(f.peer_clock_skew_seconds),
          auto_sync_enabled: f.auto_sync_enabled.checked,
          strm_auto_refresh_enabled: f.strm_auto_refresh_enabled.checked,
          cookie_secure: f.cookie_secure.checked,
          allow_private_peer_urls: f.allow_private_peer_urls.checked,
        }),
      });
      $("#sidebar-node").textContent = strVal(f.node_name);
      toast("Settings saved");
      loadSettings();
    } catch (err) { toast(err.message, true); }
  };

  $("#password-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    if (f.new_password.value !== f.confirm_password.value) {
      toast("New passwords do not match", true);
      return;
    }
    try {
      const res = await api("/api/settings/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: f.current_password.value,
          new_password: f.new_password.value,
          revoke_other_sessions: f.revoke_other_sessions.checked,
        }),
      });
      f.reset();
      toast(`Password updated (revoked ${res.revoked_other_sessions} other sessions)`);
    } catch (err) { toast(err.message, true); }
  };

  $("#export-config-btn").onclick = async () => {
    try {
      const data = await api("/api/settings/export");
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `jellymerge-config-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
      toast("Config exported");
    } catch (err) { toast(err.message, true); }
  };

  document.querySelectorAll("[data-reset]").forEach((btn) => {
    btn.onclick = async () => {
      const scope = btn.dataset.reset;
      const confirmVal = ($("#reset-confirm-input").value || "").trim();
      if (confirmVal !== "RESET") {
        toast("Type RESET in the confirmation box first", true);
        return;
      }
      const deleteUsers = scope === "full" && $("#reset-delete-users").checked;
      if (!confirm(`Run reset scope "${scope}"${deleteUsers ? " (AND delete all users)" : ""}?`)) return;
      try {
        const res = await api("/api/settings/reset", {
          method: "POST",
          body: JSON.stringify({ scope, confirm: confirmVal, delete_users: deleteUsers }),
        });
        $("#reset-confirm-input").value = "";
        const out = $("#reset-output");
        out.classList.remove("hidden");
        out.textContent = JSON.stringify(res, null, 2);
        toast(`Reset "${scope}" complete`);
        if (res.reinit_required) {
          await boot();
        } else if (scope === "config" || scope === "full") {
          loadSettings();
        }
      } catch (err) { toast(err.message, true); }
    };
  });

  boot().catch((e) => toast(e.message, true));
})();
