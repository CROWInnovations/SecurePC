(() => {
  "use strict";

  const state = {
    liveEvents: [],
    rates: [],
    status: null,
    selectedLiveIdx: -1,
    selectedEvent: null,
    sortKey: "ts_epoch",
    sortDir: -1,
    forensicReport: null,
    visibleLegs: { ancestry: true, children: true, network: true, browser: true },
    collapsedSubtrees: new Set(),
    fgTuckedCards: new Set(),
    fgIsDragging: false,
    nodePositions: {},
    graphZoom: 1.0,
    fgAutoFit: true,
    fgSelectedCards: new Set(),
    fgBoxSelectMode: false,
    popoutMode: "",
    inlinePopoutActive: false,
    privescData: null,
    countries: [],
    extraBlockedSet: new Set(),
    primaryNic: "",
    blockedMode: "ALL_ALERTS",
    blockedRowsRaw: [],
  }; // SECUREPC_BLOCKS_ALLOW_PATCH_V2

  const $ = (id) => document.getElementById(id);

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtBytes(bps) {
    const n = Number(bps || 0);
    if (n >= 1048576) return (n / 1048576).toFixed(2) + " MB/s";
    if (n >= 1024) return (n / 1024).toFixed(1) + " KB/s";
    return n + " B/s";
  }

  function toast(msg, isErr = false) {
    const t = $("toast");
    t.textContent = msg;
    t.className = "toast" + (isErr ? " err" : "");
    clearTimeout(toast._tm);
    toast._tm = setTimeout(() => t.classList.add("hidden"), 4500);
  }

  async function apiGet(path) {
    const res = await fetch(path, { credentials: "same-origin" });
    return await res.json();
  }

  function getCookie(name) {
    const m = document.cookie.match(new RegExp("(?:^|; )" + name + "=([^;]*)"));
    return m ? decodeURIComponent(m[1]) : "";
  }

  async function apiAction(action, args = []) {
    toast(`Authorizing '${action}' via Polkit…`);
    const headers = { "Content-Type": "application/json" };
    const csrf = getCookie("spc_csrf");
    if (csrf) headers["X-SecurePC-CSRF"] = csrf;
    try {
      const res = await fetch("/api/v1/action", {
        method: "POST",
        credentials: "same-origin",
        headers,
        body: JSON.stringify({ action, args }),
      });
      const data = await res.json();
      toast(data.ok ? (data.message || `Action '${action}' succeeded.`) : (data.error || "Action failed."), !data.ok);
      return data;
    } catch (err) {
      return { ok: false, network_restart: true, error: String(err && err.message ? err.message : err) };
    }
  }

  function openModal(title, html, wide = false) {
    $("modalTitle").textContent = title;
    $("modalBody").innerHTML = html;
    document.querySelector("#modalBackdrop .modal")?.classList.toggle("modal-wide", !!wide);
    $("modalBackdrop").classList.remove("hidden");
  }
  function closeModal() {
    $("modalBackdrop").classList.add("hidden");
  }
  $("modalClose").addEventListener("click", closeModal);
  $("modalBackdrop").addEventListener("click", (e) => {
    if (e.target === $("modalBackdrop")) closeModal();
  });

  // Tab switching + glowing deck frame accent matching WinSecurePC
  const tabAccents = { // SECUREPC_WHITELIST_COLS_PATCH_V3 · SECUREPC_IGNORED_TAB_PATCH_V4
    live: "",
    lan: "accent-cyan",
    blocked: "accent-crimson",
    whitelist: "",
    ignored: "accent-amber",
    scanner: "",
    policy: "accent-orange",
    forensics: "accent-crimson",
    llm: "accent-cyan",
    access: "accent-crimson",
    privesc: "accent-crimson",
    hardening: "",
    settings: "",
    about: "",
  };

  function switchTab(tabName) {
    if (tabName === "access" && !state.popoutMode) {
      tabName = "forensics";
      setTimeout(() => { if (typeof window._spcSwitchForensicsSub === "function") window._spcSwitchForensicsSub("local"); }, 0);
    }
    state.activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const isSel = b.dataset.tab === tabName;
      b.classList.toggle("active", isSel);
      b.setAttribute("aria-selected", String(isSel));
      if (isSel && typeof b.scrollIntoView === "function") {
        try { b.scrollIntoView({ block: "nearest", inline: "nearest" }); } catch (_) {}
      }
    });
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.toggle("active", p.id === `pane-${tabName}` || (state.popoutMode === "access" && p.id === "pane-forensics")));
    $("deckFrame").className = "deck-frame " + (tabAccents[tabName] || "");
    if (tabName === "live") refreshLiveSnapshot();
    if (tabName === "lan") loadLanView();
    if (tabName === "blocked") loadBlockedView();
    if (tabName === "whitelist") loadWhitelistView();
    if (tabName === "ignored") loadIgnoredView();
    if (tabName === "scanner") runBlueTeamScan();
    if (tabName === "policy") loadPolicyTab();
    if (tabName === "forensics") {
      populateObservedProcesses();
      if (typeof window._spcOnEnterForensics === "function") window._spcOnEnterForensics();
    }
    if (tabName === "llm" && typeof window._spcLoadLlmTab === "function") window._spcLoadLlmTab();
    if (tabName === "access") loadAccessTab(false);
    if (tabName === "privesc") loadPrivescTab(false);
    if (tabName === "hardening") loadHardeningTab(false);
    if (tabName === "settings") {
      loadSettingsTab();
      if (typeof window._spcLoadV3Settings === "function") window._spcLoadV3Settings();
    }
    if (tabName === "about") loadAboutTab();
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));

  function extractCleanDomain(rawDom) {
    const base = String(rawDom || "").split(" [cert:")[0].split(" (via ")[0].trim().toLowerCase().replace(/^\*\./, "");
    if (!base || base === "—" || base === "private-lan.local" || base === "unknown" || !base.includes(".")) return "";
    if (/^[0-9.]+$/.test(base) || base.includes(":") || base.includes(" ")) return "";
    return /^[a-z0-9.-]{3,253}$/.test(base) ? base : "";
  }

  function handleKpiAction(act) {
    document.querySelectorAll(".kpi-card[data-kpi-action]").forEach((c) => {
      c.classList.toggle("kpi-active", c.dataset.kpiAction === act);
    });
    if (act === "live-allowed") { // SECUREPC_LIVE_SCANNER_PATCH_V5
      if ($("globalFilter")) $("globalFilter").value = "";
      $("liveScopeFilter").value = "ALL";
      $("liveVerdictFilter").value = "ALLOWED";
      switchTab("live");
      renderLiveTable();
      refreshLiveSnapshot();
    } else if (act === "live-all") {
      if ($("globalFilter")) $("globalFilter").value = "";
      $("liveScopeFilter").value = "ALL";
      $("liveVerdictFilter").value = "ALL";
      switchTab("live");
      renderLiveTable();
      refreshLiveSnapshot();
    } else if (act === "lan") {
      switchTab("lan");
    } else if (act === "blocked-outbound") {
      state.blockedMode = "OUTBOUND";
      switchTab("blocked");
    } else if (act === "blocked-inbound-nonus") {
      state.blockedMode = "INBOUND_NONUS";
      switchTab("blocked");
    } else if (act === "policy") {
      switchTab("policy");
    }
  }

  document.querySelectorAll(".kpi-card[data-kpi-action]").forEach((card) => {
    card.addEventListener("click", () => handleKpiAction(card.dataset.kpiAction));
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        handleKpiAction(card.dataset.kpiAction);
      }
    });
  });

  function jumpToActiveFirewallAlerts() {
    const st = state.status || {};
    if (st.shield_state === "blocked_outbound") {
      handleKpiAction("blocked-outbound");
    } else if (st.shield_state === "blocked_inbound") {
      handleKpiAction("blocked-inbound-nonus");
    } else {
      state.blockedMode = "ALL_ALERTS";
      switchTab("blocked");
    }
  }
  $("chipFw")?.addEventListener("click", jumpToActiveFirewallAlerts);
  $("brandAboutBtn")?.addEventListener("click", () => switchTab("about"));
  $("chipPqc")?.addEventListener("click", () => handleKpiAction("policy"));

  const BOOT_UI_VERSION = "3.0.3";
  let updateInProgress = false;
  let reloadScheduled = false;

  function triggerConsoleAutoReload(newVer) {
    if (reloadScheduled) return;
    reloadScheduled = true;
    try { sessionStorage.setItem("spc_reloaded_ver", String(newVer || BOOT_UI_VERSION)); } catch (_) {}
    if ($("updStatusBadge")) {
      $("updStatusBadge").textContent = `INSTALLED v${newVer} — RELOADING…`;
      $("updStatusBadge").className = "badge b-allowed";
    }
    if ($("updComparison")) {
      $("updComparison").innerHTML = `<span class="emerald">SecurePC <b>v${esc(newVer)}</b> is installed and active — auto-reloading Console dashboard…</span>`;
    }
    toast(`SecurePC v${newVer} installed — reloading Console dashboard…`);
    const targetHash = location.hash || (state.activeTab ? `#${state.activeTab}` : "#about");
    setTimeout(async () => {
      // Wait for post-install console HTTP hot-swap (if any) to finish binding
      for (let i = 0; i < 12; i++) {
        try {
          const r = await fetch(`/api/v1/status?_=${Date.now()}`, { credentials: "same-origin", cache: "no-store" });
          if (r.ok) break;
        } catch (_) {}
        await new Promise((res) => setTimeout(res, 500));
      }
      window.location.replace(`/?v=${encodeURIComponent(newVer)}-${Date.now()}${targetHash}`);
    }, 900);
  }

  // Render Topbar + 6 KPI Cards + Footer
  function renderStatus(st) {
    if (!st) return;
    state.status = st;
    const dbc = st.db_counts || {};
    const pqc = st.pqc_vault || {};

    const liveVer = String(st.version || BOOT_UI_VERSION);
    $("verBadge").textContent = "v" + liveVer;
    // If daemon reports a newly installed version different from the loaded UI bundle, auto-reload Console once!
    if (!updateInProgress && !reloadScheduled && st.version && liveVer !== BOOT_UI_VERSION) {
      let lastRel = "";
      try { lastRel = sessionStorage.getItem("spc_reloaded_ver") || ""; } catch (_) {}
      if (lastRel !== liveVer) {
        triggerConsoleAutoReload(liveVer);
      }
    }
    $("chipRates").textContent = `↓ ${fmtBytes(st.rx_bps)} ↑ ${fmtBytes(st.tx_bps)}`;
    if ($("chipWan") && st.wan_identity) {
      $("chipWan").textContent = `WAN · ${st.wan_identity.display || "Offline / Local"}`;
    }
    if ($("chipDataTotal")) {
      const totMb = ((Number(st.total_rx_bytes || 0) + Number(st.total_tx_bytes || 0)) / 1048576);
      $("chipDataTotal").textContent = totMb >= 1024 ? `Total · ${(totMb / 1024).toFixed(2)} GB` : `Total · ${totMb.toFixed(1)} MB`;
    }
    const llmOn = !!st.llm_activated;
    $("topLlmCenterBar")?.classList.toggle("hidden", !llmOn);
    $("tabBtnLlm")?.classList.toggle("hidden", !llmOn);
    const lMode = String(st.llm_mode || "STOPPED").toUpperCase();
    $("btnTopLlmStart")?.classList.toggle("active-start", lMode === "RUNNING");
    $("btnTopLlmStop")?.classList.toggle("active-stop", lMode === "STOPPED");
    $("btnTopLlmAuto")?.classList.toggle("active-auto", lMode === "AUTO");
    if ($("btnBlockTrafficOctagon")) {
      const locked = !!st.emergency_lockdown;
      $("btnBlockTrafficOctagon").classList.toggle("lockdown-active", locked);
      $("btnBlockTrafficOctagon").textContent = locked ? "UNBLOCK" : "BLOCK";
    }

    const outBlk = Number(st.unread_outbound_blocks || 0);
    const inBlk = Number(st.unread_inbound_blocks || 0);
    const nonUs = Number(st.unread_non_us || 0);
    const lanPeers = Number(st.lan_peer_count || 0);

    const liveAllowedVis = state.liveEvents.filter((e) => e.verdict === "ALLOWED" && !(e.ignored_rule_id || matchIgnoreRuleClient(e))).length;
    $("kAllowed").textContent = liveAllowedVis > 0 ? liveAllowedVis : Number(st.active_allowed_count || 0);
    $("kAllowedSub").textContent = `${dbc.public_events || 0} public · ${dbc.total_events || 0} total logged`;
    $("kLanPeers").textContent = lanPeers;
    $("kLanSub").textContent = `${lanPeers} active peers · ${dbc.lan_events || 0} LAN flows`;
    // Headline KPI counts reflect ACTIVE unacknowledged alerts (clears cleanly to 0 on Acknowledge!),
    // while subtitles report archived SQLCipher audit counts.
    $("kOutBlk").textContent = outBlk;
    $("kOutSub").textContent = outBlk > 0
      ? `${outBlk} unread · ${dbc.blocked_outbound || 0} in audit DB`
      : `0 active · ${dbc.blocked_outbound || 0} archived (click)`;
    $("kInBlk").textContent = inBlk + nonUs;
    $("kInSub").textContent = (inBlk + nonUs) > 0
      ? `${inBlk} inbound · ${nonUs} non-US unread`
      : `0 active · ${(dbc.blocked_inbound || 0) + (dbc.flagged_non_us || 0)} archived`;
    $("tabBlkCount").textContent = outBlk + inBlk + nonUs;
    if ($("tabWlCount") && st.whitelist_count !== undefined) {
      $("tabWlCount").textContent = Number(st.whitelist_count || 0) + Number((st.temp_rules || []).length);
    }
    if ($("tabIgnCount") && st.ignored_rules_count !== undefined) {
      const prevCnt = (state.ignoreRules || []).length;
      const nextCnt = Number(st.ignored_rules_count || 0);
      $("tabIgnCount").textContent = nextCnt;
      if (nextCnt !== prevCnt) syncIgnoreRulesQuiet();
    }
    if ($("tabAccLiveCount") && st.active_login_sessions !== undefined && state.accessLiveCount === undefined) {
      $("tabAccLiveCount").textContent = Number(st.active_login_sessions || 0);
    }

    const kemShort = (pqc.kem_algorithm || "").includes("ML-KEM-1024") ? "ML-KEM-1024" : "X448";
    const sigShort = pqc.sig_algorithm || "ML-DSA-87";
    const dualTag = pqc.dual_family_signatures ? " + SLH-DSA-256f" : "";
    const tierTag = pqc.pqc_tier || "CNSA-2.0";
    $("kPqcAlg").textContent = `${kemShort} · ${sigShort}`;
    $("kPqcSub").textContent = `${tierTag}${dualTag} · ${dbc.checkpoints || 0} ckpts`;
    $("chipPqc").textContent = `PQC · ${tierTag}`;

    const sh = $("topShield");
    sh.classList.remove("state-crimson", "state-amber");
    const fwChip = $("chipFw");
    if (st.emergency_lockdown) {
      sh.classList.add("state-crimson");
      fwChip.textContent = "FW · LOCKDOWN";
      fwChip.className = "foot-pill crimson";
    } else if (st.shield_state === "blocked_outbound") {
      sh.classList.add("state-crimson");
      fwChip.textContent = `FW · ALERT (${outBlk})`;
      fwChip.className = "foot-pill crimson";
    } else if (st.shield_state === "blocked_inbound") {
      sh.classList.add("state-amber");
      fwChip.textContent = `FW · FLAG (${inBlk + nonUs})`;
      fwChip.className = "foot-pill amber";
    } else {
      fwChip.textContent = `FW · ${(st.backend || "nftables").toUpperCase()} ON`;
      fwChip.className = "foot-pill emerald";
    }

    $("footLeft").textContent = `Enforcing (${st.backend || "nftables"}) · NFQUEUE Bypass Active · Public-Port Tripwire Armed · ${dbc.total_events || 0} Events`;
    $("footRight").textContent = `CNSA 2.0 · ${st.db_backend || "SQLCipher"} · ${kemShort}+X448 · ${sigShort}${dualTag} · 241 CC`;
    if (st.system_meta) renderAboutSystemMeta(st); // SECUREPC_LIVE_OS_VERIFY_V13
  }

  function drawSparkline() {
    const cvs = $("rateSpark");
    const ctx = cvs.getContext("2d");
    const w = cvs.width, h = cvs.height;
    ctx.clearRect(0, 0, w, h);

    // Subtle horizontal grid lines
    ctx.strokeStyle = "rgba(26,46,56,0.6)";
    ctx.lineWidth = 1;
    for (const gy of [10, 21, 32]) {
      ctx.beginPath();
      ctx.moveTo(0, gy);
      ctx.lineTo(w, gy);
      ctx.stroke();
    }

    const pts = state.rates;
    if (!pts.length) return;
    let maxV = 2048;
    for (const p of pts) maxV = Math.max(maxV, p.rx_bps || 0, p.tx_bps || 0);

    const plot = (key, color) => {
      ctx.beginPath();
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.6;
      pts.forEach((p, idx) => {
        const x = (idx / Math.max(1, pts.length - 1)) * (w - 4) + 2;
        const y = h - 3 - ((p[key] || 0) / maxV) * (h - 6);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    };
    plot("rx_bps", "#38bdf8");
    plot("tx_bps", "#f43f5e");
  }

  function certBadgeHtml(ev) {
    const cs = ev.cert_summary || "";
    if (ev.scope === "LAN") return `<span class="badge b-muted">LAN</span>`;
    if (cs && cs !== "no-tls-cert" && !cs.toLowerCase().includes("fail")) {
      return `<span class="badge b-allowed" title="${esc(cs)}">OK</span>`;
    }
    return `<span class="badge b-muted">—</span>`;
  }

  function rowClass(ev) {
    if (ev.verdict === "BLOCKED") return "row-blocked";
    if (ev.verdict === "FLAGGED") return "row-flagged";
    if (ev.scope === "LAN") return "row-lan";
    return "";
  }

  function collapseBursts(list) {
    if (!$("liveDedup").checked) return list.map((e) => ({ ev: e, count: 1 }));
    const out = [];
    const seen = new Map();
    for (const ev of list) {
      const k = `${ev.verdict}|${ev.direction}|${ev.scope}|${ev.software}|${ev.pid}|${ev.dst_ip}|${ev.dst_port}|${ev.domain}`;
      if (seen.has(k)) {
        seen.get(k).count += 1;
      } else {
        const rec = { ev, count: 1 };
        seen.set(k, rec);
        out.push(rec);
      }
    }
    return out;
  }

  function updateSelectedButtons() {
    const has = !!state.selectedEvent;
    const pid = has ? Number(state.selectedEvent.pid || 0) : 0;
    $("btnSelInvestigate").disabled = !has || pid <= 0;
    $("btnSelCopy").disabled = !has;
    if ($("btnSelAllow")) $("btnSelAllow").disabled = !has;
    $("btnSelTemp").disabled = !has;
    if ($("btnSelIgnore")) $("btnSelIgnore").disabled = !has;
    $("btnSelBlock").disabled = !has;
  }

  function renderLiveTable() {
    const q = ($("globalFilter").value || "").toLowerCase();
    const sc = $("liveScopeFilter").value;
    const vd = $("liveVerdictFilter").value;

    const showIgn = $("liveShowIgnored") ? $("liveShowIgnored").checked : false;
    let hiddenIgnLive = 0;
    let filtered = state.liveEvents.filter((ev) => {
      if (!showIgn && (ev.ignored_rule_id || matchIgnoreRuleClient(ev))) {
        hiddenIgnLive += 1;
        return false;
      }
      if (sc !== "ALL" && ev.scope !== sc) return false;
      if (vd !== "ALL" && ev.verdict !== vd) return false;
      if (q) {
        const hay = `${ev.src_ip} ${ev.dst_ip} ${ev.dst_port} ${ev.domain} ${ev.country_cc} ${ev.country_label} ${ev.service} ${ev.software} ${ev.container_name} ${ev.cmdline}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sk = state.sortKey, sd = state.sortDir;
    filtered.sort((a, b) => {
      const va = a[sk] ?? "", vb = b[sk] ?? "";
      if (typeof va === "number" && typeof vb === "number") return (va - vb) * sd;
      return String(va).localeCompare(String(vb)) * sd;
    });

    const grouped = collapseBursts(filtered).slice(0, 150);
    $("liveMeta").textContent = `${grouped.length} rows (${filtered.length} flows${hiddenIgnLive > 0 ? ` · ${hiddenIgnLive} muted` : ""})`;

    $("liveTbody").innerHTML = grouped.map(({ ev, count }, idx) => {
      const peerIp = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
      const domShort = (ev.domain || "—").split(" [cert:")[0];
      const vBadge = ev.verdict === "BLOCKED"
        ? `<span class="badge b-blocked">BLOCKED</span>`
        : (ev.verdict === "FLAGGED"
          ? `<span class="badge b-flagged">NON-US</span>`
          : (ev.scope === "LAN" ? `<span class="badge b-lan">LAN OK</span>` : `<span class="badge b-allowed">ALLOWED</span>`));
      const procLbl = ev.container_name ? `${ev.software} [docker:${ev.container_name}]` : `${ev.software || ev.service} (${ev.pid || 0})`;
      const repeatBadge = count > 1 ? ` <span class="badge b-muted">×${count}</span>` : "";
      const viewCertBtn = ev.scope === "PUBLIC"
        ? ` <button class="btn btn-xs btn-cyan" data-act="cert" data-ip="${esc(peerIp)}" data-port="${esc(ev.dst_port || 443)}" data-sni="${esc(domShort)}">View Cert</button>`
        : "";
      const selCls = (state.selectedEvent && state.selectedEvent.ts_epoch === ev.ts_epoch && state.selectedEvent.dst_ip === ev.dst_ip && state.selectedEvent.pid === ev.pid) ? " selected" : "";

      return `
        <tr class="${rowClass(ev)}${selCls}" data-row-idx="${idx}">
          <td>${esc((ev.ts_iso || "").slice(11, 19))}</td>
          <td>${ev.direction === "INBOUND" ? '<span class="cyan">IN</span>' : "OUT"}</td>
          <td title="${esc(ev.cmdline || ev.binary)}">${esc(procLbl)}${repeatBadge}</td>
          <td><span class="badge ${ev.scope === "LAN" ? "b-lan" : "b-muted"}">${esc(ev.scope)}</span></td>
          <td>${esc(ev.src_ip)}:${ev.src_port}</td>
          <td><b>${esc(ev.dst_ip)}:${ev.dst_port}</b> <span class="muted">${esc(ev.proto)}</span></td>
          <td title="${esc(ev.domain)}">${esc(domShort)}${viewCertBtn}</td>
          <td>${certBadgeHtml(ev)}</td>
          <td><b>${esc(ev.country_cc || "LAN")}</b></td>
          <td>${vBadge} <button class="btn btn-xs btn-muted-ignore" data-act="ignore" data-proc="${esc(ev.software || ev.service || "")}" data-ip="${esc(peerIp)}" data-port="${esc(ev.dst_port || "")}" data-dom="${esc(domShort)}" data-verdict="${esc(ev.verdict || "")}" title="Mute alerts &amp; hide from Live/Blocked while keeping firewall enforcement &amp; SQLCipher logging">Ignore</button> <button class="btn btn-xs btn-crimson" data-act="block" data-target="${esc(peerIp)}">Block</button></td>
        </tr>`;
    }).join("") || `<tr><td colspan="10" class="muted" style="text-align:center;padding:34px">No live connections match the current filter (${esc(sc)} / ${esc(vd)}${q ? ` / "${esc(q)}"` : ""}).${hiddenIgnLive > 0 ? ` (${hiddenIgnLive} muted flow(s) hidden — check <b>Show Ignored</b> or open the <b>Ignored</b> tab)` : ""}</td></tr>`;

    // Attach click-to-select & double-click-to-investigate
    $("liveTbody").querySelectorAll("tr[data-row-idx]").forEach((tr) => {
      const idx = Number(tr.dataset.rowIdx);
      const ev = grouped[idx].ev;
      tr.addEventListener("click", (e) => {
        if (e.target.closest("button")) return;
        state.selectedEvent = ev;
        $("liveTbody").querySelectorAll("tr.selected").forEach((r) => r.classList.remove("selected"));
        tr.classList.add("selected");
        updateSelectedButtons();
      });
      tr.addEventListener("dblclick", () => {
        if (ev.pid > 0) {
          switchTab("forensics");
          $("forensicsPidInput").value = ev.pid;
          loadForensics(ev.pid, ev.binary || "");
        }
      });
    });
  }

  $("liveTable").querySelectorAll("thead th[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const k = th.dataset.sort;
      if (state.sortKey === k) state.sortDir *= -1;
      else { state.sortKey = k; state.sortDir = -1; }
      renderLiveTable();
    });
  });

  $("globalFilter").addEventListener("input", renderLiveTable);
  $("liveScopeFilter").addEventListener("change", renderLiveTable);
  $("liveVerdictFilter").addEventListener("change", renderLiveTable);
  $("liveDedup").addEventListener("change", renderLiveTable);
  $("liveShowIgnored")?.addEventListener("change", renderLiveTable);

  // Selected row footer actions
  $("btnSelInvestigate").addEventListener("click", () => {
    const ev = state.selectedEvent;
    if (!ev || !ev.pid) return;
    switchTab("forensics");
    $("forensicsPidInput").value = ev.pid;
    loadForensics(ev.pid, ev.binary || "");
  });
  $("btnSelCopy").addEventListener("click", () => {
    if (!state.selectedEvent) return;
    navigator.clipboard?.writeText(JSON.stringify(state.selectedEvent, null, 2));
    toast("Copied selected flow & certificate metadata to clipboard.");
  });
  $("btnSelAllow")?.addEventListener("click", async () => {
    const ev = state.selectedEvent;
    if (!ev) return;
    const dom = extractCleanDomain(ev.domain);
    const peer = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
    const target = dom || peer;
    if (confirm(`Permanently add ${target} to SecurePC bypass & allowlist?`)) {
      await apiAction("allow", [target]);
    }
  });
  $("btnSelTemp").addEventListener("click", async () => {
    const ev = state.selectedEvent;
    if (!ev) return;
    const peer = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
    if (confirm(`Allow ${peer} for 15 minutes in kernel nftables?`)) {
      await apiAction("allow-temp", [peer, "15"]);
    }
  });
  $("btnSelIgnore")?.addEventListener("click", () => {
    const ev = state.selectedEvent;
    if (!ev) return;
    const peer = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
    openIgnoreModal({
      proc: ev.software || ev.service || "",
      ip: peer,
      port: String(ev.dst_port || ""),
      dom: ev.domain || "",
      verdict: ev.verdict || "",
    });
  });
  $("btnSelBlock").addEventListener("click", async () => {
    const ev = state.selectedEvent;
    if (!ev) return;
    const peer = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
    if (confirm(`Block ${peer} in SecurePC kernel firewall?`)) {
      await apiAction("block", [peer]);
    }
  });

  // Inline Quick Block
  $("btnQuickBlockInline").addEventListener("click", async () => {
    const t = $("quickBlockInput").value.trim();
    if (!t) return;
    const res = await apiAction("block", [t]);
    if (res.ok) $("quickBlockInput").value = "";
  });

  // Global delegated inline action buttons
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-act]");
    if (!btn) return;
    e.stopPropagation();
    const act = btn.dataset.act;
    if (act === "forensics") {
      switchTab("forensics");
      $("forensicsPidInput").value = btn.dataset.pid;
      loadForensics(Number(btn.dataset.pid), btn.dataset.bin || "");
    } else if (act === "cert") {
      inspectCert(btn.dataset.ip, btn.dataset.port, btn.dataset.sni);
    } else if (act === "block") {
      const target = btn.dataset.target;
      if (confirm(`Block ${target} in SecurePC kernel firewall?`)) {
        await apiAction("block", [target]);
      }
    } else if (act === "allow") {
      const target = btn.dataset.target;
      if (confirm(`Permanently add '${target}' to SecurePC Whitelist?`)) {
        const r = await apiAction("allow", [target]);
        if (r.ok) {
          const st = await apiGet("/api/v1/status");
          if (st.ok) renderStatus(st.data);
          if ($("pane-blocked")?.classList.contains("active")) loadBlockedView();
          if ($("pane-whitelist")?.classList.contains("active")) loadWhitelistView();
          if ($("pane-policy")?.classList.contains("active")) loadPolicyTab();
        }
      }
    } else if (act === "unallow") {
      const kind = btn.dataset.kind || "ALL";
      const target = btn.dataset.target || "";
      if (!target) return;
      if (confirm(`Remove '${target}' (${kind}) from SecurePC Whitelist?`)) {
        const r = await apiAction("allow", ["--remove", kind, target]);
        if (r.ok) {
          const st = await apiGet("/api/v1/status");
          if (st.ok) renderStatus(st.data);
          if ($("pane-whitelist")?.classList.contains("active")) loadWhitelistView();
          if ($("pane-policy")?.classList.contains("active")) loadPolicyTab();
        }
      }
    } else if (act === "temp") {
      const target = btn.dataset.target;
      if (confirm(`Temporarily allow ${target} for 15 minutes in nftables?`)) {
        await apiAction("allow-temp", [target, "15"]);
      }
    } else if (act === "ignore") {
      openIgnoreModal({
        proc: btn.dataset.proc || "",
        ip: btn.dataset.ip || "",
        port: btn.dataset.port || "",
        dom: btn.dataset.dom || "",
        verdict: btn.dataset.verdict || "",
      });
    } else if (act === "unignore") {
      const rid = btn.dataset.id || "";
      const lbl = btn.dataset.label || rid;
      if (!rid) return;
      if (confirm(`Unignore '${lbl}' and restore normal dashboard alerts?`)) {
        const r = await apiAction("allow", ["--unignore", rid]);
        if (r.ok) {
          await syncIgnoreRulesQuiet();
          const st = await apiGet("/api/v1/status");
          if (st.ok) renderStatus(st.data);
          if ($("pane-ignored")?.classList.contains("active")) loadIgnoredView();
          if ($("pane-blocked")?.classList.contains("active")) loadBlockedView();
          renderLiveTable();
        }
      }
    }
  });

  // LOCAL NETWORK (LAN) VIEW
  async function loadLanView() {
    const res = await apiGet("/api/v1/lan?limit=150");
    if (!res.ok) return;
    const d = res.data;

    const ifaces = d.interfaces || [];
    const nic = ifaces.find((i) => i.kind === "lan-nic") || ifaces[0];
    if (nic && nic.ipv4 && nic.ipv4.length) {
      $("chipNic").textContent = `NIC · ${nic.name} · ${nic.ipv4[0]}`;
    }

    $("lanNicCount").textContent = `${ifaces.length} interfaces`;
    $("lanInterfaces").innerHTML = ifaces.map((ifc) => `
      <div class="list-item">
        <div><b class="cyan">${esc(ifc.name)}</b> <span class="badge ${ifc.kind === "lan-nic" ? "b-allowed" : "b-lan"}">${esc(ifc.kind)}</span></div>
        <span class="mono">${esc((ifc.ipv4 || []).join(", "))}</span>
      </div>`).join("") || `<div class="muted">No non-loopback interfaces.</div>`;

    const peers = d.peers || [];
    $("lanPeerCountHdr").textContent = `${peers.length} peers`;
    $("lanPeers").innerHTML = peers.map((p) => `
      <div class="list-item">
        <div>
          <b class="cyan">${esc(p.ip)}</b> <span class="muted">(${p.hits} flows)</span>
          <div class="muted">${esc((p.containers && p.containers.length ? "docker:" + p.containers.join(",") : (p.services || []).join(", ")))}</div>
        </div>
        <span class="muted">${esc(p.last_direction)} :${p.last_port}/${esc(p.last_proto)}</span>
      </div>`).join("") || `<div class="muted">No LAN peers observed yet.</div>`;

    const listeners = d.listeners || [];
    $("lanListenCount").textContent = `${listeners.length} bound`;
    $("lanListeners").innerHTML = listeners.map((l) => `
      <div class="list-item">
        <div>
          <span class="badge ${l.scope === "loopback" ? "b-allowed" : "b-lan"}">${esc(l.proto)}:${l.port}</span>
          <b>${esc(l.process)}</b> <span class="muted">(${l.pid})</span>
          <div class="muted">${esc(l.addr)} · ${esc(l.container ? "docker:" + l.container : l.service)}</div>
        </div>
        ${l.pid > 0 ? `<button class="btn btn-xs btn-cyan" data-act="forensics" data-pid="${l.pid}" data-bin="${esc(l.binary)}">Inspect</button>` : ""}
      </div>`).join("") || `<div class="muted">No listening sockets detected.</div>`;

    const grouped = collapseBursts(d.events || []);
    $("lanTbody").innerHTML = grouped.map(({ ev, count }) => {
      const peerIp = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
      const rep = count > 1 ? ` <span class="badge b-muted">×${count}</span>` : "";
      return `
        <tr class="row-lan">
          <td>${esc((ev.ts_iso || "").slice(11, 19))}</td>
          <td><span class="badge b-lan">${esc(ev.direction)}</span></td>
          <td><span class="badge ${ev.verdict === "BLOCKED" ? "b-blocked" : "b-lan"}">${ev.verdict === "BLOCKED" ? "BLOCKED" : "LAN OK"}</span></td>
          <td><b>${esc(ev.software || ev.service)}</b> <span class="muted">(${ev.pid})</span>${rep}</td>
          <td>${esc(ev.src_ip)}:${ev.src_port}</td>
          <td><b class="cyan">${esc(ev.dst_ip)}:${ev.dst_port}</b></td>
          <td>${esc(ev.proto)} / ${ev.dst_port}</td>
          <td>
            <div class="action-row">
              ${ev.pid > 0 ? `<button class="btn btn-xs btn-cyan" data-act="forensics" data-pid="${ev.pid}" data-bin="${esc(ev.binary)}">Forensics</button>` : ""}
              <button class="btn btn-xs btn-crimson" data-act="block" data-target="${esc(peerIp)}">Block</button>
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="8" class="muted">No recent LAN flows logged.</td></tr>`;
  }
  $("btnRefreshLan").addEventListener("click", loadLanView);

  // BLOCKED & NON-US ALERTS VIEW (SQLCipher + Read-Only Unread Queue Merge + Permanent Allow Buttons)
  function syncBlockedFilterPills() {
    const mode = state.blockedMode || "ALL_ALERTS";
    document.querySelectorAll("#blkFilterPills button[data-blk-mode]").forEach((b) => {
      const active = b.dataset.blkMode === mode;
      b.className = "btn btn-sm" + (active ? (mode === "FLAGGED" || mode === "INBOUND_NONUS" ? " btn-amber" : " btn-crimson") : "");
    });
  }

  function renderBlockedTable() {
    syncBlockedFilterPills();
    const mode = state.blockedMode || "ALL_ALERTS";
    const q = ($("blkSearch")?.value || "").trim().toLowerCase();
    const dedup = $("blkDedup") ? $("blkDedup").checked : true;
    const showHist = $("blkShowHistory") ? $("blkShowHistory").checked : false;
    const st = state.status || {};
    const lastAck = Number(st.last_ack_epoch || 0);
    const hasAnyUnread = (Number(st.unread_outbound_blocks || 0) + Number(st.unread_inbound_blocks || 0) + Number(st.unread_non_us || 0)) > 0;

    let archivedMatchCount = 0;
    const filtered = (state.blockedRowsRaw || []).filter((ev) => {
      if (mode === "OUTBOUND" && !(ev.verdict === "BLOCKED" && ev.direction === "OUTBOUND")) return false;
      if (mode === "INBOUND" && !(ev.verdict === "BLOCKED" && ev.direction === "INBOUND")) return false;
      if (mode === "FLAGGED" && ev.verdict !== "FLAGGED") return false;
      if (mode === "INBOUND_NONUS" && !((ev.verdict === "BLOCKED" && ev.direction === "INBOUND") || ev.verdict === "FLAGGED")) return false;
      if (q) {
        const hay = `${ev.ts_iso} ${ev.category} ${ev.verdict} ${ev.direction} ${ev.country_cc} ${ev.country_label} ${ev.software} ${ev.service} ${ev.pid} ${ev.src_ip}:${ev.src_port} ${ev.dst_ip}:${ev.dst_port} ${ev.proto} ${ev.domain} ${ev.note}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      const isAcked = !ev.queue_only && (!hasAnyUnread || (lastAck > 0 && Number(ev.ts_epoch || 0) <= lastAck));
      ev._isAcked = isAcked;
      if (isAcked && !showHist) {
        archivedMatchCount += 1;
        return false;
      }
      return true;
    });

    let displayList = [];
    if (!dedup) {
      displayList = filtered.slice(0, 600).map((ev) => ({ ev, count: 1 }));
    } else {
      const seen = new Map();
      for (const ev of filtered) {
        const peerKey = ev.direction === "INBOUND" ? `${ev.src_ip}->${ev.dst_ip}:${ev.dst_port}` : `${ev.dst_ip}:${ev.dst_port}`;
        const k = `${ev.verdict}|${ev.category}|${ev.direction}|${ev.proto}|${peerKey}|${ev.domain}|${ev.software}`;
        if (seen.has(k)) {
          seen.get(k).count += 1;
        } else {
          const rec = { ev, count: 1 };
          seen.set(k, rec);
          displayList.push(rec);
        }
      }
      displayList = displayList.slice(0, 600);
    }

    if ($("blockedMeta")) {
      $("blockedMeta").textContent = `${displayList.length} rows (${filtered.length} matching / ${(state.blockedRowsRaw || []).length} total)`;
    }

    $("blockedTbody").innerHTML = displayList.map(({ ev, count }) => {
      const peerIp = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
      const cleanDom = extractCleanDomain(ev.domain);
      const isFlag = ev.verdict === "FLAGGED";
      const catBadge = isFlag
        ? `<span class="badge b-flagged">${esc(ev.category || "NON-US")}</span>`
        : `<span class="badge b-blocked">${esc(ev.category || "BLOCKED")}</span>`;
      const srcTag = ev.queue_only
        ? ` <span class="badge b-muted" title="From pre-ack unread alert log">QUEUE</span>`
        : (ev._isAcked ? ` <span class="badge b-muted" title="Acknowledged historical SQLCipher record">ACK'D</span>` : "");
      const repBadge = count > 1 ? ` <span class="badge b-muted" title="${count} matching packets collapsed">×${count}</span>` : "";
      const dirHtml = ev.direction === "INBOUND" ? `<span class="cyan">INBOUND</span>` : `<span class="crimson">OUTBOUND</span>`;
      const dstCls = isFlag ? "amber" : "crimson";
      const allowIpBtn = peerIp ? `<button class="btn btn-xs btn-emerald" data-act="allow" data-target="${esc(peerIp)}" title="Permanently allow IP ${esc(peerIp)}">Allow IP</button>` : "";
      const allowDomBtn = cleanDom ? `<button class="btn btn-xs btn-emerald" data-act="allow" data-target="${esc(cleanDom)}" title="Permanently allow domain ${esc(cleanDom)} &amp; CDN IPs">Allow Domain</button>` : "";
      const extraBtn = isFlag
        ? `<button class="btn btn-xs btn-crimson" data-act="block" data-target="${esc(cleanDom || peerIp)}">Block</button>`
        : `<button class="btn btn-xs btn-orange" data-act="temp" data-target="${esc(peerIp)}">Allow 15m</button>`;
      return `
        <tr class="${isFlag ? "row-flagged" : "row-blocked"}">
          <td>${esc((ev.ts_iso || "").replace("T", " ").slice(0, 19))}</td>
          <td>${catBadge}${srcTag}${repBadge}</td>
          <td>${dirHtml}</td>
          <td>${esc(ev.country_label || ev.country_cc || "—")}</td>
          <td title="${esc(ev.cmdline || ev.binary || "")}"><b>${esc(ev.software || ev.service || "kernel")}</b> (${ev.pid || 0})</td>
          <td>${esc(ev.src_ip)}:${ev.src_port}</td>
          <td><b class="${dstCls}">${esc(ev.dst_ip)}:${ev.dst_port}</b> <span class="muted">${esc(ev.proto || "")}</span></td>
          <td title="${esc(ev.note || ev.cert_summary || "")}">${esc(ev.domain || "—")}</td>
          <td>
            <div class="action-row">
              ${allowDomBtn}
              ${allowIpBtn}
              ${extraBtn}
              <button class="btn btn-xs btn-muted-ignore" data-act="ignore" data-proc="${esc(ev.software || ev.service || "")}" data-ip="${esc(peerIp)}" data-port="${esc(ev.dst_port || "")}" data-dom="${esc(ev.domain || "")}" data-verdict="${esc(ev.verdict || "")}" title="Mute alerts &amp; move to Ignored tab (firewall continues blocking &amp; SQLCipher continues logging)">Ignore</button>
              ${ev.pid > 0 ? `<button class="btn btn-xs btn-cyan" data-act="forensics" data-pid="${ev.pid}" data-bin="${esc(ev.binary)}">Forensics</button>` : ""}
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:36px">0 active unacknowledged alerts for <b>${esc(mode)}</b>.${archivedMatchCount > 0 ? ` (${archivedMatchCount} acknowledged record(s) in SQLCipher audit history — <button class="btn btn-xs btn-cyan" id="btnInlineShowHist">Show Ack'd History (${archivedMatchCount})</button>)` : ""}${state.blockedIgnoredHidden > 0 ? ` · <span class="amber">${state.blockedIgnoredHidden} muted in Ignored tab</span>` : ""}</td></tr>`;

    $("btnInlineShowHist")?.addEventListener("click", () => {
      if ($("blkShowHistory")) {
        $("blkShowHistory").checked = true;
        renderBlockedTable();
      }
    });
  }

  async function loadBlockedView(forceMode = "") {
    if (typeof forceMode === "string" && forceMode) {
      state.blockedMode = forceMode;
    }
    syncBlockedFilterPills();
    const showIgn = $("blkShowIgnored") ? $("blkShowIgnored").checked : false;
    const ignQs = showIgn ? "" : "&ignored_mode=EXCLUDE";
    const res = await apiGet(`/api/v1/events?verdict=ALERTS&include_queue=1&limit=5000${ignQs}`);
    if (!res.ok) return;
    state.blockedRowsRaw = (res.data && res.data.events) ? res.data.events : [];
    state.blockedIgnoredHidden = Number((res.data && res.data.ignored_hidden_count) || 0);
    renderBlockedTable();
  }

  document.querySelectorAll("#blkFilterPills button[data-blk-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.blockedMode = btn.dataset.blkMode;
      renderBlockedTable();
    });
  });
  $("blkSearch")?.addEventListener("input", renderBlockedTable);
  $("blkDedup")?.addEventListener("change", renderBlockedTable);
  $("blkShowHistory")?.addEventListener("change", renderBlockedTable);
  $("blkShowIgnored")?.addEventListener("change", () => loadBlockedView());
  $("btnRefreshBlocked").addEventListener("click", () => loadBlockedView());

  // FORENSICS & WINSECUREPC-STYLE COLLAPSIBLE FLOW GRAPH
  function populateObservedProcesses() {
    const sel = $("observedProcSelect");
    const cur = sel.value;
    const map = new Map();
    for (const ev of state.liveEvents) {
      if (ev.pid > 0 && !map.has(ev.pid)) {
        map.set(ev.pid, `${ev.software || ev.service} (PID ${ev.pid}) — ${ev.scope} ${ev.dst_ip}:${ev.dst_port}`);
      }
    }
    sel.innerHTML =
      `<option value="__ALL_BROWSERS__">🌐 All Browsers &amp; Accounts (Unified QUIC/HTTPS Map)</option>` +
      `<option value="">— Select an active or recent process (${map.size}) —</option>` +
      Array.from(map.entries()).map(([pid, lbl]) => `<option value="${pid}">${esc(lbl)}</option>`).join("");
    if (cur) sel.value = cur;
  }

  $("observedProcSelect").addEventListener("change", () => {
    const rawVal = $("observedProcSelect").value || "";
    if (rawVal === "__ALL_BROWSERS__") {
      $("forensicsPidInput").value = "";
      loadForensics(-99, "__ALL_BROWSERS__");
      return;
    }
    const pid = Number(rawVal || 0);
    if (pid > 0) {
      $("forensicsPidInput").value = pid;
      loadForensics(pid);
    }
  });

  // Unified 60fps Smooth SVG Map Camera (shared by Forensics Flow Map & Access Topology Map)
  // Guarantees:
  //   1. Full-stage viewBox (100% x 100%, overflow:visible) so dragged cards NEVER clip or disappear.
  //   2. Smooth cubic-eased requestAnimationFrame transitions on Fit, + (+10%), - (-10%), and 100%.
  //   3. Zero zoom jumps (e.g. 156% -> 166% / 146%) because zoom state stays continuously synced with Fit.
  //   4. Cursor-anchored mouse-wheel zoom & in-place ResizeObserver viewBox updates without DOM rebuilds.
  function svgClientPoint(svgEl, clientX, clientY) {
    try {
      const ctm = svgEl.getScreenCTM();
      if (ctm) {
        const pt = svgEl.createSVGPoint();
        pt.x = clientX;
        pt.y = clientY;
        return pt.matrixTransform(ctm.inverse());
      }
    } catch (_) {}
    const r = svgEl.getBoundingClientRect();
    return { x: clientX - r.left, y: clientY - r.top };
  }

  function createMapCamera({ getStage, getSvg, getZoomLabelEl, getFitBtn, onAutoFitChange, minZ = 0.25, maxZ = 3.0 }) {
    const cam = { cx: 480, cy: 240, zoom: 1.0, init: false, autoFit: true, animId: 0, lastBounds: null };

    function stageDims() {
      const st = getStage();
      if (!st) return { w: 1000, h: 520 };
      const r = st.getBoundingClientRect();
      return {
        w: Math.max(260, r.width || st.clientWidth || 1000),
        h: Math.max(180, r.height || st.clientHeight || 520),
      };
    }

    function setAutoFit(flag) {
      cam.autoFit = !!flag;
      if (typeof onAutoFitChange === "function") onAutoFitChange(cam.autoFit);
    }

    function applyNow() {
      const svg = getSvg();
      const { w, h } = stageDims();
      cam.zoom = Math.max(minZ, Math.min(maxZ, cam.zoom));
      if (svg) {
        const vw = w / cam.zoom;
        const vh = h / cam.zoom;
        const vx = cam.cx - vw / 2;
        const vy = cam.cy - vh / 2;
        svg.setAttribute("viewBox", `${vx.toFixed(2)} ${vy.toFixed(2)} ${vw.toFixed(2)} ${vh.toFixed(2)}`);
      }
      const zl = getZoomLabelEl();
      if (zl) zl.textContent = `${Math.round(cam.zoom * 100)}%`;
      const fb = getFitBtn();
      if (fb) fb.className = "btn btn-xs " + (cam.autoFit ? "btn-emerald" : "btn-cyan");
    }

    function cancelAnim() {
      if (cam.animId) {
        cancelAnimationFrame(cam.animId);
        cam.animId = 0;
      }
    }

    function animateTo(targetCx, targetCy, targetZoom, durationMs = 200) {
      cancelAnim();
      const tz = Math.max(minZ, Math.min(maxZ, targetZoom));
      if (!cam.init || durationMs <= 0) {
        cam.cx = targetCx;
        cam.cy = targetCy;
        cam.zoom = tz;
        cam.init = true;
        applyNow();
        return;
      }
      const sCx = cam.cx, sCy = cam.cy, sZ = cam.zoom;
      if (Math.abs(sCx - targetCx) < 0.4 && Math.abs(sCy - targetCy) < 0.4 && Math.abs(sZ - tz) < 0.002) {
        cam.cx = targetCx;
        cam.cy = targetCy;
        cam.zoom = tz;
        applyNow();
        return;
      }
      const t0 = performance.now();
      const tick = (now) => {
        const p = Math.min(1, (now - t0) / durationMs);
        const ease = 1 - Math.pow(1 - p, 3);
        cam.cx = sCx + (targetCx - sCx) * ease;
        cam.cy = sCy + (targetCy - sCy) * ease;
        cam.zoom = sZ + (tz - sZ) * ease;
        applyNow();
        if (p < 1) {
          cam.animId = requestAnimationFrame(tick);
        } else {
          cam.animId = 0;
        }
      };
      cam.animId = requestAnimationFrame(tick);
    }

    function computeFitTarget(bounds) {
      const b = bounds || cam.lastBounds || { x: 0, y: 0, w: 900, h: 420 };
      cam.lastBounds = b;
      const { w, h } = stageDims();
      const padX = 32, padY = 28;
      const bw = Math.max(180, b.w + padX * 2);
      const bh = Math.max(120, b.h + padY * 2);
      const fitZ = Math.max(minZ, Math.min(2.35, Math.min(w / bw, h / bh)));
      return {
        cx: b.x + b.w / 2,
        cy: b.y + b.h / 2,
        zoom: fitZ,
      };
    }

    function fitToBounds(bounds, animate = true) {
      setAutoFit(true);
      const t = computeFitTarget(bounds);
      animateTo(t.cx, t.cy, t.zoom, animate && cam.init ? 210 : 0);
    }

    function stepZoom(deltaPct) {
      setAutoFit(false);
      const curPct = Math.round(cam.zoom * 100);
      const nextPct = Math.max(Math.round(minZ * 100), Math.min(Math.round(maxZ * 100), curPct + deltaPct));
      animateTo(cam.cx, cam.cy, nextPct / 100, 175);
    }

    function zoomTo100() {
      setAutoFit(false);
      animateTo(cam.cx, cam.cy, 1.0, 190);
    }

    function wheelZoom(e) {
      const svg = getSvg();
      const st = getStage();
      if (!svg || !st) return;
      e.preventDefault();
      cancelAnim();
      setAutoFit(false);
      const before = svgClientPoint(svg, e.clientX, e.clientY);
      const factor = e.deltaY < 0 ? 1.08 : (1 / 1.08);
      const nextZ = Math.max(minZ, Math.min(maxZ, cam.zoom * factor));
      if (Math.abs(nextZ - cam.zoom) < 0.0005) return;
      const { w, h } = stageDims();
      const stRect = st.getBoundingClientRect();
      const fracX = (e.clientX - stRect.left) / Math.max(1, w) - 0.5;
      const fracY = (e.clientY - stRect.top) / Math.max(1, h) - 0.5;
      cam.zoom = nextZ;
      cam.cx = before.x - fracX * (w / nextZ);
      cam.cy = before.y - fracY * (h / nextZ);
      applyNow();
    }

    function onResize() {
      if (!cam.init) return;
      cancelAnim();
      if (cam.autoFit && cam.lastBounds) {
        const t = computeFitTarget(cam.lastBounds);
        cam.cx = t.cx;
        cam.cy = t.cy;
        cam.zoom = t.zoom;
      }
      applyNow();
    }

    return { cam, stageDims, setAutoFit, applyNow, cancelAnim, animateTo, computeFitTarget, fitToBounds, stepZoom, zoomTo100, wheelZoom, onResize };
  }

  const fgMapCam = createMapCamera({
    getStage: () => $("flowGraphStage"),
    getSvg: () => $("fgSvg"),
    getZoomLabelEl: () => $("zoomPct"),
    getFitBtn: () => $("btnZoomFit"),
    onAutoFitChange: (v) => { state.fgAutoFit = v; },
  });

  async function loadForensics(pid, binary = "", quietRefresh = false) {
    const isAllBrowsers = binary === "__ALL_BROWSERS__" || pid === -99;
    if (!isAllBrowsers && (!pid || pid <= 0)) return;
    if (!quietRefresh) {
      $("flowGraphStage").innerHTML = `<div class="empty-state">${isAllBrowsers ? "Snapshotting Chrome / Firefox / Brave / Edge SQLite WAL sessions, signed-in accounts &amp; UDP/443 QUIC endpoints…" : `Collecting /proc ancestry, ELF SHA-256, dpkg manifest verification &amp; browser attribution for PID ${pid}…`}</div>`;
    }
    const res = await apiGet(`/api/v1/forensics?pid=${isAllBrowsers ? -99 : pid}&binary=${encodeURIComponent(isAllBrowsers ? "__ALL_BROWSERS__" : binary)}`);
    if (!res.ok) {
      if (!quietRefresh) $("flowGraphStage").innerHTML = `<div class="empty-state crimson">${esc(res.error)}</div>`;
      return;
    }
    const sig = JSON.stringify({
      n: (res.data.flow_graph?.nodes || []).map((x) => `${x.id}:${x.label}:${x.sub}`),
      e: (res.data.flow_graph?.edges || []).map((x) => `${x.from}->${x.to}:${x.label}`),
      alive: res.data.alive,
      frozen: res.data.target?.is_frozen,
    });
    if (quietRefresh && sig === state.fgLastRenderSig) return;
    state.fgLastRenderSig = sig;
    state.forensicReport = res.data;
    if (!quietRefresh) {
      state.collapsedSubtrees = new Set();
      state.fgTuckedCards = new Set();
      state.nodePositions = {};
      state.fgSelectedCards.clear();
      state.fgAutoFit = true;
      fgMapCam.cam.init = false;
      fgMapCam.setAutoFit(true);
    }
    renderForensicsCards(res.data);
    renderFlowGraph(res.data);
  }

  function renderForensicsCards(rep) {
    const t = rep.target;
    const respBtns = $("forensicResponseBtns");
    const vtBtn = t.sha256 ? `<button class="btn btn-sm btn-crimson" id="btnVtLookup">VirusTotal Analyze</button>` : "";
    const copyBtn = `<button class="btn btn-sm btn-cyan" id="btnCopyDossier">Copy Dossier</button>`;
    const ctlBtns = (rep.alive && t.pid > 1)
      ? `${t.is_frozen ? `<button class="btn btn-sm btn-emerald" id="btnResumePid">Resume (SIGCONT)</button>` : `<button class="btn btn-sm btn-amber" id="btnFreezePid">Freeze (SIGSTOP)</button>`}
         <button class="btn btn-sm btn-crimson" id="btnKillPid">Kill PID</button>`
      : "";
    respBtns.innerHTML = `${vtBtn}${copyBtn}${ctlBtns}`;

    if ($("btnVtLookup")) $("btnVtLookup").onclick = () => runVirusTotal(t.sha256);
    if ($("btnCopyDossier")) $("btnCopyDossier").onclick = () => {
      navigator.clipboard?.writeText(JSON.stringify(rep, null, 2));
      toast("Copied complete forensic dossier JSON to clipboard.");
    };
    if ($("btnFreezePid")) $("btnFreezePid").onclick = async () => {
      if (confirm(`Freeze PID ${t.pid} (${t.comm}) with SIGSTOP?`)) {
        await apiAction("freeze-pid", [String(t.pid)]);
        loadForensics(t.pid, t.exe);
      }
    };
    if ($("btnResumePid")) $("btnResumePid").onclick = async () => {
      await apiAction("resume-pid", [String(t.pid)]);
      loadForensics(t.pid, t.exe);
    };
    if ($("btnKillPid")) $("btnKillPid").onclick = async () => {
      if (confirm(`Terminate PID ${t.pid} (${t.comm}) with SIGKILL?`)) {
        await apiAction("kill-pid", [String(t.pid)]);
        loadForensics(t.pid, t.exe);
      }
    };

    const pkgObj = t.package || { status: "verified", package: "os" };
    const pkgBadge = pkgObj.status === "verified"
      ? `<span class="badge b-allowed">VERIFIED (${esc(pkgObj.package)})</span>`
      : (pkgObj.status === "modified"
        ? `<span class="badge b-blocked">MODIFIED!</span>`
        : `<span class="badge b-flagged">${esc((pkgObj.status || "unknown").toUpperCase())}</span>`);

    $("fCardIdentity").innerHTML = `
      <table class="kv-table">
        <tr><td>Process</td><td><b>${esc(t.comm)}</b> (PID ${t.pid}${t.ppid ? ` · PPID ${t.ppid}` : ""}) ${t.is_frozen ? '<span class="badge b-lan">FROZEN</span>' : ""}</td></tr>
        <tr><td>User / Service</td><td>${esc(t.user)} · ${esc(t.service)}</td></tr>
        <tr><td>Executable</td><td>${esc(t.exe)}</td></tr>
        <tr><td>Installed (UTC)</td><td class="cyan mono">${esc(t.installed_at || "—")}</td></tr>
        <tr><td>SHA-256</td><td>${esc(t.sha256 || "n/a")}</td></tr>
        <tr><td>Command Line</td><td>${esc(t.cmdline)}</td></tr>
      </table>`;

    const flagsHtml = (t.risk_flags || []).map((f) =>
      `<div class="risk-box ${f.severity === "medium" ? "warn" : ""}"><b>[${esc(f.code)}]</b> ${esc(f.message)}</div>`
    ).join("") || `<div class="list-item"><span class="badge b-allowed">CLEAN</span><span class="muted">No fileless, reverse-shell, or injection anomalies detected</span></div>`;

    $("fCardIntegrity").innerHTML = `
      ${flagsHtml}
      <table class="kv-table mt-6">
        <tr><td>OS Package</td><td>${pkgBadge}</td></tr>
        <tr><td>Container</td><td>${t.container && t.container.name ? `${esc(t.container.name)} (${esc(t.container.image || t.container.id)})` : "Host (non-container)"}</td></tr>
        <tr><td>Capabilities</td><td>${t.capabilities && t.capabilities.length ? esc(t.capabilities.join(", ")) : "None"}</td></tr>
        <tr><td>LD_PRELOAD</td><td>${esc(t.ld_preload || "None")}</td></tr>
        <tr><td>Stdio Sockets</td><td>${t.stdio_sockets && t.stdio_sockets.length ? `<span class="crimson">${esc(t.stdio_sockets.join(", "))}</span>` : "None (safe)"}</td></tr>
      </table>`;

    const sockRows = (rep.live_sockets || []).slice(0, 10).map((s) =>
      `<div class="list-item"><span class="badge b-lan">${esc(s.proto)} ${esc(s.state)}</span><span>${esc(s.local)} → <b>${esc(s.remote)}</b></span></div>`
    ).join("");
    const brRows = (rep.browser_visits || []).slice(0, 6).map((v) =>
      `<div class="list-item"><span class="badge b-allowed">${esc(v.browser)}</span><span title="${esc(v.url)}">${esc(v.title || v.url)}</span></div>`
    ).join("");
    $("fCardNetwork").innerHTML = (brRows + sockRows) || `<div class="muted">No live open sockets or browser history correlated for this PID.</div>`;
  }

  function renderFlowGraph(rep, opts = {}) {
    const fg = rep.flow_graph || { nodes: [], edges: [] };
    const allNodes = fg.nodes.filter((n) => n.leg === "target" || state.visibleLegs[n.leg]);
    const stage = $("flowGraphStage");
    if (!stage) return;
    if (!allNodes.length) {
      stage.innerHTML = `<div class="empty-state">No graph nodes visible.</div>`;
      return;
    }

    const nodeById = new Map(allNodes.map((n) => [n.id, n]));
    const validEdges = fg.edges.filter((e) => nodeById.has(e.from) && nodeById.has(e.to));

    // Adjacency maps: parentsOf (previous cards) and childrenOf (next cards)
    const childrenOf = new Map();
    const parentsOf = new Map();
    for (const n of allNodes) {
      childrenOf.set(n.id, []);
      parentsOf.set(n.id, []);
    }
    for (const e of validEdges) {
      childrenOf.get(e.from).push(e.to);
      parentsOf.get(e.to).push(e.from);
    }

    // Collapse-into-previous-card visibility propagation:
    // Clicking [−] on any card tucks that card into its previous card(s), where a glowing [+]
    // symbol badge appears on the previous card's outgoing edge to re-expand it back out!
    const visIds = new Set();
    const bfsQ = [];
    for (const n of allNodes) {
      if ((parentsOf.get(n.id) || []).length === 0 && !state.fgTuckedCards.has(n.id)) {
        visIds.add(n.id);
        bfsQ.push(n.id);
      }
    }
    if (visIds.size === 0) {
      const fallback = allNodes.find((n) => n.leg === "target") || allNodes[0];
      if (fallback) {
        state.fgTuckedCards.delete(fallback.id);
        visIds.add(fallback.id);
        bfsQ.push(fallback.id);
      }
    }
    while (bfsQ.length) {
      const cur = bfsQ.shift();
      for (const ch of (childrenOf.get(cur) || [])) {
        if (!visIds.has(ch) && !state.fgTuckedCards.has(ch)) {
          visIds.add(ch);
          bfsQ.push(ch);
        }
      }
    }

    const visNodes = allNodes.filter((n) => visIds.has(n.id));
    const visEdges = validEdges.filter((e) => visIds.has(e.from) && visIds.has(e.to));
    const hiddenTotal = allNodes.length - visNodes.length;

    function countHiddenBehind(parentId) {
      const seen = new Set();
      const q = (childrenOf.get(parentId) || []).filter((cid) => !visIds.has(cid));
      while (q.length) {
        const cur = q.shift();
        if (seen.has(cur)) continue;
        seen.add(cur);
        for (const nxt of (childrenOf.get(cur) || [])) {
          if (!visIds.has(nxt) && !seen.has(nxt)) q.push(nxt);
        }
      }
      return seen;
    }

    $("graphNodeMeta").textContent = `${visNodes.length} visible${hiddenTotal > 0 ? ` (${hiddenTotal} collapsed — click + on previous card to expand)` : ""} · Wheel zooms · Drag cards freely`;

    const nodeW = 248, nodeH = 62, colGap = 64, rowGap = 16;
    const colMap = { browser: 0, ancestry: 1, target: 2, children: 3, network: 3 };
    const maxTier = Math.max(3, ...allNodes.map((n) => (typeof n.tier === "number" ? n.tier : (colMap[n.leg] ?? 2))));
    const cols = Array.from({ length: maxTier + 1 }, () => []);
    allNodes.forEach((n) => {
      const ci = typeof n.tier === "number" ? Math.max(0, Math.min(maxTier, n.tier)) : (colMap[n.leg] ?? 2);
      cols[ci].push(n);
    });
    cols.forEach((list, ci) => {
      list.forEach((n, ri) => {
        if (!state.nodePositions[n.id]) {
          state.nodePositions[n.id] = {
            x: 20 + ci * (nodeW + colGap),
            y: 22 + ri * (nodeH + rowGap),
          };
        }
      });
    });

    function syncFgSelectionBar() {
      const cnt = state.fgSelectedCards.size;
      $("fgSelBar")?.classList.toggle("hidden", cnt === 0);
      if ($("fgSelCount")) $("fgSelCount").textContent = `${cnt} sel`;
      if ($("btnFgBoxSelect")) {
        $("btnFgBoxSelect").className = "btn btn-xs" + (state.fgBoxSelectMode ? " btn-amber" : "");
      }
      stage.classList.toggle("box-select-mode", !!state.fgBoxSelectMode);
    }

    function computeFitBounds() {
      let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      for (const n of visNodes) {
        const p = state.nodePositions[n.id];
        if (!p) continue;
        const hasHiddenKids = (childrenOf.get(n.id) || []).some((cid) => !visIds.has(cid));
        minX = Math.min(minX, p.x);
        minY = Math.min(minY, p.y);
        maxX = Math.max(maxX, p.x + nodeW + (hasHiddenKids ? 22 : 0));
        maxY = Math.max(maxY, p.y + nodeH);
      }
      if (!isFinite(minX)) return { x: 0, y: 0, w: 960, h: 320 };
      return {
        x: Math.floor(minX),
        y: Math.floor(minY),
        w: Math.max(260, Math.ceil(maxX - minX)),
        h: Math.max(120, Math.ceil(maxY - minY)),
      };
    }

    function edgePath(a, b) {
      const x1 = a.x + nodeW, y1 = a.y + nodeH / 2;
      const x2 = b.x, y2 = b.y + nodeH / 2;
      const dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
      return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
    }

    const legStyles = {
      ancestry: { fill: "#24160b", stroke: "#fb923c", hdr: "SOURCE / PARENT" },
      target: { fill: "#280c16", stroke: "#ff5672", hdr: "INVESTIGATED PROCESS" },
      children: { fill: "#221908", stroke: "#f59e0b", hdr: "CHILD BINARY" },
      browser: { fill: "#0a2224", stroke: "#00e070", hdr: "BROWSER TAB" },
      network: { fill: "#0b1a29", stroke: "#38bdf8", hdr: "NETWORK ENDPOINT" },
    };

    for (const sid of Array.from(state.fgSelectedCards)) {
      if (!visIds.has(sid)) state.fgSelectedCards.delete(sid);
    }
    syncFgSelectionBar();

    const fitB = computeFitBounds();
    fgMapCam.cam.lastBounds = fitB;

    const edgesSvg = visEdges.map((e, i) => {
      const a = state.nodePositions[e.from], b = state.nodePositions[e.to];
      return `<path class="fg-edge" data-idx="${i}" data-from="${esc(e.from)}" data-to="${esc(e.to)}" d="${edgePath(a, b)}" fill="none" stroke="#2f566a" stroke-width="1.8" />`;
    }).join("");

    const nodesSvg = visNodes.map((n) => {
      const p = state.nodePositions[n.id];
      const st = legStyles[n.leg] || legStyles.network;
      const isSel = state.fgSelectedCards.has(n.id);
      const stroke = n.severity === "critical" ? "#ff5672" : (n.severity === "safe" ? "#00e070" : st.stroke);
      const fill = isSel ? "#19263b" : (n.severity === "critical" ? "#2c0b16" : st.fill);
      const parents = parentsOf.get(n.id) || [];
      const kids = childrenOf.get(n.id) || [];
      const hiddenDirectKids = kids.filter((cid) => !visIds.has(cid));
      const hiddenSetBehind = hiddenDirectKids.length ? countHiddenBehind(n.id) : new Set();
      const hiddenCnt = hiddenSetBehind.size;

      // Top-right button:
      //  - If card has a previous card (parents.length > 0): [−] collapses THIS card into its previous card!
      //  - If card is a root card (parents.length === 0) with children: toggles [−] / [+] on its children.
      let topBtnSvg = "";
      if (parents.length > 0) {
        topBtnSvg = `
          <g class="fg-collapse-btn" data-cid="${esc(n.id)}" data-cact="tuck-self" transform="translate(${nodeW - 26},6)">
            <title>Collapse this card into previous card</title>
            <rect width="19" height="16" rx="4" fill="#111b2a" stroke="#3b5b6b" stroke-width="1.2" />
            <text x="9.5" y="11.5" text-anchor="middle" fill="#dae1ea" font-size="11" font-weight="800" font-family="ui-monospace,monospace">−</text>
          </g>`;
      } else if (kids.length > 0) {
        const allKidsHidden = hiddenDirectKids.length === kids.length;
        const lbl = allKidsHidden ? "+" : "−";
        const bfill = allKidsHidden ? "#3b2307" : "#111b2a";
        const bstroke = allKidsHidden ? "#facc15" : "#3b5b6b";
        const btxt = allKidsHidden ? "#facc15" : "#dae1ea";
        topBtnSvg = `
          <g class="fg-collapse-btn" data-cid="${esc(n.id)}" data-cact="${allKidsHidden ? "expand-kids" : "tuck-kids"}" transform="translate(${nodeW - 26},6)">
            <title>${allKidsHidden ? "Click + to expand collapsed card(s)" : "Collapse downstream card(s) into this card"}</title>
            <rect width="19" height="16" rx="4" fill="${bfill}" stroke="${bstroke}" stroke-width="1.3" />
            <text x="9.5" y="12" text-anchor="middle" fill="${btxt}" font-size="11.5" font-weight="800" font-family="ui-monospace,monospace">${lbl}</text>
          </g>`;
      }

      // Outgoing [+] re-expand badge on the PREVIOUS card whenever any child cards are collapsed into it!
      let expandPortSvg = "";
      if (hiddenDirectKids.length > 0) {
        const hiddenNames = hiddenDirectKids.map((id) => nodeById.get(id)?.label || id).slice(0, 4).join(", ");
        const plusTxt = hiddenCnt > 1 ? `+${hiddenCnt}` : "+";
        const pw = plusTxt.length > 1 ? 28 : 20;
        expandPortSvg = `
          <g class="fg-expand-port" data-cid="${esc(n.id)}" transform="translate(${nodeW - Math.floor(pw / 2) + 2},${Math.round(nodeH / 2 - 10)})">
            <title>Click + to re-expand ${hiddenCnt} collapsed card(s): ${esc(hiddenNames)}</title>
            <rect width="${pw}" height="20" rx="10" fill="#3b2307" stroke="#facc15" stroke-width="1.6" />
            <text x="${pw / 2}" y="14" text-anchor="middle" fill="#fef08a" font-size="${plusTxt.length > 1 ? "10.5" : "13"}" font-weight="900" font-family="ui-monospace,monospace">${esc(plusTxt)}</text>
          </g>`;
      }

      return `
        <g class="fg-node${isSel ? " card-selected" : ""}" data-nid="${esc(n.id)}" transform="translate(${p.x},${p.y})">
          <rect class="fg-card-rect" width="${nodeW}" height="${nodeH}" rx="7" fill="${fill}" stroke="${stroke}" stroke-width="1.8" />
          <text x="10" y="16" fill="${isSel ? "#facc15" : stroke}" font-size="8.5" font-weight="800" font-family="ui-monospace,monospace">${isSel ? "✓ " : ""}${esc(st.hdr)}</text>
          <text x="10" y="35" fill="#dae1ea" font-size="11.5" font-weight="700" font-family="ui-monospace,monospace">${esc(n.label.slice(0, 30))}</text>
          <text x="10" y="51" fill="#9aaabc" font-size="9.5" font-family="ui-monospace,monospace">${esc((n.sub || "").slice(0, 35))}</text>
          ${topBtnSvg}
          ${expandPortSvg}
        </g>`;
    }).join("");

    stage.innerHTML = `
      <svg id="fgSvg" width="100%" height="100%" style="display:block;width:100%;height:100%;overflow:visible">
        <g id="fgEdgesLayer">${edgesSvg}</g>
        <line id="snapGuideV" x1="0" y1="-50000" x2="0" y2="50000" stroke="#38bdf8" stroke-dasharray="4,4" stroke-width="1" visibility="hidden" />
        <line id="snapGuideH" x1="-50000" y1="0" x2="50000" y2="0" stroke="#38bdf8" stroke-dasharray="4,4" stroke-width="1" visibility="hidden" />
        <g id="fgNodesLayer">${nodesSvg}</g>
        <rect id="fgRubberBand" x="0" y="0" width="0" height="0" fill="rgba(56,189,248,0.15)" stroke="#38bdf8" stroke-width="1.5" stroke-dasharray="5,3" visibility="hidden" pointer-events="none" />
      </svg>`;

    const svg = $("fgSvg");
    const snapV = $("snapGuideV");
    const snapH = $("snapGuideH");
    const rubber = $("fgRubberBand");

    if (!fgMapCam.cam.init || state.fgAutoFit) {
      fgMapCam.fitToBounds(fitB, !!opts.animateFit);
    } else {
      fgMapCam.applyNow();
    }

    function expandChildrenOf(parentId) {
      for (const kidId of (childrenOf.get(parentId) || [])) {
        state.fgTuckedCards.delete(kidId);
      }
      renderFlowGraph(rep, { animateFit: state.fgAutoFit });
    }

    svg.querySelectorAll(".fg-collapse-btn").forEach((btn) => {
      btn.addEventListener("mousedown", (e) => e.stopPropagation());
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const cid = btn.dataset.cid;
        const act = btn.dataset.cact;
        if (act === "tuck-self") {
          state.fgTuckedCards.add(cid);
          renderFlowGraph(rep, { animateFit: state.fgAutoFit });
        } else if (act === "tuck-kids") {
          for (const kidId of (childrenOf.get(cid) || [])) state.fgTuckedCards.add(kidId);
          renderFlowGraph(rep, { animateFit: state.fgAutoFit });
        } else if (act === "expand-kids") {
          expandChildrenOf(cid);
        }
      });
    });

    svg.querySelectorAll(".fg-expand-port").forEach((btn) => {
      btn.addEventListener("mousedown", (e) => e.stopPropagation());
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        expandChildrenOf(btn.dataset.cid);
      });
    });

    // Cursor-anchored smooth mouse-wheel zoom on Forensics canvas
    svg.addEventListener("wheel", (e) => fgMapCam.wheelZoom(e), { passive: false });

    // Multi-card selection, group drag with magnetic snap guides, double-click inspect, right-click expand/collapse
    svg.querySelectorAll(".fg-node").forEach((el) => {
      const nid = el.dataset.nid;
      el.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        const hiddenKids = (childrenOf.get(nid) || []).filter((cid) => !visIds.has(cid));
        if (hiddenKids.length > 0) {
          expandChildrenOf(nid);
        } else if ((parentsOf.get(nid) || []).length > 0) {
          state.fgTuckedCards.add(nid);
          renderFlowGraph(rep, { animateFit: state.fgAutoFit });
        } else if ((childrenOf.get(nid) || []).length > 0) {
          for (const kidId of (childrenOf.get(nid) || [])) state.fgTuckedCards.add(kidId);
          renderFlowGraph(rep, { animateFit: state.fgAutoFit });
        }
      });

      el.addEventListener("dblclick", (e) => {
        e.stopPropagation();
        const node = fg.nodes.find((x) => x.id === nid);
        if (node) {
          openModal(`Forensic Node — ${node.label}`, `<pre style="white-space:pre-wrap;font-family:var(--font-mono);color:var(--text-secondary)">${esc(JSON.stringify(node.details, null, 2))}</pre>`);
        }
      });

      el.addEventListener("mousedown", (e) => {
        if (e.button !== 0 || e.target.closest(".fg-collapse-btn") || e.target.closest(".fg-expand-port")) return;
        e.stopPropagation();
        fgMapCam.cancelAnim();
        const startPt = svgClientPoint(svg, e.clientX, e.clientY);
        const startClientX = e.clientX, startClientY = e.clientY;
        const movingIds = state.fgSelectedCards.has(nid) && state.fgSelectedCards.size > 1
          ? Array.from(state.fgSelectedCards).filter((id) => state.nodePositions[id])
          : [nid];
        const movingSet = new Set(movingIds);
        const origMap = {};
        for (const mid of movingIds) {
          origMap[mid] = { ...state.nodePositions[mid] };
        }
        let moved = false;
        state.fgIsDragging = true;
        movingIds.forEach((mid) => svg.querySelector(`.fg-node[data-nid="${CSS.escape(mid)}"]`)?.classList.add("dragging"));

        const onMove = (me) => {
          if (Math.abs(me.clientX - startClientX) > 3 || Math.abs(me.clientY - startClientY) > 3) moved = true;
          if (!moved) return;
          const curPt = svgClientPoint(svg, me.clientX, me.clientY);
          const dx = curPt.x - startPt.x;
          const dy = curPt.y - startPt.y;
          let anchorX = Math.round(origMap[nid].x + dx);
          let anchorY = Math.round(origMap[nid].y + dy);

          let snappedX = false, snappedY = false;
          for (const other of visNodes) {
            if (movingSet.has(other.id)) continue;
            const op = state.nodePositions[other.id];
            if (!snappedX && Math.abs(anchorX - op.x) <= 8) {
              anchorX = op.x;
              snapV.setAttribute("x1", anchorX);
              snapV.setAttribute("x2", anchorX);
              snapV.setAttribute("visibility", "visible");
              snappedX = true;
            }
            if (!snappedY && Math.abs(anchorY - op.y) <= 8) {
              anchorY = op.y;
              snapH.setAttribute("y1", anchorY);
              snapH.setAttribute("y2", anchorY);
              snapH.setAttribute("visibility", "visible");
              snappedY = true;
            }
          }
          if (!snappedX) snapV.setAttribute("visibility", "hidden");
          if (!snappedY) snapH.setAttribute("visibility", "hidden");

          const effDx = anchorX - origMap[nid].x;
          const effDy = anchorY - origMap[nid].y;
          for (const mid of movingIds) {
            const nx = Math.round(origMap[mid].x + effDx);
            const ny = Math.round(origMap[mid].y + effDy);
            state.nodePositions[mid] = { x: nx, y: ny };
            svg.querySelector(`.fg-node[data-nid="${CSS.escape(mid)}"]`)?.setAttribute("transform", `translate(${nx},${ny})`);
          }

          svg.querySelectorAll(".fg-edge").forEach((pe) => {
            if (movingSet.has(pe.dataset.from) || movingSet.has(pe.dataset.to)) {
              const pa = state.nodePositions[pe.dataset.from];
              const pb = state.nodePositions[pe.dataset.to];
              if (pa && pb) pe.setAttribute("d", edgePath(pa, pb));
            }
          });
        };

        const onUp = (ue) => {
          window.removeEventListener("mousemove", onMove);
          window.removeEventListener("mouseup", onUp);
          state.fgIsDragging = false;
          movingIds.forEach((mid) => svg.querySelector(`.fg-node[data-nid="${CSS.escape(mid)}"]`)?.classList.remove("dragging"));
          snapV.setAttribute("visibility", "hidden");
          snapH.setAttribute("visibility", "hidden");
          if (!moved) {
            if (ue.ctrlKey || ue.metaKey || ue.shiftKey) {
              if (state.fgSelectedCards.has(nid)) state.fgSelectedCards.delete(nid);
              else state.fgSelectedCards.add(nid);
            } else {
              if (state.fgSelectedCards.size === 1 && state.fgSelectedCards.has(nid)) {
                state.fgSelectedCards.clear();
              } else {
                state.fgSelectedCards.clear();
                state.fgSelectedCards.add(nid);
              }
            }
            renderFlowGraph(rep);
          } else {
            // Keep camera locked right where user placed the card — zero disappearing or snapping!
            fgMapCam.cam.lastBounds = computeFitBounds();
            fgMapCam.setAutoFit(false);
            fgMapCam.applyNow();
          }
        };
        window.addEventListener("mousemove", onMove);
        window.addEventListener("mouseup", onUp);
      });
    });

    // Double-click empty background smoothly auto-fits all cards
    svg.addEventListener("dblclick", (e) => {
      if (!e.target.closest(".fg-node")) {
        fgMapCam.fitToBounds(computeFitBounds(), true);
      }
    });

    // Empty canvas: Shift+Drag or Box-Select draws multi-card marquee; plain drag smoothly pans camera at any zoom!
    svg.addEventListener("mousedown", (e) => {
      if (e.button !== 0 || e.target.closest(".fg-node")) return;
      fgMapCam.cancelAnim();
      const doBox = state.fgBoxSelectMode || e.shiftKey;
      const sx = e.clientX, sy = e.clientY;
      let dragged = false;

      if (doBox) {
        const p0 = svgClientPoint(svg, e.clientX, e.clientY);
        const bm = (me) => {
          if (Math.abs(me.clientX - sx) > 3 || Math.abs(me.clientY - sy) > 3) dragged = true;
          const p1 = svgClientPoint(svg, me.clientX, me.clientY);
          const rx = Math.min(p0.x, p1.x), ry = Math.min(p0.y, p1.y);
          const rw = Math.abs(p1.x - p0.x), rh = Math.abs(p1.y - p0.y);
          rubber.setAttribute("x", rx);
          rubber.setAttribute("y", ry);
          rubber.setAttribute("width", rw);
          rubber.setAttribute("height", rh);
          rubber.setAttribute("visibility", "visible");
        };
        const bu = (ue) => {
          window.removeEventListener("mousemove", bm);
          window.removeEventListener("mouseup", bu);
          rubber.setAttribute("visibility", "hidden");
          if (dragged) {
            const p1 = svgClientPoint(svg, ue.clientX, ue.clientY);
            const rx1 = Math.min(p0.x, p1.x), ry1 = Math.min(p0.y, p1.y);
            const rx2 = Math.max(p0.x, p1.x), ry2 = Math.max(p0.y, p1.y);
            if (!ue.ctrlKey && !ue.metaKey) state.fgSelectedCards.clear();
            for (const n of visNodes) {
              const p = state.nodePositions[n.id];
              if (p && p.x + nodeW >= rx1 && p.x <= rx2 && p.y + nodeH >= ry1 && p.y <= ry2) {
                state.fgSelectedCards.add(n.id);
              }
            }
            renderFlowGraph(rep);
          } else if (state.fgSelectedCards.size > 0) {
            state.fgSelectedCards.clear();
            renderFlowGraph(rep);
          }
        };
        window.addEventListener("mousemove", bm);
        window.addEventListener("mouseup", bu);
        return;
      }

      const startCx = fgMapCam.cam.cx;
      const startCy = fgMapCam.cam.cy;
      stage.classList.add("grabbing");
      const pm = (me) => {
        if (Math.abs(me.clientX - sx) > 3 || Math.abs(me.clientY - sy) > 3) dragged = true;
        if (!dragged) return;
        fgMapCam.setAutoFit(false);
        fgMapCam.cam.cx = startCx - (me.clientX - sx) / fgMapCam.cam.zoom;
        fgMapCam.cam.cy = startCy - (me.clientY - sy) / fgMapCam.cam.zoom;
        fgMapCam.applyNow();
      };
      const pu = () => {
        window.removeEventListener("mousemove", pm);
        window.removeEventListener("mouseup", pu);
        stage.classList.remove("grabbing");
        if (!dragged && state.fgSelectedCards.size > 0) {
          state.fgSelectedCards.clear();
          renderFlowGraph(rep);
        }
      };
      window.addEventListener("mousemove", pm);
      window.addEventListener("mouseup", pu);
    });
  }

  $("btnRunForensics").addEventListener("click", () => loadForensics(Number($("forensicsPidInput").value)));
  document.querySelectorAll("input[data-leg]").forEach((cb) => {
    cb.addEventListener("change", () => {
      state.visibleLegs[cb.dataset.leg] = cb.checked;
      if (state.forensicReport) renderFlowGraph(state.forensicReport);
    });
  });
  $("btnFgBoxSelect")?.addEventListener("click", () => {
    state.fgBoxSelectMode = !state.fgBoxSelectMode;
    if (state.forensicReport) renderFlowGraph(state.forensicReport);
  });
  $("btnFgInspectSel")?.addEventListener("click", () => {
    if (!state.forensicReport || !state.fgSelectedCards.size) return;
    const firstId = Array.from(state.fgSelectedCards)[0];
    const node = (state.forensicReport.flow_graph?.nodes || []).find((x) => x.id === firstId);
    if (node) {
      openModal(`Forensic Node — ${node.label}`, `<pre style="white-space:pre-wrap;font-family:var(--font-mono);color:var(--text-secondary)">${esc(JSON.stringify(node.details, null, 2))}</pre>`);
    }
  });
  $("btnFgAlignRow")?.addEventListener("click", () => {
    if (!state.forensicReport || state.fgSelectedCards.size < 2) return toast("Select 2+ cards to align.");
    const ids = Array.from(state.fgSelectedCards).filter((id) => state.nodePositions[id]);
    ids.sort((a, b) => state.nodePositions[a].x - state.nodePositions[b].x);
    const avgY = Math.round(ids.reduce((s, id) => s + state.nodePositions[id].y, 0) / ids.length);
    let curX = state.nodePositions[ids[0]].x;
    for (const id of ids) {
      state.nodePositions[id] = { x: Math.max(curX, state.nodePositions[id].x), y: avgY };
      curX = state.nodePositions[id].x + 266;
    }
    renderFlowGraph(state.forensicReport);
  });
  $("btnFgAlignCol")?.addEventListener("click", () => {
    if (!state.forensicReport || state.fgSelectedCards.size < 2) return toast("Select 2+ cards to align.");
    const ids = Array.from(state.fgSelectedCards).filter((id) => state.nodePositions[id]);
    ids.sort((a, b) => state.nodePositions[a].y - state.nodePositions[b].y);
    const avgX = Math.round(ids.reduce((s, id) => s + state.nodePositions[id].x, 0) / ids.length);
    let curY = state.nodePositions[ids[0]].y;
    for (const id of ids) {
      state.nodePositions[id] = { x: avgX, y: Math.max(curY, state.nodePositions[id].y) };
      curY = state.nodePositions[id].y + 78;
    }
    renderFlowGraph(state.forensicReport);
  });
  $("btnFgCollapseSel")?.addEventListener("click", () => {
    if (!state.forensicReport || !state.fgSelectedCards.size) return;
    const edges = state.forensicReport.flow_graph?.edges || [];
    const hasParent = new Set(edges.map((e) => e.to));
    for (const id of Array.from(state.fgSelectedCards)) {
      if (hasParent.has(id)) {
        state.fgTuckedCards.add(id);
      } else {
        edges.filter((e) => e.from === id).forEach((e) => state.fgTuckedCards.add(e.to));
      }
    }
    state.fgSelectedCards.clear();
    renderFlowGraph(state.forensicReport, { animateFit: state.fgAutoFit });
  });
  $("btnFgClearSel")?.addEventListener("click", () => {
    state.fgSelectedCards.clear();
    if (state.forensicReport) renderFlowGraph(state.forensicReport);
  });
  $("btnCollapseAll").addEventListener("click", () => {
    if (!state.forensicReport) return;
    const fg = state.forensicReport.flow_graph || { nodes: [], edges: [] };
    const targetNode = (fg.nodes || []).find((n) => n.leg === "target");
    if (targetNode) {
      (fg.edges || []).filter((e) => e.from === targetNode.id).forEach((e) => state.fgTuckedCards.add(e.to));
    }
    renderFlowGraph(state.forensicReport, { animateFit: state.fgAutoFit });
  });
  $("btnExpandAll").addEventListener("click", () => {
    state.collapsedSubtrees.clear();
    state.fgTuckedCards.clear();
    if (state.forensicReport) renderFlowGraph(state.forensicReport, { animateFit: state.fgAutoFit });
  });
  $("btnResetLayout").addEventListener("click", () => {
    state.nodePositions = {};
    state.fgAutoFit = true;
    fgMapCam.setAutoFit(true);
    if (state.forensicReport) renderFlowGraph(state.forensicReport, { animateFit: true });
  });
  $("btnZoomIn").addEventListener("click", () => {
    if (state.forensicReport) fgMapCam.stepZoom(+10);
  });
  $("btnZoomOut").addEventListener("click", () => {
    if (state.forensicReport) fgMapCam.stepZoom(-10);
  });
  $("btnZoom100")?.addEventListener("click", () => {
    if (state.forensicReport) fgMapCam.zoomTo100();
  });
  $("btnZoomFit").addEventListener("click", () => {
    state.fgAutoFit = true;
    if (state.forensicReport && fgMapCam.cam.lastBounds) {
      fgMapCam.fitToBounds(fgMapCam.cam.lastBounds, true);
    } else if (state.forensicReport) {
      renderFlowGraph(state.forensicReport, { animateFit: true });
    }
  });
  $("btnSaveSvg").addEventListener("click", () => {
    const svg = $("fgSvg");
    if (!svg) return toast("No flow graph rendered yet.", true);
    const blob = new Blob([svg.outerHTML], { type: "image/svg+xml" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `securepc-flowgraph-${Date.now()}.svg`;
    a.click();
  });
  $("btnFgPopout")?.addEventListener("click", () => {
    const pid = Number($("forensicsPidInput")?.value || (state.forensicReport && state.forensicReport.target && state.forensicReport.target.pid) || 0);
    openPopoutMapWindow("forensics", pid > 0 ? `&pid=${pid}` : "");
  });

  // OpenSSL Cert Inspector & VirusTotal Modals
  async function inspectCert(ip, port, sni) {
    openModal(`OpenSSL X.509 Inspector — ${ip}:${port}`, `<div class="muted">Running TLS handshake &amp; GeoIP lookup…</div>`);
    const res = await apiGet(`/api/v1/cert?ip=${encodeURIComponent(ip)}&port=${encodeURIComponent(port)}&sni=${encodeURIComponent(sni || "")}`);
    if (!res.ok) { $("modalBody").innerHTML = `<div class="crimson">${esc(res.error)}</div>`; return; }
    const { geo, cert } = res.data;
    $("modalBody").innerHTML = `
      <table class="kv-table">
        <tr><td>Endpoint</td><td>${esc(ip)}:${esc(port)}</td></tr>
        <tr><td>GeoIP Country</td><td><b>${esc(geo.country_code)}</b> (${esc(geo.country_name)}) · CIDR ${esc(geo.cidr || "n/a")}</td></tr>
        <tr><td>TLS Cert</td><td>${cert.has_cert ? '<span class="badge b-allowed">VERIFIED HANDSHAKE</span>' : '<span class="badge b-flagged">NO TLS CERT</span>'}</td></tr>
        <tr><td>Subject CN</td><td>${esc(cert.subject_cn || "n/a")}</td></tr>
        <tr><td>Subject Org / C</td><td>${esc(cert.subject_o || "n/a")} / ${esc(cert.subject_c || "n/a")}</td></tr>
        <tr><td>Issuer</td><td>${esc(cert.issuer_cn || "n/a")} (${esc(cert.issuer_o || "")})</td></tr>
        <tr><td>SAN Domains</td><td>${esc((cert.sans || []).join(", ") || "none")}</td></tr>
        <tr><td>Validity</td><td>${esc(cert.not_before || "")} → ${esc(cert.not_after || "")}</td></tr>
        <tr><td>SHA-256</td><td>${esc(cert.sha256 || "n/a")}</td></tr>
      </table>`;
  }

  async function runVirusTotal(sha256) {
    openModal(`VirusTotal Triage — ${sha256.slice(0, 16)}…`, `<div class="muted">Querying VirusTotal v3 hash reputation (no file uploaded)…</div>`);
    const res = await apiGet(`/api/v1/virustotal?sha256=${encodeURIComponent(sha256)}`);
    const d = res.data || res;
    if (!d.ok) {
      $("modalBody").innerHTML = `<div class="amber">${esc(d.error || "Lookup failed")}</div>${d.web_url ? `<p class="mt-8"><a class="cyan" href="${esc(d.web_url)}" target="_blank" rel="noreferrer">Open VirusTotal Web Report ↗</a></p>` : ""}`;
      return;
    }
    if (d.not_found) { $("modalBody").innerHTML = `<div class="emerald">${esc(d.message)}</div>`; return; }
    $("modalBody").innerHTML = `
      <table class="kv-table">
        <tr><td>SHA-256</td><td>${esc(d.sha256)}</td></tr>
        <tr><td>Detections</td><td><span class="crimson">Malicious: ${d.malicious}</span> · <span class="amber">Suspicious: ${d.suspicious}</span> · <span class="emerald">Clean: ${d.harmless + d.undetected}</span></td></tr>
        <tr><td>Known Name</td><td>${esc(d.meaningful_name || "n/a")}</td></tr>
        <tr><td>Flagged Vendors</td><td>${(d.flagged_vendors || []).map((v) => `${esc(v.engine)}: ${esc(v.result)}`).join("<br/>") || "None"}</td></tr>
      </table>`;
  }

  // Live Snapshot Refresh Helper (merges active ESTABLISHED sockets + SQLCipher prewarm)
  let liveRefreshInFlight = false;
  async function refreshLiveSnapshot() {
    if (liveRefreshInFlight) return;
    liveRefreshInFlight = true;
    try {
      const res = await apiGet("/api/v1/live?limit=250");
      if (res && res.ok && res.data) {
        const incoming = Array.isArray(res.data.events) ? res.data.events : [];
        const byKey = new Map();
        for (const ev of incoming.concat(state.liveEvents || [])) {
          const k = (ev.id && Number(ev.id) > 0)
            ? `id:${ev.id}`
            : `sock:${ev.proto}|${ev.src_ip}:${ev.src_port}->${ev.dst_ip}:${ev.dst_port}|${ev.verdict}`;
          if (!byKey.has(k)) byKey.set(k, ev);
        }
        state.liveEvents = Array.from(byKey.values())
          .sort((a, b) => Number(b.ts_epoch || 0) - Number(a.ts_epoch || 0))
          .slice(0, 350);
        if (res.data.status) renderStatus(res.data.status);
        if (!$("livePause")?.checked) renderLiveTable();
        populateObservedProcesses();
      }
    } catch (_) {
    } finally {
      liveRefreshInFlight = false;
    }
  }

  // Blue Team Log Scanner (with 240ms debounced auto-search-as-you-type!)
  let scannerReqSeq = 0;
  let scannerDebounceTimer = null;

  function buildScannerQueryParams(limitStr = "250") {
    const qs = new URLSearchParams({ limit: limitStr });
    if ($("scSearch")?.value.trim()) qs.set("search", $("scSearch").value.trim());
    if ($("scScope") && $("scScope").value !== "ALL") qs.set("scope", $("scScope").value);
    if ($("scVerdict") && $("scVerdict").value !== "ALL") qs.set("verdict", $("scVerdict").value);
    if ($("scDirection") && $("scDirection").value !== "ALL") qs.set("direction", $("scDirection").value);
    qs.set("include_queue", "1");
    if ($("scCountry")?.value.trim()) qs.set("country", $("scCountry").value.trim());
    if ($("scIp")?.value.trim()) qs.set("ip", $("scIp").value.trim());
    if ($("scPort")?.value.trim()) qs.set("port", $("scPort").value.trim());
    if ($("scDomain")?.value.trim()) qs.set("domain", $("scDomain").value.trim());
    if ($("scPid")?.value.trim()) qs.set("pid", $("scPid").value.trim());
    const win = Number($("scWindow")?.value || 0);
    if (win > 0) qs.set("since_epoch", String(Math.floor(Date.now() / 1000) - win));
    return qs;
  }

  async function runBlueTeamScan() {
    clearTimeout(scannerDebounceTimer);
    const mySeq = ++scannerReqSeq;
    const qs = buildScannerQueryParams("250");
    if ($("scannerMeta")) $("scannerMeta").textContent = "Scanning SQLCipher DB…";

    const res = await apiGet("/api/v1/events?" + qs.toString());
    if (mySeq !== scannerReqSeq) return; // superseded by newer keystroke
    if (!res.ok) { $("scannerMeta").textContent = res.error; return; }
    const d = res.data;
    $("scannerMeta").textContent = `Matched ${d.total} SQLCipher records (showing ${d.events.length})`;
    $("scannerTbody").innerHTML = d.events.map((ev) => {
      const peerIp = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
      const vBadge = ev.verdict === "BLOCKED" ? '<span class="badge b-blocked">BLOCKED</span>' : (ev.verdict === "FLAGGED" ? '<span class="badge b-flagged">NON-US</span>' : (ev.scope === "LAN" ? '<span class="badge b-lan">LAN</span>' : '<span class="badge b-allowed">ALLOWED</span>'));
      return `
        <tr class="${rowClass(ev)}">
          <td>${ev.queue_only ? '<span class="badge b-muted">Q</span>' : '#' + ev.id}</td>
          <td>${esc((ev.ts_iso || "").slice(0, 19))}</td>
          <td>${vBadge}</td>
          <td>${esc(ev.scope)} ${ev.direction === "INBOUND" ? "IN" : "OUT"}</td>
          <td>${esc(ev.country_cc)}</td>
          <td><b>${esc(ev.software)}</b> (${ev.pid})</td>
          <td>${esc(ev.src_ip)}:${ev.src_port} → ${esc(ev.dst_ip)}:${ev.dst_port}</td>
          <td>${esc((ev.domain || "").split(" [cert:")[0])}</td>
          <td>
            <div class="action-row">
              <button class="btn btn-xs btn-emerald" data-act="allow" data-target="${esc(extractCleanDomain(ev.domain) || peerIp)}">Allow</button>
              <button class="btn btn-xs btn-muted-ignore" data-act="ignore" data-proc="${esc(ev.software || ev.service || "")}" data-ip="${esc(peerIp)}" data-port="${esc(ev.dst_port || "")}" data-dom="${esc(ev.domain || "")}" data-verdict="${esc(ev.verdict || "")}">Ignore</button>
              ${ev.pid > 0 ? `<button class="btn btn-xs btn-cyan" data-act="forensics" data-pid="${ev.pid}" data-bin="${esc(ev.binary)}">Forensics</button>` : ""}
              <button class="btn btn-xs btn-crimson" data-act="block" data-target="${esc(peerIp)}">Block</button>
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:30px">No matching records.</td></tr>`;
  }

  function scheduleBlueTeamScan(delayMs = 240) {
    clearTimeout(scannerDebounceTimer);
    scannerDebounceTimer = setTimeout(() => runBlueTeamScan(), delayMs);
  }

  $("btnRunScan").addEventListener("click", () => runBlueTeamScan());
  for (const scId of ["scSearch", "scCountry", "scIp", "scPort", "scDomain", "scPid"]) {
    $(scId)?.addEventListener("input", () => scheduleBlueTeamScan(240));
    $(scId)?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runBlueTeamScan();
      }
    });
  }
  for (const selId of ["scScope", "scVerdict", "scDirection", "scWindow"]) {
    $(selId)?.addEventListener("change", () => runBlueTeamScan());
  }
  $("btnClearScan")?.addEventListener("click", () => {
    for (const scId of ["scSearch", "scCountry", "scIp", "scPort", "scDomain", "scPid"]) {
      if ($(scId)) $(scId).value = "";
    }
    for (const selId of ["scScope", "scVerdict", "scDirection"]) {
      if ($(selId)) $(selId).value = "ALL";
    }
    if ($("scWindow")) $("scWindow").value = "0";
    runBlueTeamScan();
  });

  $("btnExportSigned").addEventListener("click", async () => {
    const qs = buildScannerQueryParams("2500");
    const res = await apiGet("/api/v1/export_csv?" + qs.toString());
    if (!res.ok) return toast(res.error, true);
    const dl = (data, mime, name) => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([data], { type: mime }));
      a.download = name;
      a.click();
    };
    const ts = Date.now();
    dl(res.data.csv, "text/csv", `securepc-forensics-${ts}.csv`);
    dl(JSON.stringify(res.data.signature, null, 2), "application/json", `securepc-forensics-${ts}.mldsa87.sig.json`);
    toast(`Exported CSV + ${res.data.signature.algorithm} detached signature!`);
  });

  // Policy, Countries & PQC Vault
  async function loadPolicyTab() {
    const [stRes, polRes, ccRes] = await Promise.all([apiGet("/api/v1/status"), apiGet("/api/v1/policy"), apiGet("/api/v1/countries")]);
    if (stRes.ok) {
      const s = stRes.data, pqc = s.pqc_vault || {}, dbc = s.db_counts || {}, lv = s.last_chain_verify;
      $("pqcStatusBox").innerHTML = `
        <table class="kv-table">
          <tr><td>DB Engine</td><td><span class="badge b-allowed">${esc(s.db_backend)}</span></td></tr>
          <tr><td>Key Wrap (FIPS 203)</td><td class="emerald">${esc(pqc.kem_algorithm || "n/a")}</td></tr>
          <tr><td>Audit Sig (FIPS 204)</td><td class="emerald">${esc(pqc.sig_algorithm || "n/a")} + ${esc(pqc.hash_algorithm || "SHA-512")}</td></tr>
          <tr><td>Key Fingerprint</td><td>${esc(pqc.signing_key_fingerprint || "n/a")}</td></tr>
          <tr><td>Indexed Records</td><td>${dbc.total_events || 0} (${dbc.lan_events || 0} LAN · ${dbc.public_events || 0} Public · ${dbc.checkpoints || 0} ckpts)</td></tr>
          <tr><td>VirusTotal Key</td><td>${pqc.vt_key_configured ? '<span class="badge b-allowed">PQC-ENCRYPTED</span>' : '<span class="muted">Not configured</span>'}</td></tr>
          <tr><td>Chain Status</td><td>${lv ? (lv.valid ? `<span class="badge b-allowed">VERIFIED (${lv.events_verified} events)</span>` : `<span class="badge b-blocked">TAMPERED</span>`) : '<span class="muted">Click Verify ML-DSA-87 Chain</span>'}</td></tr>
        </table>`;
    }
    if (polRes.ok) {
      const p = polRes.data;
      const tmpHtml = (p.temp_rules || []).map((r) => {
        const rem = Math.max(0, Math.round((r.expires_epoch - Date.now() / 1000) / 60));
        return `<div class="list-item"><span class="badge b-orange">TEMP ${rem}m</span><b>${esc(r.target)}</b><span class="muted">${esc(r.rule_type)}</span></div>`;
      }).join("");
      $("policyListsBox").innerHTML = `
        ${tmpHtml}
        <div class="list-item"><span class="badge b-allowed">ALLOW IPs</span><span>${esc((p.allowlist_ips || []).join(", ") || "(none)")}</span></div>
        <div class="list-item"><span class="badge b-allowed">ALLOW DOMAINS</span><span>${esc((p.allowlist_domains || []).join(", ") || "(none)")}</span></div>
        <div class="list-item"><span class="badge b-blocked">BLOCK IPs</span><span>${esc((p.blocklist_ips || []).join(", ") || "(none)")}</span></div>
        <div class="list-item"><span class="badge b-blocked">BLOCK DOMAINS</span><span>${esc((p.blocklist_domains || []).join(", ") || "(none)")}</span></div>`;
    }
    if (ccRes.ok) {
      state.countries = ccRes.data || [];
      state.extraBlockedSet = new Set(state.countries.filter((c) => c.custom_blocked).map((c) => c.cc));
      renderCountries();
    }
  }

  function renderCountries() {
    const q = ($("countrySearch").value || "").toLowerCase();
    const list = state.countries.filter((c) => !q || c.cc.toLowerCase().includes(q) || c.name.toLowerCase().includes(q));
    $("countriesTbody").innerHTML = list.map((c) => {
      const checked = c.core_blocked || state.extraBlockedSet.has(c.cc);
      return `
        <tr>
          <td><input type="checkbox" data-cc="${esc(c.cc)}" ${checked ? "checked" : ""} ${c.core_blocked ? "disabled" : ""} /></td>
          <td><b>${esc(c.cc)}</b></td>
          <td>${esc(c.name)}</td>
          <td>${c.fvey ? '<span class="badge b-allowed">FVEY</span>' : (c.core_blocked ? '<span class="badge b-blocked">CORE BLOCK</span>' : '<span class="muted">Standard</span>')}</td>
          <td>${c.v4_spans}</td>
          <td>${checked ? '<span class="badge b-blocked">BLOCKED</span>' : '<span class="badge b-allowed">ALLOWED</span>'}</td>
        </tr>`;
    }).join("");
    $("countriesTbody").querySelectorAll("input[data-cc]").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (cb.checked) state.extraBlockedSet.add(cb.dataset.cc);
        else state.extraBlockedSet.delete(cb.dataset.cc);
      });
    });
  }
  $("countrySearch").addEventListener("input", renderCountries);
  $("btnApplyCountries").addEventListener("click", async () => { await apiAction("set-extra-countries", [Array.from(state.extraBlockedSet).sort().join(",")]); loadPolicyTab(); });
  $("btnVerifyChain").addEventListener("click", async () => {
    const res = await apiGet("/api/v1/db_verify");
    toast(res.ok && res.data.valid ? `Verified ${res.data.events_verified} events across ${res.data.checkpoints_verified} ML-DSA-87 checkpoints.` : `Verification failed!`, !(res.ok && res.data.valid));
    loadPolicyTab();
  });
  $("btnRekeyDb").addEventListener("click", async () => {
    if (!confirm("Rotate the 256-bit SQLCipher DEK and re-wrap with fresh Hybrid ML-KEM-1024 + X25519?")) return;
    await apiAction("db-rekey", []);
    loadPolicyTab();
  });
  $("btnPolBlock").addEventListener("click", async () => { const t = $("polTarget").value.trim(); if (t) { await apiAction("block", [t]); loadPolicyTab(); } });
  $("btnPolAllow").addEventListener("click", async () => { const t = $("polTarget").value.trim(); if (t) { await apiAction("allow", [t]); loadPolicyTab(); } });
  $("btnPolTemp").addEventListener("click", async () => { const t = $("polTarget").value.trim(); if (t) { await apiAction("allow-temp", [t, "15"]); loadPolicyTab(); } });
  $("btnSaveVtKey").addEventListener("click", async () => { await apiAction("set-vt-key", [$("vtKeyInput").value.trim()]); $("vtKeyInput").value = ""; loadPolicyTab(); });

  async function doAck() {
    await apiAction("ack", []);
    const st = await apiGet("/api/v1/status");
    if (st.ok) renderStatus(st.data);
    if ($("pane-blocked")?.classList.contains("active")) loadBlockedView();
  }
  $("btnAck").addEventListener("click", doAck);
  $("btnAckTab").addEventListener("click", doAck);

  // PRIVESC & SUID AUDIT SCANNER TAB
  async function loadPrivescTab(forceRefresh = false) {
    if (state.privescData && !forceRefresh) {
      renderPrivescTable();
      return;
    }
    $("peMeta").textContent = "Scanning SUID/SGID binaries, Linux capabilities, userspace root executables & sudoers…";
    $("privescTbody").innerHTML = `<tr><td colspan="9" class="muted" style="text-align:center;padding:30px">Running root-privileged SUID / Capabilities / Userspace-Root / Sudoers audit…</td></tr>`;
    const res = await apiGet("/api/v1/privesc" + (forceRefresh ? "?refresh=1" : ""));
    if (!res.ok) {
      $("peMeta").textContent = res.error || "Audit failed";
      $("privescTbody").innerHTML = `<tr><td colspan="9" class="crimson" style="padding:20px">${esc(res.error || "Scan failed")}</td></tr>`;
      return;
    }
    state.privescData = res.data;
    const c = res.data.counts || {};
    $("pCrit").textContent = c.critical || 0;
    $("pHigh").textContent = c.high || 0;
    $("pMed").textContent = c.medium || 0;
    $("pSuid").textContent = c.suid_sgid || 0;
    $("pCap").textContent = c.capabilities || 0;
    $("pUserRoot").textContent = c.userspace_root || 0;
    $("pSudo").textContent = c.sudoers || 0;
    $("peMeta").textContent = `Scanned ${c.total || 0} items in ${res.data.duration_s}s @ ${(res.data.scanned_at || "").slice(11, 19)}`;
    renderPrivescTable();
  }

  function renderPrivescTable() {
    if (!state.privescData) return;
    const q = ($("peSearch").value || "").toLowerCase();
    const sevF = $("peSev").value;
    const catF = $("peCat").value;
    const rows = (state.privescData.findings || []).filter((f) => {
      if (sevF === "ACTIONABLE" && f.severity === "info") return false;
      if (sevF !== "ALL" && sevF !== "ACTIONABLE" && f.severity !== sevF) return false;
      if (catF !== "ALL" && f.category !== catF) return false;
      if (q) {
        const hay = `${f.path} ${f.binary} ${f.category} ${f.bits} ${f.owner} ${f.package} ${f.reason}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sevBadge = (s) => {
      if (s === "critical") return '<span class="badge b-blocked">CRITICAL</span>';
      if (s === "high") return '<span class="badge b-orange">HIGH</span>';
      if (s === "medium") return '<span class="badge b-flagged">MEDIUM</span>';
      return '<span class="badge b-allowed">BASELINE</span>';
    };

    $("privescTbody").innerHTML = rows.map((f, idx) => `
      <tr class="${f.severity === "critical" ? "row-blocked" : (f.severity === "high" || f.severity === "medium" ? "row-flagged" : "")}">
        <td>${sevBadge(f.severity)}</td>
        <td><span class="badge b-lan">${esc(f.category)}</span></td>
        <td>${esc(f.bits)}</td>
        <td>${esc(f.owner)}</td>
        <td>${esc(f.mode)}</td>
        <td>${f.package ? `<span class="badge b-allowed">${esc(f.package)}</span>` : `<span class="badge b-muted">${esc(f.package_status)}</span>`}</td>
        <td title="${esc(f.path)}"><b>${esc(f.path)}</b></td>
        <td title="${esc(f.reason)}">${esc(f.reason)}</td>
        <td>
          <div class="action-row">
            <button class="btn btn-xs btn-cyan" data-pe-idx="${idx}">Details</button>
            ${f.sha256 ? `<button class="btn btn-xs btn-crimson" data-pe-vt="${esc(f.sha256)}">VT</button>` : ""}
          </div>
        </td>
      </tr>`).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:30px">No findings match the current filter.</td></tr>`;

    $("privescTbody").querySelectorAll("button[data-pe-idx]").forEach((b) => {
      b.addEventListener("click", () => {
        const item = rows[Number(b.dataset.peIdx)];
        if (item) openModal(`PrivEsc Audit Finding — ${item.path}`, `<pre style="white-space:pre-wrap;font-family:var(--font-mono);color:var(--text-secondary)">${esc(JSON.stringify(item, null, 2))}</pre>`);
      });
    });
    $("privescTbody").querySelectorAll("button[data-pe-vt]").forEach((b) => {
      b.addEventListener("click", () => runVirusTotal(b.dataset.peVt));
    });
  }

  $("peSearch").addEventListener("input", renderPrivescTable);
  $("peSev").addEventListener("change", renderPrivescTable);
  $("peCat").addEventListener("change", renderPrivescTable);
  $("btnRunPrivesc").addEventListener("click", () => loadPrivescTab(true));
  $("btnExportPrivesc").addEventListener("click", async () => {
    const res = await apiGet("/api/v1/privesc?signed=1");
    if (!res.ok) return toast(res.error || "Export failed", true);
    const ts = Date.now();
    const dl = (data, name) => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([data], { type: "application/json" }));
      a.download = name;
      a.click();
    };
    dl(res.data.report_json, `securepc-privesc-audit-${ts}.json`);
    dl(JSON.stringify(res.data.signature, null, 2), `securepc-privesc-audit-${ts}.mldsa87.sig.json`);
    toast(`Exported PrivEsc audit + ${res.data.signature.algorithm} detached signature!`);
  });

  // SELF-AWARE HARDENING, PERSISTENCE HUNTER & SYSTEM TWIN TAB
  async function loadHardeningTab(forceRefresh = false) {
    if (state.hardeningData && !forceRefresh) {
      renderHardeningView();
      return;
    }
    const prof = $("hProfile").value || "auto";
    $("hMeta").textContent = "Probing OS, hardware, LSM, workloads & running self-aware hardening audit…";
    $("hardenTbody").innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;padding:28px">Running cross-distro self-aware hardening &amp; persistence audit…</td></tr>`;
    const qs = `?profile=${encodeURIComponent(prof)}` + (forceRefresh ? "&refresh=1" : "");
    const res = await apiGet("/api/v1/hardening" + qs);
    if (!res.ok) {
      $("hMeta").textContent = res.error || "Hardening audit failed";
      $("hardenTbody").innerHTML = `<tr><td colspan="8" class="crimson" style="padding:20px">${esc(res.error || "Audit failed")}</td></tr>`;
      return;
    }
    state.hardeningData = res.data;
    renderHardeningView();
  }

  function renderHardeningView() {
    const d = state.hardeningData;
    if (!d) return;
    const c = d.counts || {};
    const t = d.platform_twin || {};
    const dr = d.drift || {};
    const hl = d.self_heal || {};
    const pqc = d.pqc_vault || {};

    $("hScoreNum").textContent = `${d.score ?? "--"}`;
    $("hScoreNum").className = "harden-score-num " + ((d.score >= 85) ? "emerald" : (d.score >= 65 ? "amber" : "crimson"));
    $("hScoreGrade").textContent = `Grade ${d.grade || "-"} · ${d.profile || "auto"}`;
    $("hPass").textContent = c.pass || 0;
    $("hWarn").textContent = c.warn || 0;
    $("hFail").textContent = c.fail || 0;
    $("hConflict").textContent = c.skipped_conflict || 0;
    $("hFixable").textContent = c.remediable || 0;
    $("hHealed").textContent = (hl.recent_heal_log || []).length || hl.healed_count || 0;

    const pqcBadge = $("hPqcTierBadge");
    pqcBadge.textContent = pqc.pqc_tier || "CNSA-2.0-FULL-DUAL";
    pqcBadge.className = "badge " + (pqc.cnsa_2_0_compliant ? "b-allowed" : "b-flagged");

    const drBadge = $("hDriftBadge");
    if ((dr.regressions || 0) > 0) {
      drBadge.textContent = `${dr.regressions} DRIFT REGRESSION(S)`;
      drBadge.className = "badge b-blocked";
    } else if ((dr.drift_count || 0) > 0) {
      drBadge.textContent = `${dr.drift_count} TOPOLOGY CHANGE(S)`;
      drBadge.className = "badge b-flagged";
    } else {
      drBadge.textContent = "TWIN SYNCED · 0 DRIFT";
      drBadge.className = "badge b-allowed";
    }

    const tags = (t.active_tags || []).map((tg) => `<span class="twin-tag">${esc(tg)}</span>`).join("");
    const guards = (t.guardrails || []).slice(0, 4).map((g) =>
      `<div class="guardrail-line"><b>${esc(g.control)}</b>: <span class="emerald">${esc(g.adaptation)}</span> — <span class="muted">${esc(g.reason)}</span></div>`
    ).join("");
    const osLine = `${(t.os || {}).pretty_name || "Linux"} · Kernel ${(t.kernel || {}).release || "?"} · ${(t.hardware || {}).arch || "?"} · Init: ${t.init_system || "?"} · Pkg: ${(t.package_manager || {}).manager || "?"}`;
    $("hTwinBox").innerHTML = `
      <div class="mono" style="font-size:11px;margin-bottom:5px">${esc(osLine)}</div>
      <div class="twin-tags">${tags || '<span class="muted">No specialized workload tags detected</span>'}</div>
      ${guards || '<div class="muted">No conflicting workloads detected — standard hardening applies cleanly.</div>'}
    `;
    $("hMeta").textContent = `Scanned ${c.total || 0} checks in ${d.duration_ms || 0}ms · FP ${(d.posture_fingerprint || "").slice(0, 10)}`;

    const q = ($("hSearch").value || "").toLowerCase();
    const stF = $("hStatusFilter").value;
    const domF = $("hDomainFilter").value;
    const rows = (d.checks || []).filter((chk) => {
      if (stF === "ACTIONABLE" && !["FAIL", "WARN", "SKIPPED_CONFLICT", "ERROR_RECOVERED"].includes(chk.status)) return false;
      if (stF !== "ALL" && stF !== "ACTIONABLE" && chk.status !== stF) return false;
      if (domF !== "ALL" && chk.domain !== domF) return false;
      if (q) {
        const hay = `${chk.id} ${chk.domain} ${chk.title} ${chk.sysctl_key || ""} ${chk.summary} ${chk.current} ${chk.recommended}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const stBadge = (s) => {
      if (s === "PASS") return '<span class="badge b-allowed">PASS</span>';
      if (s === "FAIL") return '<span class="badge b-blocked">FAIL</span>';
      if (s === "WARN") return '<span class="badge b-flagged">WARN</span>';
      if (s === "SKIPPED_CONFLICT") return '<span class="badge b-lan">GUARDED</span>';
      if (s === "SKIPPED_UNSUPPORTED") return '<span class="badge b-muted">UNSUPPORTED</span>';
      if (s === "ERROR_RECOVERED") return '<span class="badge b-orange">ISOLATED</span>';
      return '<span class="badge b-muted">INFO</span>';
    };
    const tierBadge = (tr) => {
      if (tr === "A") return '<span class="badge b-allowed">Tier A</span>';
      if (tr === "B") return '<span class="badge b-lan">Tier B</span>';
      return '<span class="badge b-muted">Tier C</span>';
    };

    $("hardenTbody").innerHTML = rows.map((chk) => `
      <tr class="${chk.status === "FAIL" ? "row-blocked" : (chk.status === "WARN" ? "row-flagged" : "")}">
        <td class="mono"><b>${esc(chk.id)}</b></td>
        <td>${tierBadge(chk.tier)}</td>
        <td>${stBadge(chk.status)}</td>
        <td class="cyan">${esc(chk.domain)}</td>
        <td><b>${esc(chk.title)}</b><div class="muted" style="font-size:11px;white-space:normal">${esc(chk.summary)}</div></td>
        <td class="mono">${esc(chk.current)}</td>
        <td class="mono emerald">${esc(chk.recommended)}</td>
        <td>
          ${chk.remediable ? `<button class="btn btn-sm btn-emerald" data-hfix="${esc(chk.id)}">Apply Fix</button>` : ""}
          <button class="btn btn-sm" data-hdet="${esc(chk.id)}">Details</button>
        </td>
      </tr>
    `).join("") || `<tr><td colspan="8" class="emerald" style="text-align:center;padding:24px">No checks match the selected filter — posture looks clean!</td></tr>`;

    $("hardenTbody").querySelectorAll("button[data-hfix]").forEach((b) => b.addEventListener("click", async () => {
      const cid = b.dataset.hfix;
      const prof = $("hProfile").value || "auto";
      if (!confirm(`Apply hardening remediation ${cid} via Polkit?\n\nSecurePC will seal a Dual-PQC rollback snapshot first, write an isolated 99-securepc drop-in, run a health self-test, and auto-rollback if anything fails.`)) return;
      const r = await apiAction("harden-apply", [cid, prof]);
      if (r.ok) loadHardeningTab(true);
    }));

    $("hardenTbody").querySelectorAll("button[data-hdet]").forEach((b) => b.addEventListener("click", () => {
      const chk = (d.checks || []).find((x) => x.id === b.dataset.hdet);
      if (!chk) return;
      const evHtml = (chk.evidence || []).length
        ? `<div class="mt-8"><b>Evidence (${chk.evidence.length}):</b><pre class="mono" style="white-space:pre-wrap;background:#070c14;padding:8px;border-radius:4px;border:1px solid var(--border);max-height:220px;overflow:auto">${esc(chk.evidence.join("\n"))}</pre></div>`
        : "";
      openModal(`Hardening Control — ${chk.id}: ${chk.title}`, `
        <table class="kv-table">
          <tr><td>Control ID / Tier</td><td><b>${esc(chk.id)}</b> · Tier ${esc(chk.tier)} (${chk.tier === "A" ? "Safe Auto-Remediate & Auto-Heal" : (chk.tier === "B" ? "Workload-Guarded Remediate" : "Audit & Advisory Only — Never Auto-Mutated")})</td></tr>
          <tr><td>Domain</td><td>${esc(chk.domain)}</td></tr>
          <tr><td>Status / Severity</td><td><b>${esc(chk.status)}</b> (${esc(chk.severity)})</td></tr>
          <tr><td>Current Value</td><td class="mono">${esc(chk.current)}</td></tr>
          <tr><td>Recommended</td><td class="mono emerald">${esc(chk.recommended)}</td></tr>
          <tr><td>Summary</td><td>${esc(chk.summary)}</td></tr>
          <tr><td>System Impact &amp; Safety</td><td class="cyan">${esc(chk.impact_note || "Zero impact.")}</td></tr>
        </table>
        ${evHtml}
      `);
    }));
  }

  $("btnHardenScan").addEventListener("click", () => loadHardeningTab(true));
  $("hProfile").addEventListener("change", () => loadHardeningTab(true));
  $("hSearch").addEventListener("input", renderHardeningView);
  $("hStatusFilter").addEventListener("change", renderHardeningView);
  $("hDomainFilter").addEventListener("change", renderHardeningView);

  $("btnHardenApplyTierA").addEventListener("click", async () => {
    const prof = $("hProfile").value || "auto";
    if (!confirm("Apply all safe Tier-A hardening remediations via Polkit?\n\n• Protected by Dual-Family PQC (ML-DSA-87 + SLH-DSA-SHA2-256f) rollback snapshot\n• Written to isolated /etc/sysctl.d/99-securepc-hardening.conf\n• Post-apply health check + automatic rollback on any error\n• Reversible anytime with 'Rollback Last' or 'sudo securepc harden rollback --last'")) return;
    const r = await apiAction("harden-apply", ["TIER_A_BUNDLE", prof]);
    if (r.ok) loadHardeningTab(true);
  });

  $("btnHardenHeal").addEventListener("click", async () => {
    const r = await apiAction("harden-heal", []);
    if (r.ok) loadHardeningTab(true);
  });

  $("btnHardenRollback").addEventListener("click", async () => {
    if (!confirm("Roll back the most recent hardening transaction from its verified Dual-PQC snapshot?")) return;
    const r = await apiAction("harden-rollback", ["last"]);
    if (r.ok) loadHardeningTab(true);
  });

  $("btnHardenBaseline").addEventListener("click", async () => {
    if (!confirm("Accept the current verified System Twin hardware/posture state as the new Dual-PQC signed baseline?")) return;
    const r = await apiAction("harden-baseline", []);
    if (r.ok) loadHardeningTab(true);
  });

  $("btnHardenExport").addEventListener("click", async () => {
    const prof = $("hProfile").value || "auto";
    const res = await apiGet(`/api/v1/hardening?profile=${encodeURIComponent(prof)}&signed=1`);
    if (!res.ok) return toast(res.error || "Signed export failed", true);
    const dl = (name, text, mime) => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: mime }));
      a.download = name;
      a.click();
    };
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    dl(`securepc-hardening-${stamp}.json`, res.data.report_json, "application/json");
    dl(`securepc-hardening-${stamp}.dual-pqc.sig.json`, JSON.stringify(res.data.signature, null, 2), "application/json");
    toast(`Exported Dual-PQC (${res.data.signature.pqc_tier}) signed hardening & System Twin report!`);
  });

  $("btnHardenHistory").addEventListener("click", () => {
    const d = state.hardeningData || {};
    const snaps = d.snapshots || [];
    const heals = (d.self_heal || {}).recent_heal_log || [];
    const drifts = (d.drift || {}).events || [];
    const hist = d.history || [];

    const txHtml = snaps.length
      ? snaps.map((s) => `<div class="list-item"><span class="mono"><b>${esc(s.tx_id)}</b> · ${esc(s.status)}</span><span class="muted">${esc((s.applied_keys || []).join(", "))}</span></div>`).join("")
      : `<div class="muted">No hardening transactions applied yet.</div>`;
    const healHtml = heals.length
      ? heals.map((h) => `<div class="list-item"><span class="emerald">${esc(h.component)}: ${esc(h.action)}</span><span class="mono muted">${esc(h.target || "")} @ ${esc((h.ts || "").slice(11, 19))}</span></div>`).join("")
      : `<div class="muted">No self-healing repairs needed — all managed configs &amp; PQC envelopes verified clean.</div>`;
    const driftHtml = drifts.length
      ? drifts.map((e) => `<div class="list-item"><span class="${e.regressed ? "crimson" : "cyan"}">${esc(e.summary)}</span><span class="muted">${esc(e.previous || "")} → ${esc(e.current || "")}</span></div>`).join("")
      : `<div class="emerald">System Twin matches signed baseline — zero drift detected.</div>`;
    const histHtml = hist.slice(0, 10).map((h) =>
      `<div class="list-item"><span>${esc((h.ts_iso || "").slice(0, 19))} · ${esc(h.profile)}</span><span class="emerald">Score ${h.score}/100 (${esc(h.grade)}) · Drift:${h.drift_count} · Healed:${h.healed_count}</span></div>`
    ).join("") || `<div class="muted">No encrypted SQLCipher posture snapshots recorded yet.</div>`;

    openModal("System Twin Drift, Self-Healing & Rollback History", `
      <div class="subcard-hdr"><span class="amber">SYSTEM TWIN DRIFT EVENTS</span></div>
      <div class="mt-6" style="display:flex;flex-direction:column;gap:4px">${driftHtml}</div>
      <div class="subcard-hdr mt-8"><span class="cyan">RECENT SELF-HEALING ACTIONS</span></div>
      <div class="mt-6" style="display:flex;flex-direction:column;gap:4px">${healHtml}</div>
      <div class="subcard-hdr mt-8"><span class="emerald">TRANSACTIONAL ROLLBACK SNAPSHOTS (DUAL-PQC SIGNED)</span></div>
      <div class="mt-6" style="display:flex;flex-direction:column;gap:4px">${txHtml}</div>
      <div class="subcard-hdr mt-8"><span class="muted">ENCRYPTED SQLCIPHER POSTURE HISTORY</span></div>
      <div class="mt-6" style="display:flex;flex-direction:column;gap:4px">${histHtml}</div>
    `);
  });

  // CLI HELP & COMMAND REFERENCE MODAL
  const CLI_HELP_GROUPS = [
    {
      group: "CONSOLE, TRAY & SYSTEM HEALTH",
      items: [
        ["securepc console", "Launch the offline 127.0.0.1 Forensic Web Console."],
        ["securepc tray", "Start the native GTK3 system tray shield out of window space."],
        ["securepc status", "Display SecurePC version, active firewall backend & live service status."],
        ["securepc doctor", "Run the 10-point firewall, NFQUEUE, PQC vault & permission health check."],
        ["securepc banner", "Preview the CROW Innovations CROW-emblem CLI & login traffic banner."],
        ["securepc version", "Print the installed SecurePC Semantic Version."],
      ],
    },
    {
      group: "SELF-AWARE HARDENING, SELF-HEALING & SYSTEM TWIN",
      items: [
        ["securepc harden scan", "Run the 43-check self-aware hardening & persistence audit (add --all for passing items)."],
        ["sudo securepc harden apply TIER_A_BUNDLE", "Transactionally apply all safe Tier-A kernel fixes with Dual-PQC rollback & health test."],
        ["sudo securepc harden apply <ID>", "Apply a specific Tier-A or workload-guarded Tier-B fix (e.g. NET-02)."],
        ["sudo securepc harden rollback --last", "Instantly revert the most recent hardening transaction (use --all to revert all)."],
        ["sudo securepc heal", "Run immediate self-healing verification & repair across PQC vault, drop-ins, Tier-A sysctls & firewall."],
        ["sudo securepc harden baseline", "Accept current verified System Twin state as the Dual-PQC signed drift baseline."],
        ["securepc twin", "Display live System Twin hardware, GPU/TPM, LSM, workload & safety guardrail report."],
      ],
    },
    {
      group: "DEEP PROCESS FORENSICS & PRIVESC / SUID AUDIT",
      items: [
        ["securepc forensics <PID>", "Inspect /proc ancestry, ELF SHA-256, package integrity, capabilities & sockets for a PID."],
        ["securepc privesc", "Audit SUID/SGID (GTFOBins), Linux capabilities, userspace-root executables & sudoers (add --all for baseline)."],
        ["securepc lookup <TARGET>", "Attribute network flows by domain, IP address, program name, or PID."],
        ["securepc cert <IP> [PORT] [SNI]", "Inspect Worldwide RIR GeoIP & live OpenSSL X.509 certificate chain for an IP."],
      ],
    },
    {
      group: "FIREWALL POLICY, TRAFFIC LOGS & TEMPORARY EXEMPTIONS",
      items: [
        ["securepc outbound [N]", "Show recent outbound Public Internet connections & summary table."],
        ["securepc lan [N]", "Show recent Private RFC1918 LAN & local container bridge connections."],
        ["securepc non-us [N]", "Show allowed Non-US traffic flags & unread login alert queue."],
        ["securepc blocked [N]", "Show blocked attempts (Public SSH, CN/RU/IR/ME GeoIP, DoH bypass, inbound drops)."],
        ["securepc connections [N]", "Show recent tracked network connections across all protocols."],
        ["sudo securepc block <IP_OR_DOMAIN>", "Permanently block an IP/CIDR in nftables or domain via NFQUEUE DPI."],
        ["sudo securepc allow <IP_OR_DOMAIN>", "Whitelist an IP/CIDR, IP:Port, or Domain (auto-resolves endpoints) & reload."],
        ["sudo securepc unallow <TARGET>", "Remove an IP/CIDR, Domain, or Temp exemption from the active Whitelist."],
        ["sudo securepc allow-temp <CIDR> [MIN]", "Add a kernel auto-expiring temporary allowlist (default 15 minutes)."],
        ["sudo securepc ignore <SCOPE> <PROC> <TARGET>", "Mute alert badges (PROC_TARGET, DOMAIN, IP) while keeping firewall & SQLCipher logs."],
        ["sudo securepc unignore <ID_OR_TARGET>", "Remove an alert suppression rule from /etc/securepc/ignore-rules.json."],
        ["sudo securepc ack", "Acknowledge & zero active alert badges (archived history remains viewable)."],
        ["sudo securepc log-policy <MB> <DAYS> <ROT> [GZIP] [JSONL]", "Configure SecurePC Software Log max size, retention, gzip & optional JSONL mirror (default 50MB / 90d)."],
        ["sudo securepc log-rotate-now", "Trigger immediate SecurePC software log rollover, gzip compression & SQLCipher WAL compaction."],
        ["sudo securepc reload", "Atomically rebuild and reload firewall rules, browser policies & daemon."],
      ],
    },
    {
      group: "POST-QUANTUM DATABASE & GITHUB UPDATES",
      items: [
        ["securepc db-verify", "Cryptographically verify the SQLCipher SHA-512 hash chain & ML-DSA-87 checkpoints."],
        ["sudo securepc db-rekey", "Rotate the 256-bit SQLCipher DEK & re-wrap with fresh Hybrid X448 + ML-KEM-1024."],
        ["securepc update --check", "Query GitHub (CROWInnovations/SecurePC) over TLS 1.2+ to compare Semantic Versions."],
        ["sudo securepc update", "Pull & install the latest SecurePC release directly from GitHub (preserves configs/PQC keys/logs)."],
        ["sudo securepc update-lists", "Refresh Worldwide RIR GeoIP & ASN CIDR tables from upstream feeds & hot-reload."],
        ["sudo securepc uninstall", "Cleanly uninstall SecurePC services, firewall tables, browser policies & hooks."],
      ],
    },
  ];

  function openCliHelpModal() {
    const renderRows = (q = "") => {
      const needle = (q || "").trim().toLowerCase();
      return CLI_HELP_GROUPS.map((grp) => {
        const matched = grp.items.filter(([cmd, desc]) => !needle || cmd.toLowerCase().includes(needle) || desc.toLowerCase().includes(needle));
        if (!matched.length) return "";
        return `<div class="help-section-hdr">${esc(grp.group)}</div>` + matched.map(([cmd, desc]) => `
          <div class="help-cmd-row">
            <code class="help-cmd-code">${esc(cmd)}</code>
            <span>${esc(desc)}</span>
            <button class="btn btn-sm" data-copy-cmd="${esc(cmd)}">Copy</button>
          </div>`).join("");
      }).join("") || `<div class="muted" style="padding:16px;text-align:center">No CLI commands match "${esc(q)}".</div>`;
    };

    openModal("SecurePC CLI Command Reference & Help", `
      <div class="action-row" style="margin-bottom:8px">
        <input type="text" id="cliHelpFilter" class="input-inline" style="flex:1" placeholder="Filter CLI commands (e.g. harden, heal, privesc, update, db-rekey, allow-temp)…" />
        <span class="muted mono" style="font-size:11px">Add <code>--json</code> to harden/heal/twin for machine output</span>
      </div>
      <div id="cliHelpList">${renderRows("")}</div>
    `, true);

    const bindCopy = () => {
      $("cliHelpList")?.querySelectorAll("button[data-copy-cmd]").forEach((btn) => {
        btn.addEventListener("click", () => {
          navigator.clipboard?.writeText(btn.dataset.copyCmd);
          toast(`Copied: ${btn.dataset.copyCmd}`);
        });
      });
    };
    bindCopy();
    $("cliHelpFilter")?.addEventListener("input", (e) => {
      $("cliHelpList").innerHTML = renderRows(e.target.value);
      bindCopy();
    });
  }

  $("btnCliHelpTop")?.addEventListener("click", openCliHelpModal);
  $("btnOpenCliHelp")?.addEventListener("click", openCliHelpModal);

  // ABOUT TAB, LIVE STORAGE/INSTALL TELEMETRY & GITHUB SEMVER UPDATER (SECUREPC_ABOUT_REDESIGN_PATCH_V6)
  let aboutCheckedOnce = false;

  function fmtStorageBytes(bytes) {
    const n = Number(bytes || 0);
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GiB";
    if (n >= 1048576) return (n / 1048576).toFixed(1) + " MiB";
    if (n >= 1024) return (n / 1024).toFixed(1) + " KiB";
    return n + " B";
  }

  function fmtUptimeShort(sec) {
    const s = Math.max(0, Number(sec || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h up`;
    if (h > 0) return `${h}h ${m}m up`;
    if (m > 0) return `${m}m up`;
    return `${Math.floor(s)}s up`;
  }

  function renderAboutSystemMeta(st) {
    if (!st) return;
    const v = "v" + (st.version || BOOT_UI_VERSION);
    if ($("aboutInstalledVer")) $("aboutInstalledVer").textContent = v;
    if ($("updLocalVer")) $("updLocalVer").textContent = v;

    const pqc = st.pqc_vault || {};
    if ($("aboutPqcBadge") && pqc.pqc_tier) {
      $("aboutPqcBadge").textContent = pqc.pqc_tier;
      $("aboutPqcBadge").className = "badge " + (pqc.cnsa_2_0_compliant ? "b-allowed" : "b-flagged");
    }

    const m = st.system_meta || {};
    const dbc = st.db_counts || {};
    if ($("abtDbSize")) {
      $("abtDbSize").textContent = m.db_total_bytes ? fmtStorageBytes(m.db_total_bytes) : "—";
      $("abtDbSize").title = m.db_path ? `${m.db_path} (DB: ${fmtStorageBytes(m.db_main_bytes)} · WAL: ${fmtStorageBytes(m.db_wal_bytes)})` : "";
    }
    if ($("abtDbSub")) {
      $("abtDbSub").textContent = `${Number(dbc.total_events || 0).toLocaleString()} records · ${dbc.checkpoints || 0} ckpts`;
    }
    if ($("abtLogSize")) {
      $("abtLogSize").textContent = m.log_total_bytes ? fmtStorageBytes(m.log_total_bytes) : "—";
    }
    if ($("abtLogSub")) {
      $("abtLogSub").textContent = `${m.log_files_count || 0} log files · ${m.backups_count || 0} snapshots`;
    }
    if ($("abtInstallDate")) {
      $("abtInstallDate").textContent = m.install_date_short || "—";
      $("abtInstallDate").title = m.install_datetime || "";
    }
    if ($("abtInstallSub")) {
      $("abtInstallSub").textContent = m.install_datetime || "/usr/local/lib/securepc";
    }
    if ($("abtUpdateDate")) {
      $("abtUpdateDate").textContent = m.last_update_date_short || "—";
      $("abtUpdateDate").title = `Core: ${m.core_update_datetime || "—"} · Latest Patch: ${m.last_update_datetime || "—"}`;
    }
    if ($("abtUpdateSub")) {
      $("abtUpdateSub").textContent = m.last_update_datetime || "—";
    }
    const osDisp = m.os_display || m.os_pretty || m.os_sysname || "Linux";
    const kRel = m.kernel_release || "";
    const archStr = m.arch ? ` (${m.arch})` : "";
    const actBe = String(st.backend || m.active_backend || "nftables").toLowerCase();
    if ($("aboutOsPill")) {
      $("aboutOsPill").textContent = kRel
        ? `${osDisp.toUpperCase()} · KERNEL ${kRel}${archStr}`
        : `${osDisp.toUpperCase()}${archStr}`;
      $("aboutOsPill").title = `Verified via /etc/os-release & uname: ${osDisp} · Kernel ${kRel}${archStr} · Host ${m.hostname || "localhost"}`;
    }
    if ($("aboutFwPill")) {
      $("aboutFwPill").textContent = actBe === "iptables"
        ? "KERNEL IPTABLES + IPSET + NFQUEUE"
        : (actBe === "solaris_ipf" ? "KERNEL PACKET FILTER (PF)" : "KERNEL NFTABLES + NFQUEUE");
    }
    if ($("abtHostUptime")) {
      $("abtHostUptime").textContent = osDisp;
      $("abtHostUptime").title = `${osDisp} · Kernel ${kRel}${archStr}`;
    }
    if ($("abtHostSub")) {
      const upTxt = m.daemon_uptime_sec ? fmtUptimeShort(m.daemon_uptime_sec) : "active";
      $("abtHostSub").textContent = `${m.hostname || "localhost"} · ${kRel || "kernel"}${archStr} · ${upTxt}`;
      $("abtHostSub").title = `${osDisp} · Kernel ${kRel}${archStr} · Backend ${actBe} · Daemon ${upTxt}`;
    }
    if ($("abtPolicySummary")) {
      const wlCnt = Number(st.whitelist_count || 0) + Number((st.temp_rules || []).length);
      const igCnt = Number(st.ignored_rules_count || 0);
      $("abtPolicySummary").textContent = `${wlCnt} Allow · ${igCnt} Muted`;
    }
    if ($("abtPolicySub")) {
      const fp = (pqc.signing_key_fingerprint || "").slice(0, 16);
      $("abtPolicySub").textContent = fp ? `Key ${fp}…` : `${pqc.sig_algorithm || "ML-DSA-87"} active`;
      $("abtPolicySub").title = pqc.signing_key_fingerprint ? `ML-DSA-87 Signing Key Fingerprint: ${pqc.signing_key_fingerprint}` : "";
    }
  }

  async function refreshAboutTelemetry(showToast = false) {
    const res = await apiGet("/api/v1/status");
    if (res && res.ok && res.data) {
      state.status = Object.assign({}, state.status || {}, res.data);
      renderAboutSystemMeta(state.status);
      if (showToast) toast("Refreshed live database, disk & installation telemetry.");
    }
  }

  // SecurePC Software Logs & Retention Policy Manager (inside #pane-settings)
  const softLogsState = {
    selectedFile: "securepc-app.log",
    selectedTitle: "Internal App & Daemon Events",
    streams: [],
    lines: [],
    policy: { max_size_mb: 50, retention_days: 90, max_rotations: 14, compress: true, write_jsonl: false },
  };

  function renderSoftLogLines() {
    const pre = $("abtLogViewerPre");
    if (!pre) return;
    const q = ($("abtLogFilter")?.value || "").trim().toLowerCase();
    const filtered = (softLogsState.lines || []).filter((ln) => !q || ln.toLowerCase().includes(q));
    if ($("abtLogViewerTitle")) $("abtLogViewerTitle").textContent = softLogsState.selectedFile;
    if ($("abtLogViewerSub")) $("abtLogViewerSub").textContent = `${softLogsState.selectedTitle} (${filtered.length} line${filtered.length === 1 ? "" : "s"})`;
    pre.textContent = filtered.length
      ? filtered.slice().reverse().join("\n")
      : (q ? `No lines in ${softLogsState.selectedFile} match "${q}".` : `No entries recorded yet in ${softLogsState.selectedFile}.`);
  }

  function renderSoftLogsInventory() {
    const pol = softLogsState.policy || {};
    const maxMb = Number(pol.max_size_mb || 50);
    const days = Number(pol.retention_days || 90);
    const rots = Number(pol.max_rotations || 14);
    const comp = pol.compress !== false;
    const jsonl = Boolean(pol.write_jsonl);

    if ($("abtLogPolBadge")) {
      $("abtLogPolBadge").textContent = `MAX ${maxMb} MB · ${days}-DAY ROLLOVER · ${rots} ARCHIVES`;
    }
    const ensureSelectOpt = (selId, val) => {
      const el = $(selId);
      if (!el) return;
      const sVal = String(val);
      if (!Array.from(el.options).some((o) => o.value === sVal)) {
        const opt = document.createElement("option");
        opt.value = sVal;
        opt.textContent = selId === "abtPolMaxMb" ? `${sVal} MB` : (selId === "abtPolDays" ? `${sVal} Days` : `${sVal} Archives`);
        el.appendChild(opt);
      }
      el.value = sVal;
    };
    ensureSelectOpt("abtPolMaxMb", maxMb);
    ensureSelectOpt("abtPolDays", days);
    ensureSelectOpt("abtPolRotations", rots);
    if ($("abtPolCompress")) $("abtPolCompress").checked = comp;
    if ($("abtPolJsonl")) $("abtPolJsonl").checked = jsonl;

    const listEl = $("abtSoftLogsList");
    if (!listEl) return;
    const capBytes = Math.max(1, maxMb * 1048576);
    listEl.innerHTML = (softLogsState.streams || []).map((s) => {
      const pct = Math.min(100, (Number(s.active_bytes || 0) / capBytes) * 100).toFixed(1);
      const barCol = Number(pct) >= 90 ? "var(--amber-bright)" : "var(--emerald)";
      const isAct = s.file === softLogsState.selectedFile;
      return `
        <div class="abt-log-row${isAct ? " active" : ""}" data-lfile="${esc(s.file)}" data-ltitle="${esc(s.title)}">
          <div class="abt-log-rtop">
            <span><b>${esc(s.title)}</b> <span class="muted mono" style="font-size:10px">${esc(s.file)}</span></span>
            <span class="mono emerald">${esc(fmtStorageBytes(s.active_bytes || 0))}</span>
          </div>
          <div class="abt-log-rbar"><div class="abt-log-rfill" style="width:${pct}%;background:${barCol}"></div></div>
          <div class="abt-log-rsub mono">
            <span>${s.rotated_count || 0} archive(s) (${esc(fmtStorageBytes(s.rotated_bytes || 0))})</span>
            <span>Updated ${esc(s.last_modified || "—")}</span>
          </div>
        </div>`;
    }).join("");

    listEl.querySelectorAll(".abt-log-row[data-lfile]").forEach((row) => {
      row.addEventListener("click", async () => {
        softLogsState.selectedFile = row.dataset.lfile;
        softLogsState.selectedTitle = row.dataset.ltitle || row.dataset.lfile;
        renderSoftLogsInventory();
        const res = await apiGet(`/api/v1/twin?app_logs_op=tail&file=${encodeURIComponent(softLogsState.selectedFile)}`);
        if (res && res.ok && res.data) {
          softLogsState.lines = res.data.lines || [];
          renderSoftLogLines();
        }
      });
    });
  }

  async function loadAboutSoftwareLogs() {
    const res = await apiGet(`/api/v1/twin?app_logs_op=inventory&file=${encodeURIComponent(softLogsState.selectedFile)}`);
    if (!res || !res.ok || !res.data) return;
    softLogsState.policy = res.data.policy || softLogsState.policy;
    softLogsState.streams = res.data.streams || [];
    softLogsState.lines = res.data.tail_lines || [];
    const curStream = softLogsState.streams.find((x) => x.file === softLogsState.selectedFile);
    if (curStream) softLogsState.selectedTitle = curStream.title;
    renderSoftLogsInventory();
    renderSoftLogLines();
  }

  $("abtLogFilter")?.addEventListener("input", renderSoftLogLines);
  $("btnRefreshSoftLogs")?.addEventListener("click", () => loadAboutSoftwareLogs());
  $("btnSaveLogPolicy")?.addEventListener("click", async () => {
    const maxMb = $("abtPolMaxMb")?.value || "50";
    const days = $("abtPolDays")?.value || "90";
    const rots = $("abtPolRotations")?.value || "14";
    const comp = $("abtPolCompress")?.checked ? "1" : "0";
    const jsonl = $("abtPolJsonl")?.checked ? "1" : "0";
    const r = await apiAction("allow", ["--log-policy", maxMb, days, rots, comp, jsonl]);
    if (r.ok) {
      await loadAboutSoftwareLogs();
      await refreshAboutTelemetry(false);
    }
  });
  $("btnRotateLogsNow")?.addEventListener("click", async () => {
    const r = await apiAction("allow", ["--log-rotate-now"]);
    if (r.ok) {
      await loadAboutSoftwareLogs();
      await refreshAboutTelemetry(false);
    }
  });

  function loadSettingsTab() {
    loadAboutSoftwareLogs();
  }

  function loadAboutTab() {
    renderAboutSystemMeta(state.status || {});
    refreshAboutTelemetry(false);
    if (!aboutCheckedOnce) {
      aboutCheckedOnce = true;
      checkGithubUpdates(true);
    }
  }
  $("btnRefreshAboutMeta")?.addEventListener("click", () => {
    refreshAboutTelemetry(true);
  });

  async function checkGithubUpdates(silent = false) {
    $("updStatusBadge").textContent = "PULLING GITHUB…";
    $("updStatusBadge").className = "badge b-lan";
    $("updComparison").innerHTML = `<span class="cyan">Querying <b>https://github.com/CROWInnovations/SecurePC</b> over verified TLS 1.2+…</span>`;
    $("btnInstallUpdate").disabled = true;
    if (!silent) toast("Checking GitHub (CROWInnovations/SecurePC) for newer Semantic Version…");
    const res = await apiGet("/api/v1/update_check");
    if (!res.ok || !res.data) {
      $("updStatusBadge").textContent = "CHECK FAILED";
      $("updStatusBadge").className = "badge b-blocked";
      $("updComparison").innerHTML = `<span class="crimson">${esc(res.error || "Unable to reach GitHub")}</span>`;
      if (!silent) toast(res.error || "GitHub version check failed.", true);
      return;
    }
    const d = res.data;
    $("aboutInstalledVer").textContent = "v" + d.local_version;
    $("updLocalVer").textContent = "v" + d.local_version;
    $("updRemoteVer").textContent = "v" + d.remote_version;
    $("updSource").textContent = `(${d.source})`;
    $("updCheckedAt").textContent = d.checked_at || "";

    if (d.relation === "update_available") {
      $("updStatusBadge").textContent = `UPDATE AVAILABLE (v${d.remote_version})`;
      $("updStatusBadge").className = "badge b-flagged";
      $("updComparison").innerHTML = `<span class="amber">Newer release found on GitHub: <b>v${esc(d.local_version)} → v${esc(d.remote_version)}</b>. Click Pull &amp; Install to upgrade.</span>`;
      $("btnInstallUpdate").disabled = false;
      if (!silent) toast(`Update available on GitHub: v${d.local_version} → v${d.remote_version}!`);
    } else if (d.relation === "ahead_of_github") {
      $("updStatusBadge").textContent = "LOCAL AHEAD";
      $("updStatusBadge").className = "badge b-lan";
      $("updComparison").innerHTML = `<span class="cyan">Installed version (<b>v${esc(d.local_version)}</b>) is ahead of GitHub (<b>v${esc(d.remote_version)}</b>).</span>`;
      $("btnInstallUpdate").disabled = true;
      if (!silent) toast(`Local v${d.local_version} is ahead of GitHub v${d.remote_version}.`);
    } else {
      $("updStatusBadge").textContent = "UP TO DATE";
      $("updStatusBadge").className = "badge b-allowed";
      $("updComparison").innerHTML = `<span class="emerald">Up to date with GitHub (<b>CROWInnovations/SecurePC v${esc(d.local_version)}</b>).</span>`;
      $("btnInstallUpdate").disabled = true;
      if (!silent) toast(`SecurePC v${d.local_version} matches latest GitHub release.`);
    }
  }

  async function pullUpdateFromGithub(force = false) { // SECUREPC_UPDATER_IPC_PATCH_V12
    const label = force ? "Pull & reinstall SecurePC directly from https://github.com/CROWInnovations/SecurePC via Polkit?" : "Pull & install the newer SecurePC release from https://github.com/CROWInnovations/SecurePC via Polkit? Existing /etc/securepc configs, PQC keys, and logs are preserved.";
    if (!confirm(label)) return;
    const targetVer = ($("updRemoteVer")?.textContent || "").replace(/^v/i, "").trim();
    const startVer = String((state.status && state.status.version) || BOOT_UI_VERSION);
    let startConsolePid = 0;
    try {
      const ping0 = await fetch(`/api/v1/console_ping?_=${Date.now()}`, { credentials: "same-origin", cache: "no-store" });
      if (ping0.ok) {
        const pj0 = await ping0.json();
        startConsolePid = Number(pj0.console_pid || 0);
      }
    } catch (_) {}

    updateInProgress = true;
    $("updStatusBadge").textContent = "PULLING FROM GITHUB…";
    $("updStatusBadge").className = "badge b-flagged";
    $("updComparison").innerHTML = `<span class="amber">Downloading &amp; installing latest release from <b>github.com/CROWInnovations/SecurePC</b>…</span>`;
    $("btnInstallUpdate").disabled = true;
    $("btnForceUpdate").disabled = true;

    try {
      const res = await apiAction(force ? "update-force" : "update", []);
      if (reloadScheduled) return;
      if (res.ok || res.network_restart) {
        $("updStatusBadge").textContent = "FINALIZING & RELOADING…";
        $("updStatusBadge").className = "badge b-allowed";
        $("updComparison").innerHTML = `<span class="emerald">Install finished — waiting for Console &amp; IPC hot-swap and reloading…</span>`;
        let finalVer = targetVer || startVer;
        let swapped = false;
        const deadline = Date.now() + 12000;
        // Wait past the 2.5s post-install detached console hot-swap until the NEW console PID & IPC socket are both ready
        await new Promise((r) => setTimeout(r, 2700));
        while (Date.now() < deadline) {
          try {
            const pRes = await fetch(`/api/v1/console_ping?_=${Date.now()}`, { credentials: "same-origin", cache: "no-store" });
            const sRes = await fetch(`/api/v1/status?_=${Date.now()}`, { credentials: "same-origin", cache: "no-store" });
            if (sRes.ok) {
              const sj = await sRes.json();
              const pj = pRes.ok ? await pRes.json() : {};
              const newPid = Number(pj.console_pid || 0);
              if (sj && sj.ok && sj.data && sj.data.version) {
                finalVer = String(sj.data.version);
                if (!startConsolePid || !newPid || newPid !== startConsolePid) {
                  swapped = true;
                  break;
                }
              }
            }
          } catch (_) {}
          await new Promise((r) => setTimeout(r, 450));
        }
        if (!swapped) {
          await new Promise((r) => setTimeout(r, 800));
        }
        updateInProgress = false;
        triggerConsoleAutoReload(finalVer);
      } else {
        updateInProgress = false;
        await checkGithubUpdates(true);
      }
    } finally {
      updateInProgress = false;
      $("btnForceUpdate").disabled = false;
    }
  }

  $("btnCheckUpdates").addEventListener("click", () => checkGithubUpdates(false));
  $("btnHeroUpdate")?.addEventListener("click", async () => {
    await checkGithubUpdates(false);
    if (!$("btnInstallUpdate").disabled) {
      pullUpdateFromGithub(false);
    }
  });
  $("btnInstallUpdate").addEventListener("click", () => pullUpdateFromGithub(false));
  $("btnForceUpdate").addEventListener("click", () => pullUpdateFromGithub(true));

  // =========================================================================
  // WHITELIST TAB MANAGER (ADD / FILTER / REMOVE IPs, DOMAINS & TEMP RULES)
  // =========================================================================
  state.whitelistRaw = [];

  function renderWhitelistTable() {
    const tf = $("wlTypeFilter") ? $("wlTypeFilter").value : "ALL";
    const q = ($("wlSearch")?.value || "").trim().toLowerCase();

    const rows = (state.whitelistRaw || []).filter((item) => {
      if (tf !== "ALL" && item.kind !== tf) return false;
      if (q) {
        const hay = `${item.kind} ${item.target} ${item.scope} ${item.added} ${item.note}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if ($("tabWlCount")) $("tabWlCount").textContent = (state.whitelistRaw || []).length;
    if ($("whitelistMeta")) $("whitelistMeta").textContent = `${rows.length} shown (${(state.whitelistRaw || []).length} total whitelisted)`;

    $("whitelistTbody").innerHTML = rows.map((item) => {
      const typeBadge = item.kind === "DOMAIN"
        ? `<span class="badge b-allowed">DOMAIN</span>`
        : (item.kind === "TEMP" ? `<span class="badge b-orange">TEMP 15M</span>` : `<span class="badge b-lan">IP / CIDR</span>`);
      return `
        <tr>
          <td>${typeBadge}</td>
          <td><b class="emerald">${esc(item.target)}</b></td>
          <td>${esc(item.scope)}</td>
          <td>${esc(item.added)}</td>
          <td title="${esc(item.note)}">${esc(item.note || "—")}</td>
          <td>
            <div class="action-row">
              <button class="btn btn-xs btn-cyan" data-wl-copy="${esc(item.target)}">Copy</button>
              <button class="btn btn-xs btn-crimson" data-act="unallow" data-kind="${esc(item.kind)}" data-target="${esc(item.target)}">Remove</button>
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="6" class="muted" style="text-align:center;padding:34px">No whitelist entries match the current filter. Add an IP, IP:Port, CIDR, or Domain above.</td></tr>`;

    $("whitelistTbody").querySelectorAll("button[data-wl-copy]").forEach((b) => {
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        navigator.clipboard?.writeText(b.dataset.wlCopy || "");
        toast(`Copied '${b.dataset.wlCopy}' to clipboard.`);
      });
    });
  }

  async function loadWhitelistView() {
    const res = await apiGet("/api/v1/policy");
    if (!res.ok) return;
    const d = res.data || {};
    const combined = [];

    if (Array.isArray(d.whitelist_entries) && d.whitelist_entries.length) {
      for (const e of d.whitelist_entries) {
        const portLbl = e.port ? `Port ${e.port} · ` : "";
        const scope = e.kind === "DOMAIN"
          ? `${portLbl}Exact + *.${e.target} (NFQUEUE DNS/SNI/HTTP & Non-US Bypass)`
          : `${portLbl}Kernel nftables @custom_allow + DPI Bypass`;
        combined.push({
          kind: e.kind,
          target: e.target,
          scope,
          added: e.added || "Configured",
          note: e.note || "",
        });
      }
    } else {
      for (const dom of (d.allowlist_domains || [])) {
        combined.push({ kind: "DOMAIN", target: dom, scope: `Exact + *.${dom} (DNS/SNI/HTTP Bypass)`, added: "Configured", note: "" });
      }
      for (const ip of (d.allowlist_ips || [])) {
        combined.push({ kind: "IP", target: ip, scope: "Kernel nftables @custom_allow + DPI Bypass", added: "Configured", note: "" });
      }
    }

    for (const tr of (d.temp_rules || [])) {
      const rem = Math.max(0, Math.round((Number(tr.expires_epoch || 0) - Date.now() / 1000) / 60));
      combined.push({
        kind: "TEMP",
        target: tr.target,
        scope: `Kernel @temp_allow (${rem}m remaining)`,
        added: tr.created_epoch ? new Date(tr.created_epoch * 1000).toISOString().replace("T", " ").slice(0, 19) : "Active",
        note: tr.reason || "Temporary 15m bypass",
      });
    }

    state.whitelistRaw = combined;
    renderWhitelistTable();
  }

  async function submitWhitelistAdd() {
    const target = ($("wlTargetInput")?.value || "").trim();
    const note = ($("wlNoteInput")?.value || "").trim();
    if (!target) return toast("Enter an IP, IP:Port, CIDR, or Domain to whitelist.", true);
    const args = note ? [target, note] : [target];
    const r = await apiAction("allow", args);
    if (r.ok) {
      $("wlTargetInput").value = "";
      $("wlNoteInput").value = "";
      const st = await apiGet("/api/v1/status");
      if (st.ok) renderStatus(st.data);
      await loadWhitelistView();
    }
  }

  $("btnWlAdd")?.addEventListener("click", submitWhitelistAdd);
  $("wlTargetInput")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submitWhitelistAdd();
  });
  $("wlTypeFilter")?.addEventListener("change", renderWhitelistTable);
  $("wlSearch")?.addEventListener("input", renderWhitelistTable);
  $("btnRefreshWhitelist")?.addEventListener("click", loadWhitelistView);

  // =========================================================================
  // UNIVERSAL SORTABLE & DRAG/ARROW-MOVABLE COLUMNS (REBOOT-PERSISTENT)
  // Persists to BOTH localStorage AND /var/lib/securepc/ui_prefs/ on disk
  // =========================================================================
  const LS_PREFS_KEY = "spc_ui_table_layout_v3";
  const tablePrefs = { columns: {}, sorts: {}, liveSort: {} };
  const tableRegistry = new Map(); // tableKey -> { table, theadTr, tbody, colCount, applying }
  let dragSrcInfo = null;
  let suppressSortClickUntil = 0;

  function loadLocalPrefs() {
    try {
      const raw = localStorage.getItem(LS_PREFS_KEY);
      if (!raw) return;
      const p = JSON.parse(raw);
      if (p && typeof p === "object") {
        if (p.columns && typeof p.columns === "object") Object.assign(tablePrefs.columns, p.columns);
        if (p.sorts && typeof p.sorts === "object") Object.assign(tablePrefs.sorts, p.sorts);
        if (p.liveSort && typeof p.liveSort === "object") Object.assign(tablePrefs.liveSort, p.liveSort);
      }
    } catch (_) {}
  }

  let saveTimer = null;
  function persistTablePrefs() {
    tablePrefs.liveSort = { sortKey: state.sortKey, sortDir: state.sortDir };
    const serialized = JSON.stringify(tablePrefs);
    try {
      localStorage.setItem(LS_PREFS_KEY, serialized);
    } catch (_) {}
    clearTimeout(saveTimer);
    saveTimer = setTimeout(async () => {
      try {
        await apiIpcOp("system_twin", { ui_prefs_op: "set", payload: serialized });
      } catch (_) {}
    }, 180);
  }

  async function syncServerTablePrefs() {
    try {
      const res = await apiGet("/api/v1/twin?ui_prefs_op=get");
      if (res && res.ok && res.data) {
        const d = res.data;
        const hasServerData =
          (d.columns && Object.keys(d.columns).length > 0) ||
          (d.sorts && Object.keys(d.sorts).length > 0) ||
          (d.liveSort && d.liveSort.sortKey);
        if (hasServerData) {
          tablePrefs.columns = Object.assign({}, tablePrefs.columns, d.columns || {});
          tablePrefs.sorts = Object.assign({}, tablePrefs.sorts, d.sorts || {});
          if (d.liveSort && d.liveSort.sortKey) {
            tablePrefs.liveSort = d.liveSort;
            state.sortKey = d.liveSort.sortKey;
            state.sortDir = Number(d.liveSort.sortDir) === 1 ? 1 : -1;
          }
          try {
            localStorage.setItem(LS_PREFS_KEY, JSON.stringify(tablePrefs));
          } catch (_) {}
          applyAllSavedTableLayouts();
        } else if (Object.keys(tablePrefs.columns).length > 0 || Object.keys(tablePrefs.sorts).length > 0) {
          // Seed server disk from existing localStorage if server had none yet
          persistTablePrefs();
        }
      }
    } catch (_) {}
  }

  function parseSortableValue(rawText) {
    const s = String(rawText || "").trim();
    if (!s || s === "—") return { kind: 3, v: "" };
    // IPv4(:port)
    const mIp = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:[:/](\d+))?/);
    if (mIp) {
      const n =
        ((Number(mIp[1]) & 255) * 16777216 +
          (Number(mIp[2]) & 255) * 65536 +
          (Number(mIp[3]) & 255) * 256 +
          (Number(mIp[4]) & 255)) *
          100000 +
        Number(mIp[5] || 0);
      return { kind: 0, v: n };
    }
    // Pure or prefixed number (#123, 45.2 KB/s, 1024)
    const mNum = s.match(/^[#×]?(-?\d+(?:\.\d+)?)\s*(B\/s|KB\/s|MB\/s)?$/i);
    if (mNum) {
      let val = Number(mNum[1]);
      const unit = (mNum[2] || "").toUpperCase();
      if (unit === "KB/S") val *= 1024;
      else if (unit === "MB/S") val *= 1048576;
      return { kind: 1, v: val };
    }
    return { kind: 2, v: s.toLowerCase() };
  }

  function compareCells(aTxt, bTxt, dir) {
    const pa = parseSortableValue(aTxt);
    const pb = parseSortableValue(bTxt);
    if (pa.kind === pb.kind) {
      if (pa.kind <= 1) return (pa.v - pb.v) * dir;
      return pa.v.localeCompare(pb.v, undefined, { numeric: true, sensitivity: "base" }) * dir;
    }
    return String(aTxt || "").localeCompare(String(bTxt || ""), undefined, { numeric: true, sensitivity: "base" }) * dir;
  }

  function validOrder(order, n) {
    if (!Array.isArray(order) || order.length !== n) return null;
    const seen = new Set();
    for (const x of order) {
      const ix = Number(x);
      if (!Number.isInteger(ix) || ix < 0 || ix >= n || seen.has(ix)) return null;
      seen.add(ix);
    }
    return order.map(Number);
  }

  function getCurrentHeaderOrder(reg) {
    return Array.from(reg.theadTr.children).map((th) => Number(th.dataset.origCol));
  }

  function updateHeaderIndicators(tableKey) {
    const reg = tableRegistry.get(tableKey);
    if (!reg) return;
    const isLive = reg.table.id === "liveTable";
    const sortCfg = tablePrefs.sorts[tableKey];
    Array.from(reg.theadTr.children).forEach((th) => {
      const ind = th.querySelector(".spc-sort-ind");
      if (!ind) return;
      if (isLive) {
        const sk = th.dataset.sort;
        ind.textContent = sk && sk === state.sortKey ? (state.sortDir === 1 ? "▲" : "▼") : "";
      } else {
        const oc = Number(th.dataset.origCol);
        ind.textContent = sortCfg && Number(sortCfg.col) === oc ? (Number(sortCfg.dir) === 1 ? "▲" : "▼") : "";
      }
    });
  }

  function applyOrderAndSortToTbody(tableKey) {
    const reg = tableRegistry.get(tableKey);
    if (!reg || reg.applying) return;
    reg.applying = true;
    try {
      const order = validOrder(tablePrefs.columns[tableKey], reg.colCount) || Array.from({ length: reg.colCount }, (_, i) => i);
      const rows = Array.from(reg.tbody.querySelectorAll(":scope > tr"));
      const dataRows = [];

      for (const tr of rows) {
        const tds = Array.from(tr.children);
        if (tds.length !== reg.colCount) continue; // skip colspan empty-state row
        if (tds[0].dataset.origCol === undefined) {
          tds.forEach((td, i) => {
            td.dataset.origCol = String(i);
          });
        }
        const byOrig = new Map();
        tds.forEach((td) => byOrig.set(Number(td.dataset.origCol), td));
        let needsMove = false;
        for (let i = 0; i < order.length; i++) {
          if (tds[i] !== byOrig.get(order[i])) {
            needsMove = true;
            break;
          }
        }
        if (needsMove) {
          for (const origIdx of order) {
            const cell = byOrig.get(origIdx);
            if (cell) tr.appendChild(cell);
          }
        }
        dataRows.push({ tr, byOrig });
      }

      // Apply saved sort for non-liveTable tables (liveTable sorts state.liveEvents natively)
      if (reg.table.id !== "liveTable") {
        const sortCfg = tablePrefs.sorts[tableKey];
        if (sortCfg && Number.isInteger(Number(sortCfg.col)) && dataRows.length > 1) {
          const targetOrigCol = Number(sortCfg.col);
          const dir = Number(sortCfg.dir) === 1 ? 1 : -1;
          dataRows.sort((ra, rb) => {
            const ca = ra.byOrig.get(targetOrigCol);
            const cb = rb.byOrig.get(targetOrigCol);
            const ta = ca ? ca.textContent : "";
            const tb = cb ? cb.textContent : "";
            return compareCells(ta, tb, dir);
          });
          for (const item of dataRows) {
            reg.tbody.appendChild(item.tr);
          }
        }
      }
    } finally {
      reg.applying = false;
    }
  }

  function applyHeaderOrder(tableKey, newOrder, save = false) {
    const reg = tableRegistry.get(tableKey);
    if (!reg) return;
    const ord = validOrder(newOrder, reg.colCount);
    if (!ord) return;
    tablePrefs.columns[tableKey] = ord;

    const byOrigTh = new Map();
    Array.from(reg.theadTr.children).forEach((th) => byOrigTh.set(Number(th.dataset.origCol), th));
    for (const origIdx of ord) {
      const th = byOrigTh.get(origIdx);
      if (th) reg.theadTr.appendChild(th);
    }
    applyOrderAndSortToTbody(tableKey);
    updateHeaderIndicators(tableKey);
    if (save) persistTablePrefs();
  }

  function moveColumnByDelta(tableKey, origCol, delta) {
    const reg = tableRegistry.get(tableKey);
    if (!reg) return;
    const cur = getCurrentHeaderOrder(reg);
    const pos = cur.indexOf(origCol);
    const targetPos = pos + delta;
    if (pos < 0 || targetPos < 0 || targetPos >= cur.length) return;
    cur.splice(pos, 1);
    cur.splice(targetPos, 0, origCol);
    applyHeaderOrder(tableKey, cur, true);
  }

  function applyAllSavedTableLayouts() {
    for (const [tableKey, reg] of tableRegistry.entries()) {
      const ord = validOrder(tablePrefs.columns[tableKey], reg.colCount);
      if (ord) {
        applyHeaderOrder(tableKey, ord, false);
      } else {
        applyOrderAndSortToTbody(tableKey);
        updateHeaderIndicators(tableKey);
      }
    }
    if (tablePrefs.liveSort && tablePrefs.liveSort.sortKey) {
      renderLiveTable();
    }
  }

  function initSortableMovableTables() {
    loadLocalPrefs();
    if (tablePrefs.liveSort && tablePrefs.liveSort.sortKey) {
      state.sortKey = tablePrefs.liveSort.sortKey;
      state.sortDir = Number(tablePrefs.liveSort.sortDir) === 1 ? 1 : -1;
    }

    document.querySelectorAll("table.data-table").forEach((table, tIdx) => {
      const theadTr = table.querySelector("thead tr");
      const tbody = table.querySelector("tbody");
      if (!theadTr || !tbody) return;
      const ths = Array.from(theadTr.children);
      if (ths.length < 2) return;

      const tableKey = table.id || tbody.id || `table_${tIdx}`;
      const reg = { table, theadTr, tbody, colCount: ths.length, applying: false };
      tableRegistry.set(tableKey, reg);

      ths.forEach((th, origIdx) => {
        th.dataset.origCol = String(origIdx);
        th.classList.add("spc-col-th");
        th.setAttribute("draggable", "true");
        const labelHtml = th.innerHTML.trim();
        th.innerHTML =
          `<span class="spc-th-wrap">` +
          `<span class="spc-th-left"><span class="spc-col-grip" title="Drag column header to reorder">⠿</span>` +
          `<span class="spc-th-lbl">${labelHtml}</span><span class="spc-sort-ind"></span></span>` +
          `<span class="spc-col-moves">` +
          `<button type="button" class="spc-col-mv-btn" data-mv="-1" title="Move column left">◀</button>` +
          `<button type="button" class="spc-col-mv-btn" data-mv="1" title="Move column right">▶</button>` +
          `</span></span>`;

        th.querySelectorAll("button.spc-col-mv-btn").forEach((mvBtn) => {
          mvBtn.addEventListener("click", (e) => {
            e.preventDefault();
            e.stopPropagation();
            suppressSortClickUntil = Date.now() + 250;
            moveColumnByDelta(tableKey, origIdx, Number(mvBtn.dataset.mv));
          });
        });

        // Click-to-sort handler
        th.addEventListener("click", (e) => {
          if (Date.now() < suppressSortClickUntil) {
            e.stopImmediatePropagation();
            return;
          }
          if (e.target.closest(".spc-col-mv-btn")) return;

          if (table.id === "liveTable") {
            // liveTable's native handler updates state.sortKey/state.sortDir; persist & refresh indicator right after
            setTimeout(() => {
              updateHeaderIndicators(tableKey);
              persistTablePrefs();
            }, 0);
            return;
          }

          const cur = tablePrefs.sorts[tableKey];
          const nextDir = cur && Number(cur.col) === origIdx ? -Number(cur.dir || -1) : 1;
          tablePrefs.sorts[tableKey] = { col: origIdx, dir: nextDir };
          applyOrderAndSortToTbody(tableKey);
          updateHeaderIndicators(tableKey);
          persistTablePrefs();
        }, true);

        // Drag & drop reorder handlers
        th.addEventListener("dragstart", (e) => {
          dragSrcInfo = { tableKey, origCol: origIdx };
          th.classList.add("spc-col-dragging");
          if (e.dataTransfer) {
            e.dataTransfer.effectAllowed = "move";
            try {
              e.dataTransfer.setData("text/plain", `${tableKey}:${origIdx}`);
            } catch (_) {}
          }
        });

        th.addEventListener("dragover", (e) => {
          if (!dragSrcInfo || dragSrcInfo.tableKey !== tableKey || dragSrcInfo.origCol === origIdx) return;
          e.preventDefault();
          if (e.dataTransfer) e.dataTransfer.dropEffect = "move";
          th.classList.add("spc-col-drop-target");
        });

        th.addEventListener("dragleave", () => {
          th.classList.remove("spc-col-drop-target");
        });

        th.addEventListener("drop", (e) => {
          e.preventDefault();
          th.classList.remove("spc-col-drop-target");
          if (!dragSrcInfo || dragSrcInfo.tableKey !== tableKey || dragSrcInfo.origCol === origIdx) return;
          suppressSortClickUntil = Date.now() + 300;
          const cur = getCurrentHeaderOrder(reg);
          const fromPos = cur.indexOf(dragSrcInfo.origCol);
          const toPos = cur.indexOf(origIdx);
          if (fromPos >= 0 && toPos >= 0 && fromPos !== toPos) {
            cur.splice(fromPos, 1);
            cur.splice(toPos, 0, dragSrcInfo.origCol);
            applyHeaderOrder(tableKey, cur, true);
            toast("Column order updated and saved (persists across reboots).");
          }
        });

        th.addEventListener("dragend", () => {
          suppressSortClickUntil = Date.now() + 250;
          dragSrcInfo = null;
          reg.theadTr.querySelectorAll("th").forEach((h) => {
            h.classList.remove("spc-col-dragging", "spc-col-drop-target");
          });
        });
      });

      // Observe dynamic tbody re-renders so moved columns & active sorts always stay aligned
      const obs = new MutationObserver(() => {
        if (!reg.applying) applyOrderAndSortToTbody(tableKey);
      });
      obs.observe(tbody, { childList: true });
    });

    applyAllSavedTableLayouts();
    syncServerTablePrefs();
  }

  $("btnResetTableCols")?.addEventListener("click", () => {
    const activePane = document.querySelector(".tab-pane.active");
    const tbl = activePane ? activePane.querySelector("table.data-table") : null;
    if (!tbl) return toast("No data table on the active tab.", true);
    const tbody = tbl.querySelector("tbody");
    const tableKey = tbl.id || (tbody && tbody.id) || "";
    const reg = tableRegistry.get(tableKey);
    if (!reg) return;
    const defOrder = Array.from({ length: reg.colCount }, (_, i) => i);
    delete tablePrefs.columns[tableKey];
    delete tablePrefs.sorts[tableKey];
    if (tbl.id === "liveTable") {
      state.sortKey = "ts_epoch";
      state.sortDir = -1;
    }
    const byOrigTh = new Map();
    Array.from(reg.theadTr.children).forEach((th) => byOrigTh.set(Number(th.dataset.origCol), th));
    for (const i of defOrder) {
      const th = byOrigTh.get(i);
      if (th) reg.theadTr.appendChild(th);
    }
    applyOrderAndSortToTbody(tableKey);
    updateHeaderIndicators(tableKey);
    persistTablePrefs();
    if (state.activeTab === "whitelist") renderWhitelistTable();
    else if (state.activeTab === "access") renderAccessTablesOnly();
    else if (state.activeTab === "ignored") renderIgnoredTabTables();
    else if (state.activeTab === "blocked") renderBlockedTable();
    else if (state.activeTab === "live") renderLiveTable();
    toast("Reset columns and sort order on active table.");
  });

  // =========================================================================
  // IGNORED TRAFFIC TAB & 1-CLICK MUTE MODAL (ENFORCED + SQLCIPHER TRACKED)
  // =========================================================================
  state.ignoreRules = [];
  state.ignoredEventsRaw = [];
  state.ignoredRuleHits = {};
  state.blockedIgnoredHidden = 0;

  function matchIgnoreRuleClient(ev) {
    const rules = state.ignoreRules || [];
    if (!rules.length || !ev) return null;
    const sw = String(ev.software || "").trim().toLowerCase();
    const svc = String(ev.service || "").trim().toLowerCase();
    const binBase = String(ev.binary || "").split("/").pop().trim().toLowerCase();
    const dom = extractCleanDomain(ev.domain);
    const prt = String(ev.dst_port || "").trim();
    const srcIp = String(ev.src_ip || "").trim().toLowerCase();
    const dstIp = String(ev.dst_ip || "").trim().toLowerCase();
    const peerIp = ev.direction === "INBOUND" ? srcIp : dstIp;

    const isOrphanIdle = ["<idle>", "idle", "netstack", "kernel", "kernel.net", "unknown", ""].includes(sw); // SECUREPC_APP_LOGS_IDLE_PATCH_V8
    for (const r of rules) {
      const rProc = String(r.process || "*").trim().toLowerCase();
      const rKind = String(r.target_kind || "").toUpperCase();
      if (rProc && rProc !== "*" && rProc !== sw && rProc !== svc && rProc !== binBase) {
        if (!(isOrphanIdle && rKind === "DOMAIN" && dom)) continue;
      }
      const rPort = String(r.port || "").trim();
      if (rPort && rPort !== prt) continue;
      const rTgt = String(r.target || "").trim().toLowerCase();
      if (rKind === "DOMAIN") {
        if (dom && (dom === rTgt || dom.endsWith("." + rTgt))) return r;
      } else {
        const baseIp = rTgt.split("/")[0];
        if (baseIp && (peerIp === baseIp || dstIp === baseIp || srcIp === baseIp)) return r;
      }
    }
    return null;
  }

  async function syncIgnoreRulesQuiet() {
    try {
      const res = await apiGet("/api/v1/policy");
      if (res && res.ok && res.data) {
        state.ignoreRules = Array.isArray(res.data.ignore_rules) ? res.data.ignore_rules : [];
        if ($("tabIgnCount")) $("tabIgnCount").textContent = state.ignoreRules.length;
      }
    } catch (_) {}
  }

  function openIgnoreModal(info) {
    const cleanDom = extractCleanDomain(info.dom);
    const rawProc = String(info.proc || "").trim();
    const procLow = rawProc.toLowerCase();
    const isIdleOrKernel = ["<idle>", "idle", "netstack", "kernel", "kernel.net", "unknown", "—", "*", ""].includes(procLow);
    const hasRealUserProc = !!rawProc && !isIdleOrKernel;
    const ipStr = String(info.ip || "").trim();
    const portStr = String(info.port || "").trim();
    const ipPort = (ipStr && portStr && !ipStr.includes(":")) ? `${ipStr}:${portStr}` : ipStr;
    const bestTarget = cleanDom || ipPort || ipStr;
    if (!bestTarget) return toast("No valid domain or IP on this row to ignore.", true);

    const options = [];
    if (hasRealUserProc) {
      options.push({
        key: "opt_proc_best",
        scope: "PROC_TARGET",
        proc: rawProc,
        target: bestTarget,
        title: `Process + Target: ${rawProc} → ${bestTarget} (Recommended)`,
        sub: `Mutes only '${rawProc}' contacting '${bestTarget}'. If any other process touches '${bestTarget}', SecurePC will still raise a full alert!`,
      });
      if (cleanDom && ipPort && cleanDom !== ipPort) {
        options.push({
          key: "opt_proc_ip",
          scope: "PROC_TARGET",
          proc: rawProc,
          target: ipPort,
          title: `Process + Endpoint IP:Port: ${rawProc} → ${ipPort}`,
          sub: `Mutes only '${rawProc}' contacting IP ${ipPort}.`,
        });
      }
    }
    if (cleanDom) {
      options.push({
        key: "opt_dom_all",
        scope: "DOMAIN",
        proc: "*",
        target: cleanDom,
        title: `Domain Across All Processes: *.${cleanDom}${isIdleOrKernel ? " (Recommended for idle/closing sockets)" : ""}`,
        sub: `Mutes background traffic to '${cleanDom}' (and subdomains), including late/closing kernel sockets (<idle>).`,
      });
    }
    if (isIdleOrKernel && rawProc && !["unknown", "—", "*"].includes(procLow)) {
      options.push({
        key: "opt_idle_only",
        scope: "PROC_TARGET",
        proc: rawProc,
        target: bestTarget,
        title: `Idle / Closing Kernel Socket Only: ${rawProc} → ${bestTarget}`,
        sub: `Mutes only unattributed '${rawProc}' packets to '${bestTarget}'.`,
      });
    }
    if (ipStr) {
      options.push({
        key: "opt_ip_port",
        scope: "IP",
        proc: "*",
        target: ipPort || ipStr,
        title: `Endpoint IP${portStr ? ":Port" : ""} Across All Processes: ${ipPort || ipStr}`,
        sub: `Mutes alerts to ${ipPort || ipStr} regardless of process.`,
      });
    }

    const postureTxt = info.verdict === "BLOCKED"
      ? "Kernel nftables / NFQUEUE will <b>KEEP BLOCKING</b> this traffic"
      : "SecurePC will <b>KEEP ENFORCING</b> regional &amp; firewall policy on this traffic";

    const optsHtml = options.map((o, i) => `
      <label class="ign-opt-card">
        <input type="radio" name="spcIgnChoice" value="${i}" ${i === 0 ? "checked" : ""} />
        <div>
          <div class="ign-opt-title">${esc(o.title)}</div>
          <div class="ign-opt-sub">${esc(o.sub)}</div>
        </div>
      </label>`).join("");

    openModal("Ignore Repeating Traffic (Mute Alerts · Keep Tracking)", `
      <div class="ign-modal-banner">
        <b class="emerald">Zero Security Blindspot:</b> ${postureTxt}, and every packet will still be recorded &amp; cryptographically signed in SQLCipher <code>events.db</code> (viewable anytime in the <b>Ignored</b> tab). Only unread alert counters and Live/Blocked clutter are muted.
      </div>
      <div class="ign-opt-list">${optsHtml}</div>
      <div style="margin-top:8px">
        <div class="muted" style="font-size:11px;margin-bottom:4px">Audit Note (optional):</div>
        <input type="text" id="modalIgnNote" class="input-inline" style="width:100%" value="Muted repeating update / telemetry check" />
      </div>
      <div class="action-row" style="justify-content:flex-end;margin-top:14px;gap:8px">
        <button type="button" class="btn btn-sm" id="btnModalIgnCancel">Cancel</button>
        <button type="button" class="btn btn-sm btn-amber" id="btnModalIgnConfirm">Mute &amp; Move to Ignored</button>
      </div>
    `);

    $("btnModalIgnCancel")?.addEventListener("click", closeModal);
    $("btnModalIgnConfirm")?.addEventListener("click", async () => {
      const sel = document.querySelector('input[name="spcIgnChoice"]:checked');
      const choice = options[ sel ? Number(sel.value) : 0 ] || options[0];
      const noteVal = ($("modalIgnNote")?.value || "").trim() || "Muted repeating background traffic";
      closeModal();
      const r = await apiAction("allow", ["--ignore", choice.scope, choice.proc, choice.target, noteVal]);
      if (r.ok) {
        await syncIgnoreRulesQuiet();
        const st = await apiGet("/api/v1/status");
        if (st.ok) renderStatus(st.data);
        if ($("pane-blocked")?.classList.contains("active")) loadBlockedView();
        if ($("pane-ignored")?.classList.contains("active")) loadIgnoredView();
        renderLiveTable();
      }
    });
  }

  function renderIgnoredTabTables() {
    const q = ($("ignSearch")?.value || "").trim().toLowerCase();
    const dedup = $("ignDedup") ? $("ignDedup").checked : true;
    const hitsMap = state.ignoredRuleHits || {};

    const rulesFiltered = (state.ignoreRules || []).filter((r) => {
      if (!q) return true;
      const hay = `${r.scope} ${r.process} ${r.target} ${r.port || ""} ${r.added} ${r.note}`.toLowerCase();
      return hay.includes(q);
    });

    if ($("tabIgnCount")) $("tabIgnCount").textContent = (state.ignoreRules || []).length;
    if ($("ignoredRulesMeta")) $("ignoredRulesMeta").textContent = `${rulesFiltered.length} active rule(s)`;

    $("ignoredRulesTbody").innerHTML = rulesFiltered.map((r) => {
      const scopeBadge = r.scope === "PROC_TARGET"
        ? `<span class="badge b-flagged">PROCESS + TARGET</span>`
        : (r.target_kind === "DOMAIN" ? `<span class="badge b-lan">DOMAIN</span>` : `<span class="badge b-muted">IP / ENDPOINT</span>`);
      const procHtml = (r.process && r.process !== "*") ? `<b>${esc(r.process)}</b>` : `<span class="muted">All Processes (*)</span>`;
      const hitInfo = hitsMap[r.id] || { count: 0, last_ts: "" };
      const lbl = `${r.process && r.process !== "*" ? r.process + " → " : ""}${r.target}${r.port ? ":" + r.port : ""}`;
      return `
        <tr>
          <td>${scopeBadge}</td>
          <td>${procHtml}</td>
          <td><b class="amber">${esc(r.target)}</b></td>
          <td>${esc(r.port || "Any")}</td>
          <td><span class="badge b-allowed" title="Firewall rules remain untouched &amp; every event is signed into SQLCipher events.db">ENFORCED · LOGGED TO DB</span></td>
          <td><b>${hitInfo.count}</b>${hitInfo.last_ts ? ` <span class="muted">(${esc(hitInfo.last_ts.replace("T", " ").slice(11, 19))})</span>` : ""}</td>
          <td>${esc(r.added || "—")}</td>
          <td title="${esc(r.note || "")}">${esc(r.note || "—")}</td>
          <td>
            <div class="action-row">
              <button class="btn btn-xs btn-crimson" data-act="unignore" data-id="${esc(r.id)}" data-label="${esc(lbl)}">Unignore</button>
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:24px">No active Ignore rules yet. Click <b>Ignore</b> on any noisy row in <b>Blocked</b> or <b>Live Connections</b>, or add a rule above.</td></tr>`;

    const evFiltered = (state.ignoredEventsRaw || []).filter((ev) => {
      if (!q) return true;
      const hay = `${ev.ts_iso} ${ev.verdict} ${ev.category} ${ev.country_label} ${ev.software} ${ev.service} ${ev.src_ip} ${ev.dst_ip}:${ev.dst_port} ${ev.domain} ${ev.ignored_rule_label || ""}`.toLowerCase();
      return hay.includes(q);
    });

    let evDisplay = [];
    if (!dedup) {
      evDisplay = evFiltered.slice(0, 500).map((ev) => ({ ev, count: 1 }));
    } else {
      const seen = new Map();
      for (const ev of evFiltered) {
        const k = `${ev.verdict}|${ev.category}|${ev.direction}|${ev.proto}|${ev.dst_ip}:${ev.dst_port}|${ev.domain}|${ev.software}`;
        if (seen.has(k)) {
          seen.get(k).count += 1;
        } else {
          const rec = { ev, count: 1 };
          seen.set(k, rec);
          evDisplay.push(rec);
        }
      }
      evDisplay = evDisplay.slice(0, 500);
    }

    if ($("ignoredEventsMeta")) {
      $("ignoredEventsMeta").textContent = `${evDisplay.length} rows (${evFiltered.length} tracked packets in SQLCipher)`;
    }

    $("ignoredEventsTbody").innerHTML = evDisplay.map(({ ev, count }) => {
      const peerIp = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
      const cleanDom = extractCleanDomain(ev.domain);
      const vBadge = ev.verdict === "BLOCKED"
        ? `<span class="badge b-blocked">STILL BLOCKED</span>`
        : (ev.verdict === "FLAGGED" ? `<span class="badge b-flagged">TRACKED NON-US</span>` : `<span class="badge b-allowed">ALLOWED</span>`);
      const rep = count > 1 ? ` <span class="badge b-muted">×${count}</span>` : "";
      return `
        <tr>
          <td>${esc((ev.ts_iso || "").replace("T", " ").slice(0, 19))}</td>
          <td>${vBadge}${rep}</td>
          <td>${esc(ev.category || "—")} · ${esc(ev.country_cc || "—")}</td>
          <td title="${esc(ev.cmdline || ev.binary || "")}"><b>${esc(ev.software || ev.service || "kernel")}</b> (${ev.pid || 0})</td>
          <td>${esc(ev.src_ip)}:${ev.src_port}</td>
          <td><b>${esc(ev.dst_ip)}:${ev.dst_port}</b> <span class="muted">${esc(ev.proto || "")}</span></td>
          <td title="${esc(ev.note || "")}">${esc(ev.domain || "—")}</td>
          <td><span class="badge b-muted">${esc(ev.ignored_rule_label || ev.ignored_rule_id || "Matched")}</span></td>
          <td>
            <div class="action-row">
              ${ev.pid > 0 ? `<button class="btn btn-xs btn-cyan" data-act="forensics" data-pid="${ev.pid}" data-bin="${esc(ev.binary)}">Forensics</button>` : ""}
              <button class="btn btn-xs btn-emerald" data-act="allow" data-target="${esc(cleanDom || peerIp)}" title="Move from Ignored to Whitelist (allow traffic through firewall)">Allow</button>
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:28px">${(state.ignoreRules || []).length ? "0 historical or recent SQLCipher packets match your active Ignore rules." : "Add an Ignore rule to view its muted audit trail here."}</td></tr>`;
  }

  async function loadIgnoredView() {
    const [polRes, evRes] = await Promise.all([
      apiGet("/api/v1/policy"),
      apiGet("/api/v1/events?ignored_mode=ONLY&include_queue=1&limit=4000"),
    ]);
    if (polRes.ok && polRes.data) {
      state.ignoreRules = Array.isArray(polRes.data.ignore_rules) ? polRes.data.ignore_rules : [];
    }
    if (evRes.ok && evRes.data) {
      state.ignoredEventsRaw = Array.isArray(evRes.data.events) ? evRes.data.events : [];
      state.ignoredRuleHits = evRes.data.rule_hits || {};
    }
    renderIgnoredTabTables();
  }

  function syncIgnScopePlaceholder() {
    const sc = $("ignScopeSelect") ? $("ignScopeSelect").value : "PROC_TARGET";
    const pIn = $("ignProcInput");
    if (!pIn) return;
    if (sc === "PROC_TARGET") {
      pIn.disabled = false;
      pIn.placeholder = "Process (e.g. firefox-esr)…";
    } else {
      pIn.disabled = true;
      pIn.value = "";
      pIn.placeholder = "All processes (*)";
    }
  }

  async function submitManualIgnoreAdd() {
    const sc = $("ignScopeSelect") ? $("ignScopeSelect").value : "PROC_TARGET";
    const proc = sc === "PROC_TARGET" ? ($("ignProcInput")?.value || "").trim() : "*";
    const target = ($("ignTargetInput")?.value || "").trim();
    const note = ($("ignNoteInput")?.value || "").trim() || "Manual ignore rule";
    if (sc === "PROC_TARGET" && !proc) return toast("Enter a process name (or switch Scope to Domain / IP).", true);
    if (!target) return toast("Enter a domain, IP, or IP:Port to mute.", true);
    const r = await apiAction("allow", ["--ignore", sc, proc, target, note]);
    if (r.ok) {
      if ($("ignProcInput")) $("ignProcInput").value = "";
      if ($("ignTargetInput")) $("ignTargetInput").value = "";
      if ($("ignNoteInput")) $("ignNoteInput").value = "";
      const st = await apiGet("/api/v1/status");
      if (st.ok) renderStatus(st.data);
      await loadIgnoredView();
      renderLiveTable();
    }
  }

  $("ignScopeSelect")?.addEventListener("change", syncIgnScopePlaceholder);
  $("btnIgnAdd")?.addEventListener("click", submitManualIgnoreAdd);
  $("ignTargetInput")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submitManualIgnoreAdd();
  });
  $("ignSearch")?.addEventListener("input", renderIgnoredTabTables);
  $("ignDedup")?.addEventListener("change", renderIgnoredTabTables);
  $("btnRefreshIgnored")?.addEventListener("click", loadIgnoredView);
  syncIgnScopePlaceholder();

  // =========================================================================
  // ACCESS LOGGING, 4-TIER PRIVILEGE TOPOLOGY & VISUAL ANALYTICS (V7)
  // Isolated Sidecar Bridge + Sleep-When-Hidden Client Micro-Renderers
  // =========================================================================
  const accessState = {
    rangePreset: "30d",
    sinceEpoch: 0,
    untilEpoch: 0,
    ipFilter: "ALL",
    userFilter: "ALL",
    vecFilter: "ALL",
    topoZoom: 1.0,
    autoFit: true,
    layoutMode: "flow", // "flow" (default) | "waterfall" | "radial"
    dockView: "all", // "all" | "timeline" | "ips" | "accounts" | "ledger"
    dockWidth: 415,
    dockHidden: false,
    nodePositions: { flow: {}, waterfall: {}, radial: {} },
    tuckedCards: new Set(),
    collapsedBranches: new Set(),
    foldedCards: new Set(),
    selectedCards: new Set(),
    isolatedCards: new Set(),
    boxSelectMode: false,
    isDragging: false,
    isSplitterResizing: false,
    ledgerView: "ip_summary", // "ip_summary" | "events"
    lastRenderSig: "",
    data: null,
    inFlight: false,
  };

  const accMapCam = createMapCamera({
    getStage: () => $("accTopoStage"),
    getSvg: () => $("accTopoSvg"),
    getZoomLabelEl: () => $("btnAccZoom100"),
    getFitBtn: () => $("btnAccFit"),
    onAutoFitChange: (v) => {
      accessState.autoFit = v;
      accessState.topoZoom = accMapCam?.cam?.zoom || 1.0;
    },
  });

  const ACCESS_MAP_PREFS_KEY = "spc_access_map_prefs_v1";
  const mapSyncChannel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("securepc_map_sync_v1") : null;

  function loadAccessMapPrefs() {
    try {
      const raw = localStorage.getItem(ACCESS_MAP_PREFS_KEY);
      if (!raw) return;
      const p = JSON.parse(raw);
      if (p && ["flow", "waterfall", "radial"].includes(p.layoutMode)) {
        accessState.layoutMode = p.layoutMode;
      }
      if (p && ["all", "timeline", "ips", "accounts", "ledger"].includes(p.dockView)) {
        accessState.dockView = p.dockView;
      }
      if (p && typeof p.dockWidth === "number" && p.dockWidth >= 275 && p.dockWidth <= 920) {
        accessState.dockWidth = p.dockWidth;
      }
      if (p && typeof p.dockHidden === "boolean") {
        accessState.dockHidden = p.dockHidden;
      }
      if (p && typeof p.autoFit === "boolean") {
        accessState.autoFit = p.autoFit;
        accMapCam.cam.autoFit = p.autoFit;
      }
      if (p && p.nodePositions && typeof p.nodePositions === "object") {
        for (const m of ["flow", "waterfall", "radial"]) {
          if (p.nodePositions[m] && typeof p.nodePositions[m] === "object") {
            accessState.nodePositions[m] = p.nodePositions[m];
          }
        }
      }
      if (p && Array.isArray(p.tuckedCards)) {
        accessState.tuckedCards = new Set(p.tuckedCards);
      }
    } catch (_) {}
  }
  function saveAccessMapPrefs(broadcast = true) {
    try {
      localStorage.setItem(ACCESS_MAP_PREFS_KEY, JSON.stringify({
        layoutMode: accessState.layoutMode,
        dockView: accessState.dockView,
        dockWidth: accessState.dockWidth,
        dockHidden: accessState.dockHidden,
        autoFit: accessState.autoFit,
        nodePositions: accessState.nodePositions,
        tuckedCards: Array.from(accessState.tuckedCards),
      }));
      if (broadcast && mapSyncChannel) {
        mapSyncChannel.postMessage({ type: "access_prefs_updated", ts: Date.now() });
      }
    } catch (_) {}
  }
  function applyAccessDockLayout() {
    const dock = $("accSideDock");
    const resizer = $("accSplitResizer");
    if (dock) {
      dock.classList.toggle("hidden", !!accessState.dockHidden);
      dock.style.flexBasis = `${accessState.dockWidth}px`;
      dock.style.width = `${accessState.dockWidth}px`;
    }
    if (resizer) resizer.classList.toggle("hidden", !!accessState.dockHidden);
    if ($("btnAccToggleDock")) {
      $("btnAccToggleDock").className = "btn btn-xs" + (accessState.dockHidden ? "" : " btn-cyan");
      $("btnAccToggleDock").textContent = accessState.dockHidden ? "⇤ Show Graphs" : "⇥ Graphs";
    }
    document.querySelectorAll("#accDockModeGroup button[data-dock-view]").forEach((b) => {
      b.className = "btn btn-xs" + (b.dataset.dockView === accessState.dockView ? " btn-cyan" : "");
    });
    const scrollBox = $("accDockScroll");
    if (scrollBox) {
      scrollBox.classList.toggle("dock-single-focus", accessState.dockView !== "all");
      scrollBox.querySelectorAll(".access-dock-card[data-dock-card]").forEach((card) => {
        const show = accessState.dockView === "all" || card.dataset.dockCard === accessState.dockView;
        card.classList.toggle("hidden", !show);
      });
    }
  }
  function syncAccessLayoutButtons() {
    document.querySelectorAll("#accLayoutGroup button[data-acc-layout]").forEach((btn) => {
      btn.className = "btn btn-xs" + (btn.dataset.accLayout === accessState.layoutMode ? " btn-cyan" : "");
    });
    document.querySelectorAll("#popoutAccessQuickRange button[data-pop-range]").forEach((btn) => {
      btn.className = "btn btn-xs" + (btn.dataset.popRange === accessState.rangePreset ? " btn-cyan" : "");
    });
  }
  loadAccessMapPrefs();
  syncAccessLayoutButtons();
  applyAccessDockLayout();

  if (mapSyncChannel) {
    mapSyncChannel.onmessage = (ev) => {
      if (ev.data && ev.data.type === "access_prefs_updated" && !accessState.isDragging) {
        loadAccessMapPrefs();
        syncAccessLayoutButtons();
        applyAccessDockLayout();
        if (accessState.data && (state.activeTab === "access" || state.popoutMode === "access")) {
          renderAccessTopologySvg(accessState.data.topology);
        }
      }
    };
  }

  function toLocalDtInputValue(epochSec) {
    const d = new Date(epochSec * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function applyAccessPresetWindow(preset, triggerLoad = true) {
    accessState.rangePreset = preset;
    const nowSec = Math.floor(Date.now() / 1000);
    let since = nowSec - 30 * 86400;
    if (preset === "today") {
      const d = new Date();
      d.setHours(0, 0, 0, 0);
      since = Math.floor(d.getTime() / 1000);
    } else if (preset === "24h") {
      since = nowSec - 86400;
    } else if (preset === "7d") {
      since = nowSec - 7 * 86400;
    } else if (preset === "30d") {
      since = nowSec - 30 * 86400;
    } else if (preset === "90d") {
      since = nowSec - 90 * 86400;
    }
    accessState.sinceEpoch = since;
    accessState.untilEpoch = 0; // 0 = rolling "now" so live logins appear automatically
    if ($("accFromDt")) $("accFromDt").value = toLocalDtInputValue(since);
    if ($("accToDt")) $("accToDt").value = toLocalDtInputValue(nowSec);
    document.querySelectorAll("#accPresetPills button[data-acc-range]").forEach((b) => {
      b.className = "btn btn-xs" + (b.dataset.accRange === preset ? " btn-cyan" : "");
    });
    if (triggerLoad) loadAccessTab(false);
  }

  async function loadAccessTab(forceSync = false) {
    if (accessState.inFlight || (!forceSync && accessState.isDragging)) return;
    if (!accessState.sinceEpoch) applyAccessPresetWindow("30d", false);
    accessState.inFlight = true;
    try {
      const qs = new URLSearchParams({
        access_op: forceSync ? "sync_now" : "query",
        since_epoch: String(accessState.sinceEpoch),
        limit: "400",
      });
      if (accessState.untilEpoch > 0) {
        qs.set("until_epoch", String(accessState.untilEpoch));
      } else if ($("accToDt") && accessState.rangePreset !== "custom" && document.activeElement !== $("accToDt")) {
        $("accToDt").value = toLocalDtInputValue(Math.floor(Date.now() / 1000));
      }
      if (accessState.ipFilter !== "ALL") qs.set("ip", accessState.ipFilter);
      if (accessState.userFilter !== "ALL") qs.set("user", accessState.userFilter);
      if (accessState.vecFilter !== "ALL") qs.set("vector", accessState.vecFilter);

      const res = await apiGet("/api/v1/twin?" + qs.toString());
      if (!res || !res.ok || !res.data) {
        if ($("accEngineMeta")) $("accEngineMeta").textContent = (res && res.error) || "Sidecar offline";
        return;
      }
      const d = res.data;
      accessState.data = d;
      state.accessLiveCount = Number((d.kpis && d.kpis.active_sessions) || 0);
      if ($("tabAccLiveCount")) $("tabAccLiveCount").textContent = state.accessLiveCount;

      updateAccessFilterCatalogs(d.filters_catalog || {});
      renderAccessKpisAndEngineTelemetry(d);

      // Skip heavy SVG rebuild during live polling if generation & filters & live sessions are unchanged!
      const em = d.engine_metrics || {};
      const liveSig = (d.live_sessions || []).map((s) => `${s.vector}:${s.src_ip}:${s.user}`).join(",");
      const nextSig = `${em.generation_id}|${accessState.sinceEpoch}|${accessState.untilEpoch}|${accessState.ipFilter}|${accessState.userFilter}|${accessState.vecFilter}|${liveSig}|${(d.events || []).length}`;
      if (forceSync || nextSig !== accessState.lastRenderSig) {
        accessState.lastRenderSig = nextSig;
        renderAccessTopologySvg(d.topology || { nodes: [], edges: [] });
        renderAccessTimelineSvg(d.timeline || { granularity: "day", buckets: [] });
        renderAccessIpBars(d.ip_breakdown || []);
        renderAccessAccountBars(d.account_breakdown || []);
        renderAccessTablesOnly();
      }
    } catch (_) {
    } finally {
      accessState.inFlight = false;
    }
  }

  function updateAccessFilterCatalogs(cat) {
    const ipSel = $("accIpFilter");
    if (ipSel && Array.isArray(cat.ips)) {
      const cur = accessState.ipFilter;
      ipSel.innerHTML = `<option value="ALL">Source: All IPs &amp; Console</option>` +
        cat.ips.map((ip) => `<option value="${esc(ip)}">${esc(ip === "LOCAL_CONSOLE" ? "Physical / BMC Console" : ip)}</option>`).join("");
      ipSel.value = cat.ips.includes(cur) ? cur : "ALL";
    }
    const uSel = $("accUserFilter");
    if (uSel && Array.isArray(cat.users)) {
      const curU = accessState.userFilter;
      uSel.innerHTML = `<option value="ALL">Account: All Users</option>` +
        cat.users.map((u) => `<option value="${esc(u)}">${esc(u)}</option>`).join("");
      uSel.value = cat.users.includes(curU) ? curU : "ALL";
    }
    if ($("accVecFilter")) $("accVecFilter").value = accessState.vecFilter;

    const tags = [];
    if (accessState.ipFilter !== "ALL") tags.push(`IP=${accessState.ipFilter}`);
    if (accessState.userFilter !== "ALL") tags.push(`User=${accessState.userFilter}`);
    if (accessState.vecFilter !== "ALL") tags.push(`Vector=${accessState.vecFilter}`);
    if ($("accActiveDrillTag")) {
      $("accActiveDrillTag").innerHTML = tags.length
        ? `<span class="amber">Filtered: ${esc(tags.join(" · "))} (click node or Reset Filter)</span>`
        : "Wheel zooms · Drag moves · [−] collapses into previous card (+)";
    }
  }

  function renderAccessKpisAndEngineTelemetry(d) {
    const k = d.kpis || {};
    const em = d.engine_metrics || {};
    if ($("accKpiLive")) $("accKpiLive").textContent = k.active_sessions || 0;
    if ($("accKpiTotal")) $("accKpiTotal").textContent = Number(k.total_logins || 0).toLocaleString();
    if ($("accKpiSsh")) $("accKpiSsh").textContent = Number(k.ssh_logins || 0).toLocaleString();
    if ($("accKpiXrdp")) $("accKpiXrdp").textContent = Number(k.xrdp_logins || 0).toLocaleString();
    if ($("accKpiPriv")) $("accKpiPriv").textContent = Number(k.escalations || 0).toLocaleString();
    if ($("accKpiFail")) $("accKpiFail").textContent = Number(k.failed_events || 0).toLocaleString();
    if ($("accEngineMeta")) {
      const tag = em.cache_hit ? "LRU Hit 0.1ms" : `Topo ${em.topology_ms || 0}ms · Time ${em.timeline_ms || 0}ms · Attr ${em.attribution_ms || 0}ms`;
      $("accEngineMeta").textContent = tag;
    }
    const liveList = (d.live_sessions || []).map((s) => `${s.user}@${s.vector}(${s.src_ip === "LOCAL_CONSOLE" ? s.tty_or_port : s.src_ip})`).join(" · ");
    if ($("accLiveSessionsSummary")) {
      $("accLiveSessionsSummary").textContent = liveList ? `Active Now: ${liveList}` : "0 active interactive sessions";
    }
  }

  // Client Micro-Renderer 1: Interactive Multi-View Access Topology & Privilege Flow SVG
  // Supports 3 layouts ("flow" default, "waterfall" top-down, "radial" Host Core Orbit),
  // collapse-into-previous-card ([−] tucks into previous card -> glowing [+] re-expands back out),
  // unified 60fps smooth camera (Fit, ±10%, 100%, cursor-anchored wheel zoom, zero-clip card drag).
  function renderAccessTopologySvg(topo, opts = {}) {
    const stage = $("accTopoStage");
    if (!stage) return;
    syncAccessLayoutButtons();
    const allNodes = topo.nodes || [];
    const allEdges = topo.edges || [];
    if (!allNodes.length) {
      stage.innerHTML = `<div class="empty-state">No authentication or privilege events in the selected date/time window.</div>`;
      if ($("accTopoMeta")) $("accTopoMeta").textContent = "0 visible";
      return;
    }

    const mode = accessState.layoutMode || "flow";
    const savedPos = accessState.nodePositions[mode] || (accessState.nodePositions[mode] = {});
    const cardW = 236;
    const fullCardH = 60;
    const stackCardH = 30;
    const PROBE_STACK_ID = "__collapsed_isolated_probes__";

    // Build adjacency maps for DAG collapse-into-previous-card
    const nodeById = new Map(allNodes.map((n) => [n.id, n]));
    const validEdges = allEdges.filter((e) => nodeById.has(e.from) && nodeById.has(e.to));
    const outMap = new Map();
    const inMap = new Map();
    for (const n of allNodes) {
      outMap.set(n.id, []);
      inMap.set(n.id, []);
    }
    for (const e of validEdges) {
      outMap.get(e.from).push(e);
      inMap.get(e.to).push(e);
    }

    // Visibility pass (Tier 0 -> Tier 3):
    //  - Non-root card (incoming > 0) is visible iff NOT in tuckedCards AND >=1 parent is visible.
    //  - Isolated Tier 0 probe card (incoming == 0 && outgoing == 0) in tuckedCards collapses into PROBE_STACK_ID ([+] stack pill).
    const sortedByTier = [...allNodes].sort((a, b) => Number(a.tier || 0) - Number(b.tier || 0));
    const visIdSet = new Set();
    const collapsedIsolatedProbes = [];
    for (const n of sortedByTier) {
      const incoming = inMap.get(n.id) || [];
      const outgoing = outMap.get(n.id) || [];
      if (incoming.length === 0) {
        if (outgoing.length === 0 && accessState.tuckedCards.has(n.id)) {
          collapsedIsolatedProbes.push(n);
        } else {
          visIdSet.add(n.id);
        }
      } else {
        if (!accessState.tuckedCards.has(n.id) && incoming.some((e) => visIdSet.has(e.from))) {
          visIdSet.add(n.id);
        }
      }
    }

    const visNodes = allNodes.filter((n) => visIdSet.has(n.id));
    if (collapsedIsolatedProbes.length > 0) {
      const totFail = collapsedIsolatedProbes.reduce((s, p) => s + Number(p.fails || 0), 0);
      visNodes.push({
        id: PROBE_STACK_ID,
        tier: 0,
        isProbeStack: true,
        filter_type: "",
        filter_value: "",
        title: `${collapsedIsolatedProbes.length} Collapsed Probe(s)`,
        subtitle: collapsedIsolatedProbes.map((p) => p.title).join(", "),
        metrics: `${totFail} Failed / Pre-Auth`,
        fails: totFail,
        live: false,
      });
    }

    const visEdges = validEdges.filter((e) => visIdSet.has(e.from) && visIdSet.has(e.to));
    const hiddenRealCount = allNodes.length - (visNodes.length - (collapsedIsolatedProbes.length > 0 ? 1 : 0));

    function countHiddenDownstream(parentId) {
      const seen = new Set();
      const q = (outMap.get(parentId) || []).map((e) => e.to).filter((tid) => !visIdSet.has(tid));
      while (q.length) {
        const cur = q.shift();
        if (seen.has(cur)) continue;
        seen.add(cur);
        for (const ne of (outMap.get(cur) || [])) {
          if (!visIdSet.has(ne.to) && !seen.has(ne.to)) q.push(ne.to);
        }
      }
      return seen.size;
    }

    if ($("accTopoMeta")) {
      const realVis = visNodes.length - (collapsedIsolatedProbes.length > 0 ? 1 : 0);
      $("accTopoMeta").textContent = hiddenRealCount > 0
        ? `${realVis} visible · ${hiddenRealCount} collapsed (click + to expand)`
        : `${realVis} card(s)`;
    }

    const getCardH = (nid) => (nid === PROBE_STACK_ID ? stackCardH : fullCardH);

    const tierTitles = [
      "1. AUTHENTICATED SOURCE IPs & BMC",
      "2. ENTRY VECTORS (PORTS / TTY)",
      "3. LOGGED-IN OS ACCOUNTS",
      "4. PRIVILEGE SWITCH (SU / SUDO)",
    ];
    const byTier = [[], [], [], []];
    for (const n of visNodes) {
      const t = Math.max(0, Math.min(3, Number(n.tier || 0)));
      byTier[t].push(n);
    }

    // Compute default coordinates for the active layout mode + backdrop guides
    const autoPos = {};
    let backdropSvg = "";
    let minCanvasW = 1236;
    let minCanvasH = 260;

    if (mode === "flow") {
      const colX = [24, 344, 664, 984];
      const gapY = 14;
      const topPad = 42;
      const colHeights = byTier.map((list) =>
        list.reduce((acc, n) => acc + getCardH(n.id), 0) + Math.max(0, list.length - 1) * gapY
      );
      minCanvasH = Math.max(250, topPad + Math.max(0, ...colHeights) + 20);
      byTier.forEach((list, tIdx) => {
        const spanH = colHeights[tIdx];
        let curY = topPad + Math.max(0, Math.floor((minCanvasH - topPad - 14 - spanH) / 2));
        list.forEach((n) => {
          autoPos[n.id] = { x: colX[tIdx], y: curY };
          curY += getCardH(n.id) + gapY;
        });
      });
      backdropSvg = tierTitles.map((tt, i) => `
        <rect x="${colX[i]}" y="8" width="${cardW}" height="22" rx="4" fill="#0b1322" stroke="#1e3446" stroke-width="1" />
        <text x="${colX[i] + 10}" y="22.5" fill="#7dd3fc" font-size="9.5" font-weight="800" font-family="monospace">${esc(tt)}</text>
      `).join("");
    } else if (mode === "waterfall") {
      const maxPerRow = 5;
      const gapX = 16;
      const subRowGapY = 10;
      const stageGapY = 42;
      minCanvasW = Math.max(1248, maxPerRow * cardW + (maxPerRow - 1) * gapX + 48);
      let curStageY = 14;
      const stageBanners = [];
      byTier.forEach((list, tIdx) => {
        if (!list.length) return;
        const bannerW = minCanvasW - 48;
        stageBanners.push(`
          <rect x="24" y="${curStageY}" width="${bannerW}" height="20" rx="4" fill="#0b1424" stroke="#1e384d" stroke-width="1" />
          <text x="36" y="${curStageY + 13.5}" fill="#7dd3fc" font-size="9.5" font-weight="800" font-family="monospace">${esc("▼ STAGE " + tierTitles[tIdx])}</text>
        `);
        curStageY += 27;
        for (let i = 0; i < list.length; i += maxPerRow) {
          const chunk = list.slice(i, i + maxPerRow);
          const rowW = chunk.length * cardW + Math.max(0, chunk.length - 1) * gapX;
          const startX = Math.max(24, Math.floor((minCanvasW - rowW) / 2));
          let rowMaxH = 0;
          chunk.forEach((n, cIdx) => {
            autoPos[n.id] = { x: startX + cIdx * (cardW + gapX), y: curStageY };
            rowMaxH = Math.max(rowMaxH, getCardH(n.id));
          });
          curStageY += rowMaxH + subRowGapY;
        }
        curStageY += stageGapY - subRowGapY;
      });
      minCanvasH = Math.max(320, curStageY - stageGapY + 30);
      backdropSvg = stageBanners.join("");
    } else {
      const outerCount = Math.max(1, byTier[0].length);
      const scaleF = Math.max(1.0, outerCount / 10.0);
      minCanvasW = Math.round(Math.max(1340, 1340 * Math.min(1.4, scaleF)));
      minCanvasH = Math.round(Math.max(430, 430 * Math.min(1.45, scaleF)));
      const cx = Math.round(minCanvasW / 2);
      const cy = Math.round(minCanvasH / 2) + 6;
      const rx1 = 225, ry1 = 86;
      const rx2 = 395, ry2 = 142;
      const rx3 = Math.round((minCanvasW / 2) - cardW / 2 - 22);
      const ry3 = Math.round((minCanvasH / 2) - fullCardH / 2 - 22);

      backdropSvg = `
        <ellipse cx="${cx}" cy="${cy}" rx="${rx3}" ry="${ry3}" fill="none" stroke="#16293b" stroke-width="1.2" stroke-dasharray="6,5" />
        <ellipse cx="${cx}" cy="${cy}" rx="${rx2}" ry="${ry2}" fill="rgba(14,28,46,0.18)" stroke="#1c3950" stroke-width="1.2" stroke-dasharray="4,4" />
        <ellipse cx="${cx}" cy="${cy}" rx="${rx1}" ry="${ry1}" fill="rgba(251,113,133,0.04)" stroke="rgba(251,113,133,0.32)" stroke-width="1.2" />
        <text x="22" y="18" fill="#64748b" font-size="9" font-weight="800" font-family="monospace">◎ OUTER RING: SOURCE IPs &amp; PROBES   ·   MIDDLE RING: ENTRY VECTORS   ·   HOST CORE: OS ACCOUNTS &amp; ROOT</text>
      `;

      const placeRing = (list, rx, ry, startAngleRad) => {
        const cnt = list.length;
        if (!cnt) return;
        list.forEach((n, idx) => {
          const ang = startAngleRad + (2 * Math.PI * idx) / cnt;
          const h = getCardH(n.id);
          autoPos[n.id] = {
            x: Math.round(cx + rx * Math.cos(ang) - cardW / 2),
            y: Math.round(cy + ry * Math.sin(ang) - h / 2),
          };
        });
      };

      const t3 = byTier[3];
      const t2 = byTier[2];
      if (t3.length > 0) {
        const totH3 = t3.reduce((s, n) => s + getCardH(n.id), 0) + Math.max(0, t3.length - 1) * 10;
        let y3 = Math.round(cy - totH3 / 2);
        t3.forEach((n) => {
          autoPos[n.id] = { x: Math.round(cx - cardW / 2), y: y3 };
          y3 += getCardH(n.id) + 10;
        });
        placeRing(t2, rx1, ry1, -Math.PI / 2);
      } else {
        placeRing(t2, Math.round(rx1 * 0.65), Math.round(ry1 * 0.65), -Math.PI / 2);
      }

      placeRing(byTier[1], rx2, ry2, -Math.PI / 4);

      const vecAngles = new Map();
      byTier[1].forEach((vn) => {
        const vp = autoPos[vn.id];
        if (vp) vecAngles.set(vn.id, Math.atan2((vp.y + fullCardH / 2) - cy, (vp.x + cardW / 2) - cx));
      });
      const sortedOuter = [...byTier[0]].sort((a, b) => {
        const ea = (outMap.get(a.id) || [])[0];
        const eb = (outMap.get(b.id) || [])[0];
        const angA = ea && vecAngles.has(ea.to) ? vecAngles.get(ea.to) : Math.PI * 0.85;
        const angB = eb && vecAngles.has(eb.to) ? vecAngles.get(eb.to) : Math.PI * 0.85;
        return angA - angB;
      });
      placeRing(sortedOuter, rx3, ry3, -Math.PI * 0.75);

      const allPlacedIds = visNodes.map((n) => n.id).filter((id) => autoPos[id]);
      for (let iter = 0; iter < 16; iter++) {
        let movedAny = false;
        for (let i = 0; i < allPlacedIds.length; i++) {
          for (let j = i + 1; j < allPlacedIds.length; j++) {
            const idA = allPlacedIds[i], idB = allPlacedIds[j];
            const pA = autoPos[idA], pB = autoPos[idB];
            const hA = getCardH(idA), hB = getCardH(idB);
            const cAx = pA.x + cardW / 2, cAy = pA.y + hA / 2;
            const cBx = pB.x + cardW / 2, cBy = pB.y + hB / 2;
            const reqDx = cardW + 14;
            const reqDy = (hA + hB) / 2 + 12;
            const dx = cBx - cAx;
            const dy = cBy - cAy;
            if (Math.abs(dx) < reqDx && Math.abs(dy) < reqDy) {
              const penX = reqDx - Math.abs(dx);
              const penY = reqDy - Math.abs(dy);
              if (penY <= penX) {
                const push = Math.ceil(penY / 2);
                const dir = dy >= 0 ? 1 : -1;
                pA.y = Math.max(12, pA.y - dir * push);
                pB.y = Math.max(12, pB.y + dir * push);
              } else {
                const push = Math.ceil(penX / 2);
                const dir = dx >= 0 ? 1 : -1;
                pA.x = Math.max(12, pA.x - dir * push);
                pB.x = Math.max(12, pB.x + dir * push);
              }
              movedAny = true;
            }
          }
        }
        if (!movedAny) break;
      }
    }

    const posMap = new Map();
    for (const n of visNodes) {
      const sp = savedPos[n.id];
      const ap = autoPos[n.id] || { x: 24, y: 44 };
      const px = sp && typeof sp.x === "number" ? sp.x : ap.x;
      const py = sp && typeof sp.y === "number" ? sp.y : ap.y;
      posMap.set(n.id, { x: px, y: py, node: n });
    }

    for (const sid of Array.from(accessState.selectedCards)) {
      if (!posMap.has(sid)) accessState.selectedCards.delete(sid);
    }
    for (const iid of Array.from(accessState.isolatedCards)) {
      if (!posMap.has(iid)) accessState.isolatedCards.delete(iid);
    }

    function syncAccSelectionBar() {
      const cnt = accessState.selectedCards.size;
      $("accSelBar")?.classList.toggle("hidden", cnt === 0 && accessState.isolatedCards.size === 0);
      if ($("accSelCount")) {
        $("accSelCount").textContent = cnt > 0 ? `${cnt} sel` : `${accessState.isolatedCards.size} iso`;
      }
      if ($("btnAccIsolateSel")) {
        $("btnAccIsolateSel").className = "btn btn-xs" + (accessState.isolatedCards.size > 0 ? " btn-amber" : " btn-cyan");
        $("btnAccIsolateSel").textContent = accessState.isolatedCards.size > 0 ? "Clear Isolate" : "Isolate";
      }
      if ($("btnAccBoxSelect")) {
        $("btnAccBoxSelect").className = "btn btn-xs" + (accessState.boxSelectMode ? " btn-amber" : "");
      }
      stage.classList.toggle("box-select-mode", !!accessState.boxSelectMode);
    }
    syncAccSelectionBar();

    let isoConnectedNodes = null;
    let isoConnectedEdges = null;
    if (accessState.isolatedCards.size > 0) {
      isoConnectedNodes = new Set(accessState.isolatedCards);
      isoConnectedEdges = new Set();
      const upQ = Array.from(accessState.isolatedCards);
      while (upQ.length) {
        const cur = upQ.shift();
        for (const e of visEdges) {
          if (e.to === cur) {
            isoConnectedEdges.add(`${e.from}->${e.to}`);
            if (!isoConnectedNodes.has(e.from)) {
              isoConnectedNodes.add(e.from);
              upQ.push(e.from);
            }
          }
        }
      }
      const dnQ = Array.from(accessState.isolatedCards);
      while (dnQ.length) {
        const cur = dnQ.shift();
        for (const e of visEdges) {
          if (e.from === cur) {
            isoConnectedEdges.add(`${e.from}->${e.to}`);
            if (!isoConnectedNodes.has(e.to)) {
              isoConnectedNodes.add(e.to);
              dnQ.push(e.to);
            }
          }
        }
      }
    }

    function computeFitBounds() {
      let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      for (const { x, y, node } of posMap.values()) {
        const hasHiddenOut = !node.isProbeStack && (outMap.get(node.id) || []).some((e) => !visIdSet.has(e.to));
        minX = Math.min(minX, x);
        minY = Math.min(minY, y);
        maxX = Math.max(maxX, x + cardW + (hasHiddenOut && mode !== "waterfall" ? 18 : 0));
        maxY = Math.max(maxY, y + getCardH(node.id) + (hasHiddenOut && mode === "waterfall" ? 14 : 0));
      }
      if (!isFinite(minX)) return { x: 0, y: 0, w: minCanvasW, h: minCanvasH };
      if (mode === "flow") {
        // Include column header banners across active columns
        minX = Math.min(minX, 24);
        maxX = Math.max(maxX, 984 + cardW);
        minY = Math.min(minY, 8);
      } else if (mode === "waterfall") {
        minX = Math.min(minX, 24);
        maxX = Math.max(maxX, minCanvasW - 24);
        minY = Math.min(minY, 12);
      } else {
        minX = Math.min(minX, 16);
        minY = Math.min(minY, 8);
        maxX = Math.max(maxX, minCanvasW - 16);
        maxY = Math.max(maxY, minCanvasH - 12);
      }
      return {
        x: Math.floor(minX),
        y: Math.floor(minY),
        w: Math.max(360, Math.ceil(maxX - minX)),
        h: Math.max(180, Math.ceil(maxY - minY)),
      };
    }

    function computeEdgeGeom(idA, idB) {
      const pa = posMap.get(idA);
      const pb = posMap.get(idB);
      if (!pa || !pb) return { d: "", mx: 0, my: 0 };
      const hA = getCardH(idA);
      const hB = getCardH(idB);
      const acx = pa.x + cardW / 2, acy = pa.y + hA / 2;
      const bcx = pb.x + cardW / 2, bcy = pb.y + hB / 2;
      const dx = bcx - acx;
      const dy = bcy - acy;

      const preferVertical = mode === "waterfall"
        ? (Math.abs(dy) >= 24 || Math.abs(dx) < cardW * 0.9)
        : (mode === "radial" && Math.abs(dy) > Math.abs(dx) * 0.78);

      let x1, y1, cx1, cy1, cx2, cy2, x2, y2;
      if (preferVertical) {
        if (dy >= 0) {
          x1 = acx; y1 = pa.y + hA;
          x2 = bcx; y2 = pb.y;
        } else {
          x1 = acx; y1 = pa.y;
          x2 = bcx; y2 = pb.y + hB;
        }
        const ky = Math.max(28, Math.abs(y2 - y1) * 0.46) * (dy >= 0 ? 1 : -1);
        cx1 = x1; cy1 = y1 + ky;
        cx2 = x2; cy2 = y2 - ky;
      } else {
        if (dx >= 0) {
          x1 = pa.x + cardW; y1 = acy;
          x2 = pb.x; y2 = bcy;
        } else {
          x1 = pa.x; y1 = acy;
          x2 = pb.x + cardW; y2 = bcy;
        }
        const kx = Math.max(34, Math.abs(x2 - x1) * 0.46) * (dx >= 0 ? 1 : -1);
        cx1 = x1 + kx; cy1 = y1;
        cx2 = x2 - kx; cy2 = y2;
      }
      const mx = Math.round(0.125 * x1 + 0.375 * cx1 + 0.375 * cx2 + 0.125 * x2);
      const my = Math.round(0.125 * y1 + 0.375 * cy1 + 0.375 * cy2 + 0.125 * y2);
      return {
        d: `M ${x1} ${y1} C ${cx1} ${cy1}, ${cx2} ${cy2}, ${x2} ${y2}`,
        mx,
        my,
      };
    }

    const edgeColor = (kind) => {
      if (kind === "xrdp") return "#00e070";
      if (kind === "ssh") return "#38bdf8";
      if (kind === "console") return "#a78bfa";
      if (kind === "su") return "#f59e0b";
      return "#fb7185";
    };

    const fitBounds = computeFitBounds();
    accMapCam.cam.lastBounds = fitBounds;

    const edgesSvg = visEdges.map((e, idx) => {
      const g = computeEdgeGeom(e.from, e.to);
      if (!g.d) return "";
      const col = edgeColor(e.kind);
      const sw = Math.min(6.2, 1.5 + Math.log2(Math.max(1, Number(e.weight || 1)) + 1) * 0.85).toFixed(2);
      const lbl = String(e.label || "");
      const pillW = Math.max(46, lbl.length * 6.1 + 14);
      const dimmed = isoConnectedEdges && !isoConnectedEdges.has(`${e.from}->${e.to}`);
      return `
        <g class="acc-topo-edge${dimmed ? " acc-topo-dimmed" : ""}" data-eidx="${idx}" data-from="${esc(e.from)}" data-to="${esc(e.to)}">
          <path class="acc-edge-path" d="${g.d}" fill="none" stroke="${col}" stroke-width="${sw}" stroke-opacity="${e.live ? "0.88" : "0.55"}" />
          ${lbl ? `
            <g class="acc-edge-pill" transform="translate(${g.mx},${g.my})">
              <rect x="${-pillW / 2}" y="-9" width="${pillW}" height="17" rx="8" fill="#070d17" stroke="${col}" stroke-opacity="0.72" stroke-width="1" />
              <text x="0" y="3" text-anchor="middle" fill="#e2e8f0" font-size="9.5" font-family="monospace">${esc(lbl)}</text>
            </g>
          ` : ""}
        </g>`;
    }).join("");

    const nodesSvg = Array.from(posMap.values()).map(({ x, y, node }) => {
      if (node.isProbeStack) {
        return `
          <g class="acc-topo-node" data-nid="${esc(node.id)}" transform="translate(${x},${y})">
            <rect class="acc-node-box" width="${cardW}" height="${stackCardH}" rx="6" fill="#231409" stroke="#facc15" stroke-width="1.6" />
            <rect width="4" height="${stackCardH}" rx="2" fill="#facc15" />
            <text x="11" y="19" fill="#fef08a" font-size="10.8" font-weight="800" font-family="monospace">${esc(node.title)}</text>
            <g class="acc-expand-port" data-cid="${esc(node.id)}" data-cact="expand-probes" transform="translate(${cardW - 28},5)">
              <title>Click + to re-expand collapsed probe cards: ${esc(node.subtitle)}</title>
              <rect width="22" height="20" rx="6" fill="#3b2307" stroke="#facc15" stroke-width="1.5" />
              <text x="11" y="14.5" text-anchor="middle" fill="#fef08a" font-size="13" font-weight="900" font-family="ui-monospace,monospace">+</text>
            </g>
          </g>`;
      }

      const isFilterMatch =
        (node.filter_type === "ip" && accessState.ipFilter === node.filter_value) ||
        (node.filter_type === "user" && accessState.userFilter === node.filter_value) ||
        (node.filter_type === "vector" && accessState.vecFilter === node.filter_value);
      const isCardSelected = accessState.selectedCards.has(node.id);
      const isDimmed = isoConnectedNodes && !isoConnectedNodes.has(node.id);
      const inEdges = inMap.get(node.id) || [];
      const outEdges = outMap.get(node.id) || [];
      const hiddenDirectEdges = outEdges.filter((e) => !visIdSet.has(e.to));
      const hiddenCnt = hiddenDirectEdges.length ? countHiddenDownstream(node.id) : 0;
      const cH = fullCardH;
      const isFailedOnly = node.tier === 0 && outEdges.length === 0 && Number(node.fails || 0) > 0;

      const borderCol = (isCardSelected || isFilterMatch)
        ? "#facc15"
        : (node.live
          ? "#00e070"
          : (isFailedOnly
            ? "#ef4444"
            : (node.tier === 0 ? "#38bdf8" : (node.tier === 1 ? "#2dd4bf" : (node.tier === 2 ? "#f59e0b" : "#fb7185")))));
      const bgCol = (isCardSelected || isFilterMatch) ? "#19263b" : (isFailedOnly ? "#190c12" : "#0b121e");
      const maxTitleChars = node.live ? 18 : 23;
      const rawTitle = (isCardSelected ? "✓ " : "") + String(node.title || "");
      const tShort = rawTitle.length > maxTitleChars ? rawTitle.slice(0, maxTitleChars - 1) + "…" : rawTitle;
      const sShort = String(node.subtitle || "").slice(0, 33);
      const mShort = String(node.metrics || "").slice(0, 34);

      // Top-right button:
      //  - Has previous card (inEdges.length > 0): [−] collapses THIS card into its previous card!
      //  - Root card with outgoing children: toggles [−] / [+] on its children.
      //  - Isolated Tier 0 probe (no parent, no child): [−] collapses into the compact [+] probe stack card.
      let topAction = "tuck-self";
      let topLbl = "−";
      let topIsPlus = false;
      let topTip = "Collapse this card into previous card";
      if (inEdges.length === 0 && outEdges.length > 0) {
        if (hiddenDirectEdges.length === outEdges.length) {
          topAction = "expand-kids";
          topLbl = "+";
          topIsPlus = true;
          topTip = "Click + to expand collapsed card(s)";
        } else {
          topAction = "tuck-kids";
          topTip = "Collapse downstream card(s) into this card";
        }
      } else if (inEdges.length === 0 && outEdges.length === 0) {
        topAction = "tuck-self";
        topTip = "Collapse into compact [+] Probe summary card";
      }
      const bx = cardW - 25;
      const liveX = bx - 38;

      // Glowing [+] re-expand badge on the PREVIOUS card's outgoing edge whenever cards are collapsed into it!
      let expandPortSvg = "";
      if (hiddenDirectEdges.length > 0) {
        const hiddenTitles = hiddenDirectEdges.map((e) => nodeById.get(e.to)?.title || e.to).slice(0, 4).join(", ");
        const plusTxt = hiddenCnt > 1 ? `+${hiddenCnt}` : "+";
        const pw = plusTxt.length > 1 ? 28 : 20;
        const portX = mode === "waterfall" ? Math.round(cardW / 2 - pw / 2) : (cardW - Math.floor(pw / 2) + 2);
        const portY = mode === "waterfall" ? (cH - 9) : Math.round(cH / 2 - 10);
        expandPortSvg = `
          <g class="acc-expand-port" data-cid="${esc(node.id)}" data-cact="expand-kids" transform="translate(${portX},${portY})">
            <title>Click + to re-expand ${hiddenCnt} collapsed card(s): ${esc(hiddenTitles)}</title>
            <rect width="${pw}" height="20" rx="10" fill="#3b2307" stroke="#facc15" stroke-width="1.6" />
            <text x="${pw / 2}" y="14" text-anchor="middle" fill="#fef08a" font-size="${plusTxt.length > 1 ? "10.5" : "13"}" font-weight="900" font-family="ui-monospace,monospace">${esc(plusTxt)}</text>
          </g>`;
      }

      return `
        <g class="acc-topo-node${isCardSelected ? " card-selected" : ""}${isDimmed ? " acc-topo-dimmed" : ""}" data-nid="${esc(node.id)}" data-ftype="${esc(node.filter_type)}" data-fval="${esc(node.filter_value)}" transform="translate(${x},${y})">
          <rect class="acc-node-box" width="${cardW}" height="${cH}" rx="6" fill="${bgCol}" stroke="${borderCol}" stroke-width="${(isCardSelected || isFilterMatch) ? "2.4" : "1.3"}" />
          <rect width="4" height="${cH}" rx="2" fill="${borderCol}" />
          ${node.live ? `
            <circle cx="${liveX}" cy="14" r="3.3" fill="#00e070" />
            <text x="${liveX + 6}" y="17.2" fill="#00e070" font-size="8.6" font-weight="800" font-family="monospace">LIVE</text>
          ` : ""}
          <text x="11" y="18" fill="${isCardSelected ? "#fef08a" : "#f8fafc"}" font-size="11.3" font-weight="700" font-family="monospace">${esc(tShort)}</text>
          <text x="11" y="33.5" fill="#94a3b8" font-size="10" font-family="sans-serif">${esc(sShort)}</text>
          <text x="11" y="49.5" fill="${node.fails > 0 ? "#fca5a5" : "#67e8f9"}" font-size="10" font-weight="600" font-family="monospace">${esc(mShort)}</text>
          <g class="acc-collapse-btn" data-cid="${esc(node.id)}" data-cact="${topAction}" transform="translate(${bx},6)">
            <title>${esc(topTip)}</title>
            <rect width="19" height="16" rx="4" fill="${topIsPlus ? "#3b2307" : "#111b2a"}" stroke="${topIsPlus ? "#facc15" : "#3b5b6b"}" stroke-width="1.2" />
            <text x="9.5" y="${topIsPlus ? "12" : "11.5"}" text-anchor="middle" fill="${topIsPlus ? "#fef08a" : "#dae1ea"}" font-size="${topIsPlus ? "11.5" : "11"}" font-weight="800" font-family="ui-monospace,monospace">${topLbl}</text>
          </g>
          ${expandPortSvg}
        </g>`;
    }).join("");

    stage.innerHTML = `
      <svg id="accTopoSvg" xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" style="display:block;width:100%;height:100%;overflow:visible">
        <g id="accBackdropLayer">${backdropSvg}</g>
        <g id="accEdgesLayer">${edgesSvg}</g>
        <line id="accSnapV" x1="0" y1="-50000" x2="0" y2="50000" stroke="#38bdf8" stroke-dasharray="4,4" stroke-width="1" visibility="hidden" />
        <line id="accSnapH" x1="-50000" y1="0" x2="50000" y2="0" stroke="#38bdf8" stroke-dasharray="4,4" stroke-width="1" visibility="hidden" />
        <g id="accNodesLayer">${nodesSvg}</g>
        <rect id="accRubberBand" x="0" y="0" width="0" height="0" fill="rgba(56,189,248,0.15)" stroke="#38bdf8" stroke-width="1.5" stroke-dasharray="5,3" visibility="hidden" pointer-events="none" />
      </svg>`;

    const svg = $("accTopoSvg");
    const snapV = $("accSnapV");
    const snapH = $("accSnapH");
    const rubber = $("accRubberBand");

    accMapCam.cam.autoFit = !!accessState.autoFit;
    if (!accMapCam.cam.init || accessState.autoFit || opts.forceFit) {
      accMapCam.fitToBounds(fitBounds, !!opts.animateFit);
    } else {
      accMapCam.applyNow();
    }

    function executeCollapseAction(cid, cact) {
      if (cact === "expand-probes") {
        for (const p of collapsedIsolatedProbes) accessState.tuckedCards.delete(p.id);
      } else if (cact === "expand-kids") {
        for (const e of (outMap.get(cid) || [])) accessState.tuckedCards.delete(e.to);
      } else if (cact === "tuck-kids") {
        for (const e of (outMap.get(cid) || [])) accessState.tuckedCards.add(e.to);
      } else if (cact === "tuck-self") {
        accessState.tuckedCards.add(cid);
      }
      saveAccessMapPrefs();
      renderAccessTopologySvg(topo, { animateFit: accessState.autoFit });
    }

    svg.querySelectorAll(".acc-collapse-btn, .acc-expand-port").forEach((btn) => {
      btn.addEventListener("mousedown", (e) => e.stopPropagation());
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        executeCollapseAction(btn.dataset.cid, btn.dataset.cact);
      });
    });

    // Cursor-anchored smooth mouse-wheel zoom
    svg.addEventListener("wheel", (e) => accMapCam.wheelZoom(e), { passive: false });

    // Single/multi-card selection, zero-clip group drag with 8px magnetic snap, double-click quick filter, right-click expand/collapse
    svg.querySelectorAll(".acc-topo-node").forEach((el) => {
      const nid = el.dataset.nid;
      el.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        if (nid === PROBE_STACK_ID) {
          executeCollapseAction(nid, "expand-probes");
          return;
        }
        const outEdges = outMap.get(nid) || [];
        const inEdges = inMap.get(nid) || [];
        const hasHiddenOut = outEdges.some((ed) => !visIdSet.has(ed.to));
        if (hasHiddenOut) {
          executeCollapseAction(nid, "expand-kids");
        } else if (inEdges.length > 0 || outEdges.length === 0) {
          executeCollapseAction(nid, "tuck-self");
        } else {
          executeCollapseAction(nid, "tuck-kids");
        }
      });

      el.addEventListener("dblclick", (e) => {
        e.stopPropagation();
        if (nid === PROBE_STACK_ID) {
          executeCollapseAction(nid, "expand-probes");
          return;
        }
        const ft = el.dataset.ftype;
        const fv = el.dataset.fval;
        if (ft === "ip") accessState.ipFilter = accessState.ipFilter === fv ? "ALL" : fv;
        else if (ft === "user") accessState.userFilter = accessState.userFilter === fv ? "ALL" : fv;
        else if (ft === "vector") accessState.vecFilter = accessState.vecFilter === fv ? "ALL" : fv;
        loadAccessTab(false);
      });

      el.addEventListener("mousedown", (e) => {
        if (e.button !== 0 || e.target.closest(".acc-collapse-btn") || e.target.closest(".acc-expand-port")) return;
        e.stopPropagation();
        accMapCam.cancelAnim();
        const startClientX = e.clientX;
        const startClientY = e.clientY;
        const startPt = svgClientPoint(svg, e.clientX, e.clientY);
        const curEntry = posMap.get(nid);
        if (!curEntry) return;

        const movingIds = accessState.selectedCards.has(nid) && accessState.selectedCards.size > 1
          ? Array.from(accessState.selectedCards).filter((id) => posMap.has(id))
          : [nid];
        const movingSet = new Set(movingIds);
        const origMap = {};
        for (const mid of movingIds) {
          const me = posMap.get(mid);
          origMap[mid] = { x: me.x, y: me.y };
        }
        let moved = false;
        accessState.isDragging = true;
        movingIds.forEach((mid) => svg.querySelector(`.acc-topo-node[data-nid="${CSS.escape(mid)}"]`)?.classList.add("dragging"));

        const onMove = (me) => {
          if (Math.abs(me.clientX - startClientX) > 3 || Math.abs(me.clientY - startClientY) > 3) moved = true;
          if (!moved) return;
          const curPt = svgClientPoint(svg, me.clientX, me.clientY);
          const dx = curPt.x - startPt.x;
          const dy = curPt.y - startPt.y;
          let anchorX = Math.round(origMap[nid].x + dx);
          let anchorY = Math.round(origMap[nid].y + dy);

          let snappedX = false;
          let snappedY = false;
          for (const [otherId, op] of posMap.entries()) {
            if (movingSet.has(otherId)) continue;
            if (!snappedX && Math.abs(anchorX - op.x) <= 8) {
              anchorX = op.x;
              snapV.setAttribute("x1", anchorX);
              snapV.setAttribute("x2", anchorX);
              snapV.setAttribute("visibility", "visible");
              snappedX = true;
            }
            if (!snappedY && Math.abs(anchorY - op.y) <= 8) {
              anchorY = op.y;
              snapH.setAttribute("y1", anchorY);
              snapH.setAttribute("y2", anchorY);
              snapH.setAttribute("visibility", "visible");
              snappedY = true;
            }
          }
          if (!snappedX) snapV.setAttribute("visibility", "hidden");
          if (!snappedY) snapH.setAttribute("visibility", "hidden");

          const effDx = anchorX - origMap[nid].x;
          const effDy = anchorY - origMap[nid].y;
          for (const mid of movingIds) {
            const nx = Math.round(origMap[mid].x + effDx);
            const ny = Math.round(origMap[mid].y + effDy);
            const pEntry = posMap.get(mid);
            if (pEntry) {
              pEntry.x = nx;
              pEntry.y = ny;
            }
            savedPos[mid] = { x: nx, y: ny };
            svg.querySelector(`.acc-topo-node[data-nid="${CSS.escape(mid)}"]`)?.setAttribute("transform", `translate(${nx},${ny})`);
          }

          svg.querySelectorAll(".acc-topo-edge").forEach((eg) => {
            if (movingSet.has(eg.dataset.from) || movingSet.has(eg.dataset.to)) {
              const g = computeEdgeGeom(eg.dataset.from, eg.dataset.to);
              const pathEl = eg.querySelector(".acc-edge-path");
              if (pathEl && g.d) pathEl.setAttribute("d", g.d);
              const pillEl = eg.querySelector(".acc-edge-pill");
              if (pillEl) pillEl.setAttribute("transform", `translate(${g.mx},${g.my})`);
            }
          });
        };

        const onUp = (ue) => {
          window.removeEventListener("mousemove", onMove);
          window.removeEventListener("mouseup", onUp);
          accessState.isDragging = false;
          movingIds.forEach((mid) => svg.querySelector(`.acc-topo-node[data-nid="${CSS.escape(mid)}"]`)?.classList.remove("dragging"));
          snapV.setAttribute("visibility", "hidden");
          snapH.setAttribute("visibility", "hidden");

          if (!moved) {
            if (nid === PROBE_STACK_ID) {
              executeCollapseAction(nid, "expand-probes");
              return;
            }
            if (ue.ctrlKey || ue.metaKey || ue.shiftKey) {
              if (accessState.selectedCards.has(nid)) accessState.selectedCards.delete(nid);
              else accessState.selectedCards.add(nid);
            } else {
              if (accessState.selectedCards.size === 1 && accessState.selectedCards.has(nid)) {
                accessState.selectedCards.clear();
                accessState.isolatedCards.clear();
              } else {
                accessState.selectedCards.clear();
                accessState.selectedCards.add(nid);
                if (accessState.isolatedCards.size > 0) {
                  accessState.isolatedCards = new Set([nid]);
                }
              }
            }
            renderAccessTopologySvg(topo);
          } else {
            // Keep camera locked right where user placed the card — zero disappearing or snapping!
            accMapCam.cam.lastBounds = computeFitBounds();
            accMapCam.setAutoFit(false);
            accMapCam.applyNow();
            saveAccessMapPrefs();
          }
        };

        window.addEventListener("mousemove", onMove);
        window.addEventListener("mouseup", onUp);
      });
    });

    // Double-click empty background smoothly auto-fits all cards
    svg.addEventListener("dblclick", (e) => {
      if (!e.target.closest(".acc-topo-node")) {
        accMapCam.fitToBounds(computeFitBounds(), true);
        saveAccessMapPrefs();
      }
    });

    // Empty background: Shift+Drag or ⬚ Select draws rubber-band marquee; plain drag pans camera smoothly at any zoom!
    svg.addEventListener("mousedown", (e) => {
      if (e.button !== 0 || e.target.closest(".acc-topo-node")) return;
      accMapCam.cancelAnim();
      const doBox = accessState.boxSelectMode || e.shiftKey;
      const sx = e.clientX;
      const sy = e.clientY;
      let dragged = false;

      if (doBox) {
        const p0 = svgClientPoint(svg, e.clientX, e.clientY);
        const bm = (me) => {
          if (Math.abs(me.clientX - sx) > 3 || Math.abs(me.clientY - sy) > 3) dragged = true;
          const p1 = svgClientPoint(svg, me.clientX, me.clientY);
          const rx = Math.min(p0.x, p1.x), ry = Math.min(p0.y, p1.y);
          const rw = Math.abs(p1.x - p0.x), rh = Math.abs(p1.y - p0.y);
          rubber.setAttribute("x", rx);
          rubber.setAttribute("y", ry);
          rubber.setAttribute("width", rw);
          rubber.setAttribute("height", rh);
          rubber.setAttribute("visibility", "visible");
        };
        const bu = (ue) => {
          window.removeEventListener("mousemove", bm);
          window.removeEventListener("mouseup", bu);
          rubber.setAttribute("visibility", "hidden");
          if (dragged) {
            const p1 = svgClientPoint(svg, ue.clientX, ue.clientY);
            const rx1 = Math.min(p0.x, p1.x), ry1 = Math.min(p0.y, p1.y);
            const rx2 = Math.max(p0.x, p1.x), ry2 = Math.max(p0.y, p1.y);
            if (!ue.ctrlKey && !ue.metaKey) accessState.selectedCards.clear();
            for (const [id, entry] of posMap.entries()) {
              if (id === PROBE_STACK_ID) continue;
              const h = getCardH(id);
              if (entry.x + cardW >= rx1 && entry.x <= rx2 && entry.y + h >= ry1 && entry.y <= ry2) {
                accessState.selectedCards.add(id);
              }
            }
            renderAccessTopologySvg(topo);
          } else if (accessState.selectedCards.size > 0 || accessState.isolatedCards.size > 0) {
            accessState.selectedCards.clear();
            accessState.isolatedCards.clear();
            renderAccessTopologySvg(topo);
          }
        };
        window.addEventListener("mousemove", bm);
        window.addEventListener("mouseup", bu);
        return;
      }

      const startCx = accMapCam.cam.cx;
      const startCy = accMapCam.cam.cy;
      stage.classList.add("grabbing");
      const pm = (me) => {
        if (Math.abs(me.clientX - sx) > 3 || Math.abs(me.clientY - sy) > 3) dragged = true;
        if (!dragged) return;
        accMapCam.setAutoFit(false);
        accMapCam.cam.cx = startCx - (me.clientX - sx) / accMapCam.cam.zoom;
        accMapCam.cam.cy = startCy - (me.clientY - sy) / accMapCam.cam.zoom;
        accMapCam.applyNow();
      };
      const pu = () => {
        window.removeEventListener("mousemove", pm);
        window.removeEventListener("mouseup", pu);
        stage.classList.remove("grabbing");
        if (dragged) {
          saveAccessMapPrefs();
        } else if (accessState.selectedCards.size > 0 || accessState.isolatedCards.size > 0) {
          accessState.selectedCards.clear();
          accessState.isolatedCards.clear();
          renderAccessTopologySvg(topo);
        }
      };
      window.addEventListener("mousemove", pm);
      window.addEventListener("mouseup", pu);
    });
  }

  // Client Micro-Renderer 2: Stacked Daily / Hourly Activity Timeline SVG (Tight Proportional Height)
  function renderAccessTimelineSvg(tl) {
    const box = $("accTimelineChart");
    if (!box) return;
    const buckets = tl.buckets || [];
    if ($("accTimelineTitle")) {
      $("accTimelineTitle").textContent = tl.granularity === "hour"
        ? "HOURLY AUTHENTICATION & SESSION TIMELINE"
        : "DAILY AUTHENTICATION & SESSION TIMELINE";
    }
    if (!buckets.length) {
      box.innerHTML = `<div class="empty-state" style="padding:18px 8px">No timeline activity in window.</div>`;
      return;
    }

    const w = 520, h = 136;
    const padL = 30, padR = 10, padT = 8, padB = 20;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;

    let maxTot = 4;
    for (const b of buckets) {
      const tot = (b.ssh || 0) + (b.xrdp || 0) + (b.console || 0) + (b.priv || 0) + (b.fail || 0);
      if (tot > maxTot) maxTot = tot;
    }

    const gridSvg = [0, 0.5, 1].map((frac) => {
      const y = Math.round(padT + plotH * (1 - frac));
      const val = Math.round(maxTot * frac);
      return `
        <line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="#192838" stroke-width="1" />
        <text x="${padL - 5}" y="${y + 3}" text-anchor="end" fill="#64748b" font-size="8.8" font-family="monospace">${val}</text>`;
    }).join("");

    const step = plotW / buckets.length;
    const barW = Math.max(3, Math.min(22, step * 0.72));
    const labelEvery = Math.max(1, Math.ceil(buckets.length / 8));

    const segDefs = [
      ["ssh", "#38bdf8"],
      ["xrdp", "#00e070"],
      ["console", "#a78bfa"],
      ["priv", "#f59e0b"],
      ["fail", "#ef4444"],
    ];

    const barsSvg = buckets.map((b, idx) => {
      const xCenter = padL + idx * step + step / 2;
      const xLeft = xCenter - barW / 2;
      let curY = padT + plotH;
      const rects = [];
      for (const [k, col] of segDefs) {
        const v = Number(b[k] || 0);
        if (v <= 0) continue;
        const sh = Math.max(1.5, (v / maxTot) * plotH);
        curY -= sh;
        rects.push(`<rect x="${xLeft.toFixed(1)}" y="${curY.toFixed(1)}" width="${barW.toFixed(1)}" height="${sh.toFixed(1)}" fill="${col}" rx="1" />`);
      }
      const tip = `${b.key} — SSH: ${b.ssh}, XRDP: ${b.xrdp}, Console: ${b.console}, su/sudo: ${b.priv}, Failed: ${b.fail}`;
      const lblSvg = (idx % labelEvery === 0 || idx === buckets.length - 1)
        ? `<text x="${xCenter.toFixed(1)}" y="${h - 6}" text-anchor="middle" fill="#94a3b8" font-size="8.6" font-family="monospace">${esc(b.label)}</text>`
        : "";
      return `
        <g class="acc-tbar-hit" data-bkey="${esc(b.key)}" data-gran="${esc(tl.granularity)}">
          <title>${esc(tip)}</title>
          <rect class="acc-tbar-bg" x="${(padL + idx * step).toFixed(1)}" y="${padT}" width="${step.toFixed(1)}" height="${plotH}" fill="transparent" />
          ${rects.join("")}
          ${lblSvg}
        </g>`;
    }).join("");

    box.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" style="display:block;width:100%;height:auto">${gridSvg}${barsSvg}</svg>`;

    box.querySelectorAll(".acc-tbar-hit").forEach((g) => {
      g.addEventListener("click", () => {
        if (g.dataset.gran !== "day") return;
        const dayStr = g.dataset.bkey;
        const startDt = new Date(`${dayStr}T00:00:00`);
        const endDt = new Date(`${dayStr}T23:59:59`);
        if (isNaN(startDt.getTime())) return;
        accessState.rangePreset = "custom";
        accessState.sinceEpoch = Math.floor(startDt.getTime() / 1000);
        accessState.untilEpoch = Math.floor(endDt.getTime() / 1000);
        if ($("accFromDt")) $("accFromDt").value = `${dayStr}T00:00`;
        if ($("accToDt")) $("accToDt").value = `${dayStr}T23:59`;
        document.querySelectorAll("#accPresetPills button[data-acc-range]").forEach((b) => (b.className = "btn btn-xs"));
        toast(`Zoomed into ${dayStr} (hourly breakdown). Click 30d to zoom back out.`);
        loadAccessTab(false);
      });
    });
  }

  // Client Micro-Renderer 3A: Source IP & Console Attribution Bars
  function renderAccessIpBars(list) {
    const box = $("accIpChart");
    if (!box) return;
    if ($("accIpCountMeta")) $("accIpCountMeta").textContent = `${list.length} source(s)`;
    if (!list.length) {
      box.innerHTML = `<div class="empty-state" style="padding:24px 8px">No source IPs in window.</div>`;
      return;
    }
    let maxVal = 1;
    for (const r of list) {
      const tot = r.ssh + r.xrdp + r.console + r.su + r.sudo + r.fail;
      if (tot > maxVal) maxVal = tot;
    }
    box.innerHTML = list.map((r) => {
      const pct = (v) => ((v / maxVal) * 100).toFixed(1);
      const activeSel = accessState.ipFilter === r.src_ip;
      return `
        <div class="acc-bar-row" data-ip="${esc(r.src_ip)}" style="${activeSel ? "border-color:#facc15" : ""}">
          <div class="acc-bar-top">
            <span><b>${esc(r.display_ip)}</b> <span class="muted">${esc(r.host_label)}</span></span>
            <span>${r.live ? '<span class="badge b-allowed">LIVE</span> ' : ""}<b class="cyan mono">${r.total_ok}</b> <span class="muted mono">login(s)</span></span>
          </div>
          <div class="acc-bar-track">
            ${r.ssh ? `<div class="acc-seg-ssh" style="width:${pct(r.ssh)}%" title="SSH: ${r.ssh}"></div>` : ""}
            ${r.xrdp ? `<div class="acc-seg-xrdp" style="width:${pct(r.xrdp)}%" title="XRDP: ${r.xrdp}"></div>` : ""}
            ${r.console ? `<div class="acc-seg-con" style="width:${pct(r.console)}%" title="Console: ${r.console}"></div>` : ""}
            ${r.su ? `<div class="acc-seg-su" style="width:${pct(r.su)}%" title="su: ${r.su}"></div>` : ""}
            ${r.sudo ? `<div class="acc-seg-sudo" style="width:${pct(r.sudo)}%" title="sudo: ${r.sudo}"></div>` : ""}
            ${r.fail ? `<div class="acc-seg-fail" style="width:${pct(r.fail)}%" title="Failed/Pre-Auth: ${r.fail}"></div>` : ""}
          </div>
          <div class="acc-bar-sub">
            <span>${esc(r.services_summary)}</span>
            <span>${r.fail ? `${r.fail} fail · ` : ""}Last ${(r.last_seen || "").slice(5, 16)}</span>
          </div>
        </div>`;
    }).join("");

    box.querySelectorAll(".acc-bar-row[data-ip]").forEach((row) => {
      row.addEventListener("click", () => {
        const ip = row.dataset.ip;
        accessState.ipFilter = accessState.ipFilter === ip ? "ALL" : ip;
        loadAccessTab(false);
      });
    });
  }

  // Client Micro-Renderer 3B: OS Account & Privilege Escalation Bars
  function renderAccessAccountBars(list) {
    const box = $("accAccountChart");
    if (!box) return;
    if ($("accUserCountMeta")) $("accUserCountMeta").textContent = `${list.length} account(s)`;
    if (!list.length) {
      box.innerHTML = `<div class="empty-state" style="padding:24px 8px">No account activity in window.</div>`;
      return;
    }
    let maxVal = 1;
    for (const u of list) {
      const tot = u.ssh + u.xrdp + u.console + u.su_in + u.sudo_by + u.sudo_in + u.fail;
      if (tot > maxVal) maxVal = tot;
    }
    box.innerHTML = list.map((u) => {
      const pct = (v) => ((v / maxVal) * 100).toFixed(1);
      const direct = u.ssh + u.xrdp + u.console;
      const activeSel = accessState.userFilter === u.user;
      const parts = [];
      if (u.ssh) parts.push(`${u.ssh} SSH`);
      if (u.xrdp) parts.push(`${u.xrdp} XRDP`);
      if (u.console) parts.push(`${u.console} TTY`);
      if (u.su_in) parts.push(`${u.su_in} su-in`);
      if (u.sudo_by) parts.push(`${u.sudo_by} sudo-exec`);
      if (u.sudo_in) parts.push(`${u.sudo_in} root-sudo`);
      return `
        <div class="acc-bar-row" data-user="${esc(u.user)}" style="${activeSel ? "border-color:#facc15" : ""}">
          <div class="acc-bar-top">
            <span><b>${esc(u.user)}</b> <span class="muted mono">${u.uid >= 0 ? `uid=${u.uid}` : ""}</span></span>
            <span>${u.live ? '<span class="badge b-allowed">LIVE</span> ' : ""}<b class="amber mono">${direct + u.su_in}</b> <span class="muted mono">sess</span></span>
          </div>
          <div class="acc-bar-track">
            ${u.ssh ? `<div class="acc-seg-ssh" style="width:${pct(u.ssh)}%"></div>` : ""}
            ${u.xrdp ? `<div class="acc-seg-xrdp" style="width:${pct(u.xrdp)}%"></div>` : ""}
            ${u.console ? `<div class="acc-seg-con" style="width:${pct(u.console)}%"></div>` : ""}
            ${u.su_in ? `<div class="acc-seg-su" style="width:${pct(u.su_in)}%"></div>` : ""}
            ${(u.sudo_by + u.sudo_in) ? `<div class="acc-seg-sudo" style="width:${pct(u.sudo_by + u.sudo_in)}%"></div>` : ""}
            ${u.fail ? `<div class="acc-seg-fail" style="width:${pct(u.fail)}%"></div>` : ""}
          </div>
          <div class="acc-bar-sub">
            <span>${esc(parts.join(" · ") || "Failed attempts only")}</span>
            <span>${u.fail ? `${u.fail} fail` : `Last ${(u.last_seen || "").slice(5, 16)}`}</span>
          </div>
        </div>`;
    }).join("");

    box.querySelectorAll(".acc-bar-row[data-user]").forEach((row) => {
      row.addEventListener("click", () => {
        const usr = row.dataset.user;
        accessState.userFilter = accessState.userFilter === usr ? "ALL" : usr;
        loadAccessTab(false);
      });
    });
  }

  // Client Micro-Renderer 4: Master IP Summary & Chronological Access Ledger Tables
  function renderAccessTablesOnly() {
    const d = accessState.data;
    if (!d) return;
    const q = ($("accTableSearch")?.value || "").trim().toLowerCase();

    const ips = (d.ip_breakdown || []).filter((r) => {
      if (!q) return true;
      return `${r.display_ip} ${r.host_label} ${r.category} ${r.services_summary} ${r.accounts_summary}`.toLowerCase().includes(q);
    });

    if ($("accessIpSummaryTbody")) {
      $("accessIpSummaryTbody").innerHTML = ips.map((r) => `
        <tr>
          <td><b class="cyan">${esc(r.display_ip)}</b></td>
          <td><b>${esc(r.host_label)}</b> · <span class="muted">${esc(r.category)}</span></td>
          <td>${r.live ? '<span class="badge b-allowed">ACTIVE SESSION</span>' : '<span class="badge b-muted">HISTORICAL</span>'}</td>
          <td>${esc(r.services_summary)}</td>
          <td><b>${esc(r.accounts_summary)}</b></td>
          <td>${r.fail > 0 ? `<span class="badge b-blocked">${r.fail} failed / pre-auth</span>` : '<span class="muted">0</span>'}</td>
          <td>${esc(r.first_seen)}</td>
          <td>${esc(r.last_seen)}</td>
        </tr>`).join("") || `<tr><td colspan="8" class="muted" style="text-align:center;padding:24px">No source IPs match filter.</td></tr>`;
    }

    const evs = (d.events || []).filter((e) => {
      if (!q) return true;
      return `${e.ts_iso} ${e.vector} ${e.status} ${e.display_ip} ${e.from_user} ${e.target_user} ${e.tty_or_port} ${e.detail}`.toLowerCase().includes(q);
    });

    if ($("accessEventsTbody")) {
      $("accessEventsTbody").innerHTML = evs.map((e) => {
        const stBadge = e.status === "SUCCESS"
          ? `<span class="badge b-allowed">AUTHENTICATED</span>`
          : (e.status === "RESET" ? `<span class="badge b-flagged">PRE-AUTH RESET</span>` : `<span class="badge b-blocked">AUTH FAILED</span>`);
        const vecBadge = e.vector === "SSH"
          ? `<span class="badge b-lan">SSH · 22</span>`
          : (e.vector === "XRDP"
            ? `<span class="badge b-allowed">XRDP · 3389</span>`
            : (e.vector === "CONSOLE" ? `<span class="badge b-muted">CONSOLE / BMC</span>` : `<span class="badge b-flagged">${esc(e.vector)}</span>`));
        const flowTxt = e.from_user ? `${esc(e.from_user)} → <b>${esc(e.target_user)}</b>` : `<b>${esc(e.target_user)}</b>`;
        return `
          <tr>
            <td>${esc(e.ts_iso)}</td>
            <td>${stBadge}</td>
            <td>${vecBadge}</td>
            <td><b class="cyan">${esc(e.display_ip)}</b></td>
            <td>${flowTxt}</td>
            <td>${esc(e.tty_or_port)}</td>
            <td title="${esc(e.detail)}">${esc(e.detail)}</td>
          </tr>`;
      }).join("") || `<tr><td colspan="7" class="muted" style="text-align:center;padding:24px">No access events match filter.</td></tr>`;
    }

    if ($("accTableMeta")) {
      $("accTableMeta").textContent = accessState.ledgerView === "ip_summary"
        ? `${ips.length} source IP(s)`
        : `${evs.length} event(s) shown (${(d.kpis && d.kpis.total_matched_rows) || evs.length} in window)`;
    }
  }

  function switchAccessLedgerView(mode) {
    accessState.ledgerView = mode;
    $("accIpSummaryWrap")?.classList.toggle("hidden", mode !== "ip_summary");
    $("accEventsWrap")?.classList.toggle("hidden", mode !== "events");
    if ($("btnAccViewIpSum")) $("btnAccViewIpSum").className = "btn btn-xs" + (mode === "ip_summary" ? " btn-cyan" : "");
    if ($("btnAccViewEvents")) $("btnAccViewEvents").className = "btn btn-xs" + (mode === "events" ? " btn-cyan" : "");
    renderAccessTablesOnly();
  }

  document.querySelectorAll("#accPresetPills button[data-acc-range]").forEach((btn) => {
    btn.addEventListener("click", () => applyAccessPresetWindow(btn.dataset.accRange, true));
  });
  $("btnAccApplyDt")?.addEventListener("click", () => {
    const fVal = $("accFromDt")?.value;
    const tVal = $("accToDt")?.value;
    if (!fVal) return toast("Select a Start ('From') date & time.", true);
    const sEp = Math.floor(new Date(fVal).getTime() / 1000);
    const uEp = tVal ? Math.floor(new Date(tVal).getTime() / 1000) : Math.floor(Date.now() / 1000);
    if (isNaN(sEp) || isNaN(uEp) || sEp >= uEp) return toast("Start date/time must be earlier than End date/time.", true);
    accessState.rangePreset = "custom";
    accessState.sinceEpoch = sEp;
    accessState.untilEpoch = uEp;
    document.querySelectorAll("#accPresetPills button[data-acc-range]").forEach((b) => (b.className = "btn btn-xs"));
    loadAccessTab(false);
  });
  $("accIpFilter")?.addEventListener("change", (e) => { accessState.ipFilter = e.target.value; loadAccessTab(false); });
  $("accUserFilter")?.addEventListener("change", (e) => { accessState.userFilter = e.target.value; loadAccessTab(false); });
  $("accVecFilter")?.addEventListener("change", (e) => { accessState.vecFilter = e.target.value; loadAccessTab(false); });
  $("btnAccClearFilters")?.addEventListener("click", () => {
    accessState.ipFilter = "ALL";
    accessState.userFilter = "ALL";
    accessState.vecFilter = "ALL";
    loadAccessTab(false);
  });
  $("btnAccSyncNow")?.addEventListener("click", () => {
    toast("Syncing latest OS auth & session delta via sidecar…");
    loadAccessTab(true);
  });
  document.querySelectorAll("#accLayoutGroup button[data-acc-layout]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const m = btn.dataset.accLayout;
      if (!["flow", "waterfall", "radial"].includes(m)) return;
      accessState.layoutMode = m;
      accessState.autoFit = true;
      accMapCam.setAutoFit(true);
      syncAccessLayoutButtons();
      saveAccessMapPrefs();
      if (accessState.data) renderAccessTopologySvg(accessState.data.topology, { forceFit: true, animateFit: true });
    });
  });

  // Right Single-Graph Dock View Selector & Draggable Vertical Resizer (60fps in-place viewBox update!)
  document.querySelectorAll("#accDockModeGroup button[data-dock-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const v = btn.dataset.dockView;
      if (!["all", "timeline", "ips", "accounts", "ledger"].includes(v)) return;
      accessState.dockView = v;
      applyAccessDockLayout();
      saveAccessMapPrefs();
      accMapCam.onResize();
    });
  });
  $("btnAccToggleDock")?.addEventListener("click", () => {
    accessState.dockHidden = !accessState.dockHidden;
    applyAccessDockLayout();
    saveAccessMapPrefs();
    requestAnimationFrame(() => accMapCam.onResize());
  });
  $("accSplitResizer")?.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    const resizer = $("accSplitResizer");
    const dock = $("accSideDock");
    if (!dock) return;
    const startX = e.clientX;
    const startW = dock.getBoundingClientRect().width;
    accessState.isSplitterResizing = true;
    resizer.classList.add("resizing");
    const onMv = (me) => {
      const nw = Math.max(285, Math.min(Math.floor(window.innerWidth * 0.68), Math.round(startW - (me.clientX - startX))));
      accessState.dockWidth = nw;
      dock.style.flexBasis = `${nw}px`;
      dock.style.width = `${nw}px`;
      accMapCam.onResize();
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMv);
      window.removeEventListener("mouseup", onUp);
      accessState.isSplitterResizing = false;
      resizer.classList.remove("resizing");
      saveAccessMapPrefs();
      accMapCam.onResize();
    };
    window.addEventListener("mousemove", onMv);
    window.addEventListener("mouseup", onUp);
  });

  // Multi-Card Selection & Group Controls on Access Topology Map
  $("btnAccBoxSelect")?.addEventListener("click", () => {
    accessState.boxSelectMode = !accessState.boxSelectMode;
    if (accessState.data) renderAccessTopologySvg(accessState.data.topology);
  });
  $("btnAccIsolateSel")?.addEventListener("click", () => {
    if (!accessState.data) return;
    if (accessState.isolatedCards.size > 0) {
      accessState.isolatedCards.clear();
    } else if (accessState.selectedCards.size > 0) {
      accessState.isolatedCards = new Set(accessState.selectedCards);
    }
    renderAccessTopologySvg(accessState.data.topology);
  });
  $("btnAccAlignRow")?.addEventListener("click", () => {
    const topo = accessState.data && accessState.data.topology;
    if (!topo || accessState.selectedCards.size < 2) return toast("Select 2+ cards to align.");
    const mode = accessState.layoutMode;
    const sp = accessState.nodePositions[mode] || (accessState.nodePositions[mode] = {});
    // Capture current rendered coordinates from DOM transforms if not yet dragged
    const coords = [];
    for (const id of accessState.selectedCards) {
      const el = document.querySelector(`#accTopoSvg .acc-topo-node[data-nid="${CSS.escape(id)}"]`);
      const m = el ? /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute("transform") || "") : null;
      const cur = sp[id] || (m ? { x: Number(m[1]), y: Number(m[2]) } : null);
      if (cur) coords.push({ id, x: cur.x, y: cur.y });
    }
    if (coords.length < 2) return;
    coords.sort((a, b) => a.x - b.x);
    const avgY = Math.round(coords.reduce((s, c) => s + c.y, 0) / coords.length);
    let minNextX = coords[0].x;
    for (const c of coords) {
      const nx = Math.max(minNextX, c.x);
      sp[c.id] = { x: nx, y: avgY };
      minNextX = nx + 252;
    }
    saveAccessMapPrefs();
    renderAccessTopologySvg(topo);
  });
  $("btnAccAlignCol")?.addEventListener("click", () => {
    const topo = accessState.data && accessState.data.topology;
    if (!topo || accessState.selectedCards.size < 2) return toast("Select 2+ cards to align.");
    const mode = accessState.layoutMode;
    const sp = accessState.nodePositions[mode] || (accessState.nodePositions[mode] = {});
    const coords = [];
    for (const id of accessState.selectedCards) {
      const el = document.querySelector(`#accTopoSvg .acc-topo-node[data-nid="${CSS.escape(id)}"]`);
      const m = el ? /translate\(([-\d.]+),\s*([-\d.]+)\)/.exec(el.getAttribute("transform") || "") : null;
      const cur = sp[id] || (m ? { x: Number(m[1]), y: Number(m[2]) } : null);
      if (cur) coords.push({ id, x: cur.x, y: cur.y });
    }
    if (coords.length < 2) return;
    coords.sort((a, b) => a.y - b.y);
    const avgX = Math.round(coords.reduce((s, c) => s + c.x, 0) / coords.length);
    let minNextY = coords[0].y;
    for (const c of coords) {
      const ny = Math.max(minNextY, c.y);
      sp[c.id] = { x: avgX, y: ny };
      minNextY = ny + 74;
    }
    saveAccessMapPrefs();
    renderAccessTopologySvg(topo);
  });
  $("btnAccFoldSel")?.addEventListener("click", () => {
    const topo = accessState.data && accessState.data.topology;
    if (!topo || !accessState.selectedCards.size) return;
    const edges = topo.edges || [];
    const hasParent = new Set(edges.map((e) => e.to));
    for (const id of Array.from(accessState.selectedCards)) {
      if (hasParent.has(id) || !edges.some((e) => e.from === id)) {
        accessState.tuckedCards.add(id);
      } else {
        edges.filter((e) => e.from === id).forEach((e) => accessState.tuckedCards.add(e.to));
      }
    }
    accessState.selectedCards.clear();
    saveAccessMapPrefs();
    renderAccessTopologySvg(topo, { animateFit: accessState.autoFit });
  });
  $("btnAccClearSel")?.addEventListener("click", () => {
    accessState.selectedCards.clear();
    accessState.isolatedCards.clear();
    if (accessState.data) renderAccessTopologySvg(accessState.data.topology);
  });

  $("btnAccFoldFailed")?.addEventListener("click", () => {
    const topo = accessState.data && accessState.data.topology;
    if (!topo) return;
    const outIds = new Set((topo.edges || []).map((e) => e.from));
    const failedLeaves = (topo.nodes || []).filter((n) => n.tier === 0 && !outIds.has(n.id));
    if (!failedLeaves.length) return toast("No failed-only probe IPs in current window.");
    const allAlreadyTucked = failedLeaves.every((n) => accessState.tuckedCards.has(n.id));
    for (const n of failedLeaves) {
      if (allAlreadyTucked) accessState.tuckedCards.delete(n.id);
      else accessState.tuckedCards.add(n.id);
    }
    saveAccessMapPrefs();
    renderAccessTopologySvg(topo, { animateFit: accessState.autoFit });
    toast(allAlreadyTucked ? "Expanded failed-only source IP cards." : `Collapsed ${failedLeaves.length} failed-only probe card(s) into [+] summary pill.`);
  });
  $("btnAccCollapseAll")?.addEventListener("click", () => {
    const topo = accessState.data && accessState.data.topology;
    if (!topo) return;
    for (const n of (topo.nodes || [])) {
      if (n.tier >= 2) accessState.tuckedCards.add(n.id);
    }
    saveAccessMapPrefs();
    renderAccessTopologySvg(topo, { animateFit: accessState.autoFit });
    toast("Collapsed Accounts & Privilege cards into Entry Vectors — click + on Entry Vectors to expand.");
  });
  $("btnAccExpandAll")?.addEventListener("click", () => {
    accessState.tuckedCards.clear();
    saveAccessMapPrefs();
    if (accessState.data) renderAccessTopologySvg(accessState.data.topology, { animateFit: accessState.autoFit });
    toast("Expanded all collapsed topology cards.");
  });
  $("btnAccResetLayout")?.addEventListener("click", () => {
    accessState.nodePositions[accessState.layoutMode] = {};
    accessState.autoFit = true;
    accMapCam.setAutoFit(true);
    saveAccessMapPrefs();
    if (accessState.data) renderAccessTopologySvg(accessState.data.topology, { forceFit: true, animateFit: true });
    toast("Reset topology card positions & smoothly fitted to screen.");
  });
  $("btnAccFit")?.addEventListener("click", () => {
    accessState.autoFit = true;
    accMapCam.setAutoFit(true);
    saveAccessMapPrefs();
    if (accessState.data && accMapCam.cam.lastBounds) {
      accMapCam.fitToBounds(accMapCam.cam.lastBounds, true);
    } else if (accessState.data) {
      renderAccessTopologySvg(accessState.data.topology, { forceFit: true, animateFit: true });
    }
  });
  $("btnAccZoomIn")?.addEventListener("click", () => {
    accMapCam.stepZoom(+10);
    saveAccessMapPrefs();
  });
  $("btnAccZoomOut")?.addEventListener("click", () => {
    accMapCam.stepZoom(-10);
    saveAccessMapPrefs();
  });
  $("btnAccZoom100")?.addEventListener("click", () => {
    accMapCam.zoomTo100();
    saveAccessMapPrefs();
  });
  $("btnAccExportSvg")?.addEventListener("click", () => {
    const svg = $("accTopoSvg");
    if (!svg) return toast("No topology graph rendered yet.", true);
    const blob = new Blob([svg.outerHTML], { type: "image/svg+xml" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `securepc-access-topology-${Date.now()}.svg`;
    a.click();
  });

  // Pop-Out Resizable Multi-Monitor Live Map Window (?popout=access|forensics)
  function activateInlinePopoutMode(kind) {
    state.popoutMode = kind;
    state.inlinePopoutActive = true;
    document.body.classList.add("popout-map-mode", `popout-${kind}`);
    $("popoutTopBar")?.classList.remove("hidden");
    $("popoutAccessQuickRange")?.classList.toggle("hidden", kind !== "access");
    if ($("popoutTitle")) {
      $("popoutTitle").textContent = kind === "forensics"
        ? "SECUREPC — LIVE PROCESS FORENSICS FLOW MAP"
        : "SECUREPC — LIVE ACCESS TOPOLOGY & PRIVILEGE MAP";
    }
    switchTab(kind === "access" ? "forensics" : kind);
    if (typeof switchForensicsSub === "function") {
      switchForensicsSub(kind === "access" ? "local" : "network");
    }
    setTimeout(() => {
      if (kind === "access" && accessState.data) renderAccessTopologySvg(accessState.data.topology);
      if (kind === "forensics" && state.forensicReport) renderFlowGraph(state.forensicReport);
    }, 60);
  }

  function openPopoutMapWindow(kind, extraQuery = "") {
    const url = `/?popout=${encodeURIComponent(kind)}${extraQuery}#${encodeURIComponent(kind)}`;
    const winName = kind === "forensics" ? "SecurePCForensicsMapWindow" : "SecurePCAccessMapWindow";
    const features = "popup=yes,width=1480,height=920,left=60,top=45,resizable=yes,scrollbars=no";
    const w = window.open(url, winName, features);
    if (w) {
      try { w.focus(); } catch (_) {}
      toast("Opened resizable Live Map window — drag it to any screen; stays live-updating until closed.");
    } else {
      // Fallback to in-window full-screen map mode if browser blocked popup
      activateInlinePopoutMode(kind);
    }
  }

  $("btnAccPopout")?.addEventListener("click", () => openPopoutMapWindow("access"));
  $("btnPopoutFullscreen")?.addEventListener("click", () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  });
  $("btnPopoutClose")?.addEventListener("click", () => {
    if (state.inlinePopoutActive) {
      state.inlinePopoutActive = false;
      state.popoutMode = "";
      document.body.classList.remove("popout-map-mode", "popout-access", "popout-forensics");
      $("popoutTopBar")?.classList.add("hidden");
      setTimeout(() => {
        if (accessState.data && state.activeTab === "access") renderAccessTopologySvg(accessState.data.topology);
        if (state.forensicReport && state.activeTab === "forensics") renderFlowGraph(state.forensicReport);
      }, 50);
      return;
    }
    window.close();
    // If window was opened directly as a tab rather than window.open, exit popout mode cleanly
    setTimeout(() => {
      if (!window.closed) {
        window.location.replace(`/#${state.popoutMode || "access"}`);
      }
    }, 150);
  });
  document.querySelectorAll("#popoutAccessQuickRange button[data-pop-range]").forEach((btn) => {
    btn.addEventListener("click", () => {
      applyAccessPresetWindow(btn.dataset.popRange, true);
      syncAccessLayoutButtons();
    });
  });
  $("btnPopoutSync")?.addEventListener("click", () => {
    if (state.popoutMode === "forensics" && state.forensicReport?.target?.pid > 0) {
      loadForensics(state.forensicReport.target.pid, "", true);
    } else {
      loadAccessTab(true);
    }
  });

  // Map keyboard shortcuts (+/=, -, 0, F to Fit, Escape to clear selection) when not typing in form controls
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (accessState.selectedCards.size > 0 || accessState.isolatedCards.size > 0 || accessState.boxSelectMode) {
        accessState.selectedCards.clear();
        accessState.isolatedCards.clear();
        accessState.boxSelectMode = false;
        if (accessState.data && (state.activeTab === "access" || state.popoutMode === "access")) {
          renderAccessTopologySvg(accessState.data.topology);
        }
      }
      if (state.fgSelectedCards.size > 0 || state.fgBoxSelectMode) {
        state.fgSelectedCards.clear();
        state.fgBoxSelectMode = false;
        if (state.forensicReport && (state.activeTab === "forensics" || state.popoutMode === "forensics")) {
          renderFlowGraph(state.forensicReport);
        }
      }
      return;
    }

    const tag = (e.target && e.target.tagName) ? e.target.tagName.toUpperCase() : "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.ctrlKey || e.metaKey || e.altKey) return;
    if (!$("modalBackdrop")?.classList.contains("hidden")) return;

    const onAccess = state.activeTab === "access" || state.popoutMode === "access";
    const onForensics = (state.activeTab === "forensics" || state.popoutMode === "forensics") && !!state.forensicReport;
    if (!onAccess && !onForensics) return;

    const activeCam = onAccess ? accMapCam : fgMapCam;
    if (e.key === "+" || e.key === "=") {
      e.preventDefault();
      activeCam.stepZoom(+10);
      if (onAccess) saveAccessMapPrefs();
    } else if (e.key === "-" || e.key === "_") {
      e.preventDefault();
      activeCam.stepZoom(-10);
      if (onAccess) saveAccessMapPrefs();
    } else if (e.key === "0") {
      e.preventDefault();
      activeCam.zoomTo100();
      if (onAccess) saveAccessMapPrefs();
    } else if (e.key === "f" || e.key === "F") {
      e.preventDefault();
      if (activeCam.cam.lastBounds) activeCam.fitToBounds(activeCam.cam.lastBounds, true);
      if (onAccess) saveAccessMapPrefs();
    }
  });

  // In-place 60fps ResizeObserver: updates camera viewBox WITHOUT destroying or flickering SVG DOM!
  if (typeof ResizeObserver !== "undefined") {
    const ro = new ResizeObserver(() => {
      if (accessState.isDragging || state.fgIsDragging) return;
      if (state.activeTab === "access" || state.popoutMode === "access") {
        accMapCam.onResize();
      }
      if ((state.activeTab === "forensics" || state.popoutMode === "forensics") && state.forensicReport) {
        fgMapCam.onResize();
      }
    });
    if ($("accTopoStage")) ro.observe($("accTopoStage"));
    if ($("flowGraphStage")) ro.observe($("flowGraphStage"));
  }

  $("btnAccViewIpSum")?.addEventListener("click", () => switchAccessLedgerView("ip_summary"));
  $("btnAccViewEvents")?.addEventListener("click", () => switchAccessLedgerView("events"));
  $("accTableSearch")?.addEventListener("input", renderAccessTablesOnly);

  // Live Timer: updates continuously in Pop-Out Map Window (even on a separate monitor!)
  // or when #pane-access is the active visible tab; skips while user is actively dragging/resizing.
  setInterval(() => {
    if (accessState.isDragging || accessState.isSplitterResizing || state.fgIsDragging) return;
    if (state.popoutMode === "access") {
      loadAccessTab(false);
    } else if (state.popoutMode === "forensics" && state.forensicReport?.target?.pid > 0) {
      loadForensics(state.forensicReport.target.pid, "", true);
    } else if (state.activeTab === "access" && !document.hidden && $("accLiveToggle")?.checked) {
      loadAccessTab(false);
    }
  }, 5000);

  // Coalesced Live Table Scheduler (prevents background SSE packet bursts from thrashing DOM when viewing other tabs)
  let liveTableRafTimer = null;
  function scheduleLiveTableRender() {
    if ($("livePause")?.checked || document.hidden || state.activeTab !== "live") return;
    if (liveTableRafTimer) return;
    liveTableRafTimer = setTimeout(() => {
      liveTableRafTimer = null;
      if (!$("livePause")?.checked && state.activeTab === "live") {
        renderLiveTable();
      }
    }, 180);
  }

  // Bootstrap + SSE (supports ?popout=access|forensics standalone resizable live map window)
  async function init() {
    initSortableMovableTables();
    syncIgnoreRulesQuiet();

    const urlParams = new URLSearchParams(location.search);
    const popKind = (urlParams.get("popout") || "").trim().toLowerCase();
    if (popKind === "access" || popKind === "forensics") {
      state.popoutMode = popKind;
      document.body.classList.add("popout-map-mode", `popout-${popKind}`);
      $("popoutTopBar")?.classList.remove("hidden");
      $("popoutAccessQuickRange")?.classList.toggle("hidden", popKind !== "access");
      document.title = popKind === "forensics"
        ? "SecurePC — Live Process Forensics Flow Map"
        : "SecurePC — Live Access Topology & Privilege Map";
      if ($("popoutTitle")) $("popoutTitle").textContent = document.title.toUpperCase();
      switchTab("forensics");
      if (popKind === "forensics") {
        switchForensicsSub("network");
        const qPid = Number(urlParams.get("pid") || 0);
        if (qPid > 0) {
          if ($("forensicsPidInput")) $("forensicsPidInput").value = String(qPid);
          state.fgAutoFit = true;
          await loadForensics(qPid);
        }
      } else {
        switchForensicsSub("local");
        accessState.autoFit = true;
        accMapCam.setAutoFit(true);
        await loadAccessTab(false);
      }
      return;
    }

    const validTabs = ["live", "lan", "blocked", "whitelist", "ignored", "scanner", "policy", "forensics", "llm", "access", "privesc", "hardening", "settings", "about"];
    const hash = (location.hash || "").replace("#", "");
    if (validTabs.includes(hash)) switchTab(hash);
    window.addEventListener("hashchange", () => {
      const h = (location.hash || "").replace("#", "");
      if (!state.popoutMode && validTabs.includes(h) && state.activeTab !== h) switchTab(h);
    });

    const [liveRes, lanRes] = await Promise.all([apiGet("/api/v1/live?limit=200"), apiGet("/api/v1/lan?limit=100")]);
    if (lanRes.ok) {
      const nic = (lanRes.data.interfaces || []).find((i) => i.kind === "lan-nic") || (lanRes.data.interfaces || [])[0];
      if (nic && nic.ipv4 && nic.ipv4.length) $("chipNic").textContent = `NIC · ${nic.name} · ${nic.ipv4[0]}`;
    }
    if (liveRes.ok) {
      state.liveEvents = liveRes.data.events || [];
      state.rates = liveRes.data.rates || [];
      renderStatus(liveRes.data.status);
      if (!state.activeTab || state.activeTab === "live") renderLiveTable();
      drawSparkline();
      populateObservedProcesses();
    }
    // Non-blocking initial TLS 1.3 3-provider WAN Quorum + offline City/State lookup
    apiGet("/api/v1/wan_probe").then((wr) => {
      if (wr && wr.ok && wr.data && $("chipWan")) {
        $("chipWan").textContent = `WAN · ${wr.data.display || "Offline / Local"}`;
      }
    }).catch(() => {});

    // Deep-link sub-page & map focus parameters (?fsub=heatmaps&hm=world&zoom_cc=US, ?lsub=decisions, ?ssub=llm, ?folder_modal=1)
    const qFsub = (urlParams.get("fsub") || "").trim();
    const qHm = (urlParams.get("hm") || "").trim();
    const qZoomCc = (urlParams.get("zoom_cc") || "").trim().toUpperCase();
    const qLsub = (urlParams.get("lsub") || "").trim();
    const qSsub = (urlParams.get("ssub") || "").trim();
    if (qHm) v3.hmMode = qHm;
    if (qFsub) {
      switchTab("forensics");
      switchForensicsSub(qFsub);
      if (qFsub === "heatmaps" && qZoomCc) {
        setTimeout(() => focusCountrySubnational(qZoomCc), 350);
      }
    }
    if (qLsub) {
      switchTab("llm");
      await loadLlmWorkspace();
      switchLlmSub(qLsub);
    }
    if (qSsub) {
      switchTab("settings");
      document.querySelector(`#pane-settings .subtab-btn[data-ssub="${qSsub}"]`)?.click();
    }

    const es = new EventSource("/api/v1/stream");
    es.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === "hello" || msg.type === "heartbeat") {
          renderStatus(msg.status);
          if (msg.rate) {
            state.rates.push(msg.rate);
            if (state.rates.length > 60) state.rates.shift();
            if (!document.hidden) drawSparkline();
          }
        } else if (msg.type === "event" && msg.event) {
          state.liveEvents.unshift(msg.event);
          if (state.liveEvents.length > 350) state.liveEvents.pop();
          scheduleLiveTableRender();
        }
      } catch (_) {}
    };
  }

  // ============================================================================
  // SECUREPC v3.0.1 — WINSECUREPC v2.0.5 1:1 PARITY CONTROLLER
  // (4-Sub-Page Forensics, World/State/City Atlas Zoom, Cross-Map Right-Click,
  //  Data Tracker Column Resizers, PNG Folder Picker, LLM & Non-Wiping Settings)
  // ============================================================================

  const v3 = {
    fSub: "network",
    lSub: "director",
    sSub: "display",
    fSinceEpoch: 0,
    useUtc: true,
    fontPx: 12.5,
    trackerRows: [],
    hmMode: "world",
    hmActorFilter: "",
    hmSelectedDay: "",
    hmData: null,
    worldAtlas: null,
    countryDetailsCache: {},
    focusedCountryIso: "",
    worldViewBox: [-180, -60, 360, 145],
    llmData: null,
    llmDecFilter: "ALL",
    commsLoadedOnce: false,
    llmSettingsLoadedOnce: false,
    folderPickerMode: "screenshot", // screenshot | gguf
    pendingPngDataUrl: "",
  };

  async function apiIpcOp(op, params = {}) {
    const headers = { "Content-Type": "application/json" };
    const csrf = getCookie("spc_csrf");
    if (csrf) headers["X-SecurePC-CSRF"] = csrf;
    try {
      const res = await fetch("/api/v1/ipc_op", {
        method: "POST",
        credentials: "same-origin",
        headers,
        body: JSON.stringify({ op, params }),
      });
      return await res.json();
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  }

  function fmtByteSize(b) {
    const n = Number(b || 0);
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GB";
    if (n >= 1048576) return (n / 1048576).toFixed(2) + " MB";
    if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
    return n + " B";
  }

  function fmtV3Timestamp(tsIso, tsEpoch) {
    let d = null;
    if (tsEpoch && Number(tsEpoch) > 0) {
      d = new Date(Number(tsEpoch) * 1000);
    } else if (tsIso) {
      const parsed = new Date(tsIso);
      if (!isNaN(parsed.getTime())) d = parsed;
    }
    if (!d) return String(tsIso || "").replace("T", " ").slice(0, 19);
    if (v3.useUtc) {
      return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
    }
    const pad = (x) => String(x).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  // --- 2nd Banner Controls: Stacked Pause Row Updates & Red Octagon BLOCK ---
  $("deckPauseUpdates")?.addEventListener("change", () => {
    const on = !!$("deckPauseUpdates").checked;
    if ($("livePause")) $("livePause").checked = on;
    toast(on ? "Paused live table row updates." : "Resumed live table row updates.");
  });
  $("livePause")?.addEventListener("change", () => {
    if ($("deckPauseUpdates")) $("deckPauseUpdates").checked = !!$("livePause").checked;
  });
  $("btnBlockTrafficOctagon")?.addEventListener("click", async () => {
    const currentlyLocked = $("btnBlockTrafficOctagon").classList.contains("lockdown-active");
    if (!currentlyLocked && !confirm("Activate instant <50ms Emergency External Traffic Lockdown? (Active local LAN, Tailscale & SSH/XRDP administrative sessions remain permitted.)")) return;
    const res = await apiAction("emergency-lockdown", ["toggle"]);
    const stRes = await apiGet("/api/v1/status");
    if (stRes.ok) renderStatus(stRes.data);
    if (res && res.ok) {
      toast(currentlyLocked ? "Released Emergency Traffic Lockdown." : "EMERGENCY BLOCK ACTIVE — External traffic locked down in kernel firewall.");
    }
  });

  // --- Global Right-Click Context Menu ---
  function hideSpcContextMenu() {
    $("spcContextMenu")?.classList.add("hidden");
  }
  window.addEventListener("click", hideSpcContextMenu);
  window.addEventListener("blur", hideSpcContextMenu);

  function showSpcContextMenu(clientX, clientY, headerTitle, items) {
    const menu = $("spcContextMenu");
    if (!menu) return;
    menu.innerHTML = `<div class="spc-ctx-hdr">${esc(headerTitle)}</div>` +
      items.map((it, idx) => `<button type="button" class="spc-ctx-item" data-cidx="${idx}">${esc(it.label)}</button>`).join("");
    menu.classList.remove("hidden");
    const vw = window.innerWidth, vh = window.innerHeight;
    menu.style.left = Math.min(clientX, vw - 270) + "px";
    menu.style.top = Math.min(clientY, vh - (items.length * 36 + 44)) + "px";
    menu.querySelectorAll(".spc-ctx-item").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        hideSpcContextMenu();
        const fn = items[Number(btn.dataset.cidx)]?.onClick;
        if (fn) fn();
      });
    });
  }

  function pivotToNetworkTrafficFlow({ pid = 0, actor = "", target = "" }) {
    switchTab("forensics");
    switchForensicsSub("network");
    let chosenPid = Number(pid || 0);
    if (!chosenPid && actor) {
      const hit = state.liveEvents.find((e) =>
        String(e.software || "").toLowerCase().includes(actor.toLowerCase()) ||
        String(e.service || "").toLowerCase().includes(actor.toLowerCase())
      );
      if (hit && hit.pid > 0) chosenPid = hit.pid;
    }
    if (!chosenPid && target) {
      const hit2 = state.liveEvents.find((e) =>
        String(e.dst_ip || "") === target || String(e.domain || "").toLowerCase().includes(target.toLowerCase())
      );
      if (hit2 && hit2.pid > 0) chosenPid = hit2.pid;
    }
    if (chosenPid > 0) {
      if ($("forensicsPidInput")) $("forensicsPidInput").value = String(chosenPid);
      if ($("observedProcSelect")) $("observedProcSelect").value = String(chosenPid);
      loadForensics(chosenPid);
      toast(`Opened Network Traffic Analysis & full process lineage for PID ${chosenPid}${target ? ` (${target})` : ""}.`);
    } else {
      if ($("observedProcSelect")) $("observedProcSelect").value = "__ALL_BROWSERS__";
      loadForensics(-99, "__ALL_BROWSERS__");
      toast(`Opened Unified Multi-Browser & Process Traffic Lineage${target ? ` for ${target}` : ""}.`);
    }
  }

  // --- Forensics 4-Sub-Page Switcher & Timeframe Strip ---
  function switchForensicsSub(subName) {
    v3.fSub = subName;
    document.querySelectorAll("#pane-forensics .subtab-btn[data-fsub]").forEach((b) => {
      const act = b.dataset.fsub === subName;
      b.classList.toggle("active", act);
      b.setAttribute("aria-selected", String(act));
    });
    document.querySelectorAll("#pane-forensics > .subpage-pane").forEach((p) => {
      p.classList.toggle("active", p.id === `fsub-${subName}`);
    });
    if (subName === "network" && !state.forensicReport) {
      loadForensics(-99, "__ALL_BROWSERS__");
    } else if (subName === "local") {
      loadAccessTab(false);
    } else if (subName === "tracker") {
      loadDataTracker();
    } else if (subName === "heatmaps") {
      loadForensicHeatmaps();
    }
  }
  window._spcSwitchForensicsSub = switchForensicsSub;
  window._spcOnEnterForensics = () => switchForensicsSub(v3.fSub || "network");

  document.querySelectorAll("#pane-forensics .subtab-btn[data-fsub]").forEach((btn) => {
    btn.addEventListener("click", () => switchForensicsSub(btn.dataset.fsub));
  });
  document.querySelectorAll("#pane-forensics button[data-ftf]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#pane-forensics button[data-ftf]").forEach((b) => b.classList.toggle("btn-cyan", b === btn));
      const tf = btn.dataset.ftf;
      const nowS = Math.floor(Date.now() / 1000);
      const mapS = { all: 0, "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400 };
      v3.fSinceEpoch = mapS[tf] ? (nowS - mapS[tf]) : 0;
      if (v3.fSub === "tracker") loadDataTracker();
      if (v3.fSub === "heatmaps") loadForensicHeatmaps();
    });
  });

  $("btnAllBrowsersMap")?.addEventListener("click", () => {
    if ($("observedProcSelect")) $("observedProcSelect").value = "__ALL_BROWSERS__";
    if ($("forensicsPidInput")) $("forensicsPidInput").value = "";
    loadForensics(-99, "__ALL_BROWSERS__");
  });

  $("btnFgLlmAnalyze")?.addEventListener("click", async () => {
    const tgt = state.forensicReport?.target?.comm || "Selected Process";
    switchTab("llm");
    switchLlmSub("director");
    if ($("llmTargetFocusInput")) $("llmTargetFocusInput").value = String(state.forensicReport?.target?.pid || tgt);
    if ($("llmQuestionInput")) $("llmQuestionInput").value = `Analyze process lineage, ELF binary trust & network endpoints for ${tgt}`;
    await runLlmSweepNow();
  });

  // --- Data Tracker (Deduplicated Columns + Manual Drag Resize + Double-Click Auto-Size) ---
  let trackerResizersReady = false;
  function initDataTrackerColumnResizers() {
    if (trackerResizersReady) return;
    const tbl = $("dataTrackerTable");
    if (!tbl) return;
    trackerResizersReady = true;
    const ths = tbl.querySelectorAll("thead th");
    ths.forEach((th, colIdx) => {
      const handle = document.createElement("div");
      handle.className = "col-resizer";
      handle.title = "Drag to resize column · Double-click to auto-fit column width";
      th.appendChild(handle);

      handle.addEventListener("mousedown", (e) => {
        e.preventDefault();
        e.stopPropagation();
        const startX = e.clientX;
        const startW = th.getBoundingClientRect().width;
        handle.classList.add("resizing");
        const onMove = (me) => {
          const nw = Math.max(54, Math.round(startW + (me.clientX - startX)));
          th.style.width = nw + "px";
        };
        const onUp = () => {
          handle.classList.remove("resizing");
          window.removeEventListener("mousemove", onMove);
          window.removeEventListener("mouseup", onUp);
        };
        window.addEventListener("mousemove", onMove);
        window.addEventListener("mouseup", onUp);
      });

      handle.addEventListener("dblclick", (e) => {
        e.preventDefault();
        e.stopPropagation();
        const cvs = document.createElement("canvas");
        const ctx = cvs.getContext("2d");
        ctx.font = "600 12.5px ui-monospace, monospace";
        let maxW = ctx.measureText(th.textContent.trim()).width + 26;
        tbl.querySelectorAll("tbody tr").forEach((tr) => {
          const td = tr.children[colIdx];
          if (td) {
            const w = ctx.measureText(td.textContent.trim()).width + 24;
            if (w > maxW) maxW = w;
          }
        });
        th.style.width = Math.max(58, Math.min(420, Math.ceil(maxW))) + "px";
        toast(`Auto-sized column '${th.textContent.trim()}' to ${Math.ceil(maxW)}px.`);
      });
    });
  }

  async function loadDataTracker() {
    initDataTrackerColumnResizers();
    const qs = v3.fSinceEpoch > 0 ? `?since_epoch=${v3.fSinceEpoch}` : "";
    const res = await apiGet(`/api/v1/data_tracker${qs}`);
    if (!res.ok || !res.data) return;
    v3.trackerRows = res.data.rows || [];
    if ($("dtTotalsBadge")) {
      $("dtTotalsBadge").textContent =
        `Down: ${fmtByteSize(res.data.total_down_bytes)} · Up: ${fmtByteSize(res.data.total_up_bytes)} · Total: ${fmtByteSize(res.data.total_bytes)}`;
    }
    renderDataTrackerRows();
  }

  function renderDataTrackerRows() {
    const q = ($("dtSearchInput")?.value || "").trim().toLowerCase();
    const rows = v3.trackerRows.filter((r) => {
      if (!q) return true;
      return `${r.process} ${r.service} ${r.domain} ${r.remote_ip} ${r.city_state} ${r.cc} ${r.peer_mac} ${r.interface_display}`.toLowerCase().includes(q);
    });
    if ($("dtRowMeta")) $("dtRowMeta").textContent = `${rows.length} tracked flow(s)`;
    const tb = $("dataTrackerTbody");
    if (!tb) return;
    tb.innerHTML = rows.map((r, idx) => {
      const vBadge = r.verdict === "BLOCKED"
        ? '<span class="badge b-blocked">BLOCKED</span>'
        : (r.verdict === "FLAGGED" ? '<span class="badge b-flagged">LOGGED</span>' : '<span class="badge b-allowed">ALLOWED</span>');
      const loc = r.city_state ? `${r.city_state} (${r.cc})` : r.cc;
      return `<tr data-dtidx="${idx}">
        <td class="mono">${esc(fmtV3Timestamp(r.ts_iso, r.ts_epoch))}</td>
        <td class="mono cyan">${esc(r.interface_display)}</td>
        <td>${esc(r.direction === "INBOUND" ? "IN" : "OUT")}</td>
        <td><b>${esc(r.process)}</b> <span class="muted mono">(${r.pid})</span></td>
        <td class="mono">${esc(r.port_proto)}</td>
        <td>${esc(r.domain)}</td>
        <td class="mono">${esc(r.remote_ip)}</td>
        <td>${esc(loc)}</td>
        <td class="mono muted">${esc(r.peer_mac)}</td>
        <td class="num-col emerald">${r.metered ? esc(fmtByteSize(r.down_bytes)) : "—"}</td>
        <td class="num-col cyan">${r.metered ? esc(fmtByteSize(r.up_bytes)) : "—"}</td>
        <td class="num-col"><b>${r.metered ? esc(fmtByteSize(r.total_bytes)) : esc(r.meter_note || "0 B")}</b></td>
        <td class="num-col">${r.speed_bps > 0 ? esc(fmtBytes(r.speed_bps)) : "—"}</td>
        <td>${vBadge}</td>
      </tr>`;
    }).join("") || `<tr><td colspan="14" class="muted" style="text-align:center;padding:26px">No metered transfers in selected window.</td></tr>`;

    tb.querySelectorAll("tr[data-dtidx]").forEach((tr) => {
      const row = rows[Number(tr.dataset.dtidx)];
      tr.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        showSpcContextMenu(e.clientX, e.clientY, `${row.process} → ${row.domain !== "—" ? row.domain : row.remote_ip}`, [
          { label: "◈ Inspect Process Flow in Network Traffic Analysis", onClick: () => pivotToNetworkTrafficFlow({ pid: row.pid, actor: row.process, target: row.remote_ip }) },
          { label: "🌍 View Actor on World Country Callout Map", onClick: () => pivotActorToHeatmap(row.process, "world") },
          { label: "🛑 Quick Block Remote IP / Domain", onClick: () => apiAction("block", [row.domain !== "—" ? row.domain : row.remote_ip]) },
        ]);
      });
    });
  }
  $("dtSearchInput")?.addEventListener("input", renderDataTrackerRows);
  $("btnRefreshTracker")?.addEventListener("click", loadDataTracker);

  // --- 4-Mode Forensic Heatmaps (World/State/City Zoom + Calendar/24h + Actors + Blue-Team Exposure) ---
  function pivotActorToHeatmap(actorName, targetMode) {
    v3.hmActorFilter = actorName || "";
    v3.hmMode = targetMode || "world";
    switchTab("forensics");
    switchForensicsSub("heatmaps");
  }

  function syncHeatmapToolbar() {
    document.querySelectorAll("#hmModeBtns button[data-hm-mode]").forEach((b) => {
      b.classList.toggle("btn-cyan", b.dataset.hmMode === v3.hmMode);
    });
    $("hmActorsChkWrap")?.classList.toggle("hidden", v3.hmMode !== "actors");
    $("btnWorldResetZoom")?.classList.toggle("hidden", v3.hmMode !== "world");
    $("hmActorFilterBadge")?.classList.toggle("hidden", !v3.hmActorFilter);
    if ($("hmActorFilterLbl")) $("hmActorFilterLbl").textContent = v3.hmActorFilter;
  }

  document.querySelectorAll("#hmModeBtns button[data-hm-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      v3.hmMode = btn.dataset.hmMode;
      syncHeatmapToolbar();
      renderActiveHeatmap();
    });
  });
  $("btnClearHmActor")?.addEventListener("click", () => {
    v3.hmActorFilter = "";
    loadForensicHeatmaps();
  });
  $("hmChkServices")?.addEventListener("change", loadForensicHeatmaps);
  $("hmChkProcesses")?.addEventListener("change", loadForensicHeatmaps);
  $("btnRefreshHeatmaps")?.addEventListener("click", loadForensicHeatmaps);
  $("btnWorldResetZoom")?.addEventListener("click", () => {
    v3.focusedCountryIso = "";
    v3.worldViewBox = [-180, -60, 360, 145];
    renderActiveHeatmap();
  });
  $("btnHeatmapPopout")?.addEventListener("click", () => {
    const el = $("heatmapStageCard");
    if (el && el.requestFullscreen) el.requestFullscreen().catch(() => {});
  });

  async function ensureWorldAtlasLoaded() {
    if (v3.worldAtlas) return v3.worldAtlas;
    const res = await apiGet("/api/v1/atlas/countries");
    if (res.ok && res.data) v3.worldAtlas = res.data;
    return v3.worldAtlas;
  }

  async function focusCountrySubnational(iso) {
    const cc = String(iso || "").toUpperCase();
    if (!cc) return;
    if (!v3.countryDetailsCache[cc]) {
      const res = await apiGet(`/api/v1/atlas/country_detail?iso=${encodeURIComponent(cc)}`);
      if (res.ok && res.data) v3.countryDetailsCache[cc] = res.data;
    }
    const det = v3.countryDetailsCache[cc];
    v3.focusedCountryIso = cc;
    if (det && Array.isArray(det.bounds) && det.bounds.length === 4) {
      const [minLon, maxLon, minLat, maxLat] = det.bounds;
      const padLon = Math.max(1.5, (maxLon - minLon) * 0.12);
      const padLat = Math.max(1.0, (maxLat - minLat) * 0.14);
      const x = minLon - padLon;
      const w = (maxLon - minLon) + padLon * 2;
      const y = -(maxLat + padLat);
      const h = (maxLat - minLat) + padLat * 2;
      v3.worldViewBox = [x, y, Math.max(4, w), Math.max(2.5, h)];
    }
    renderWorldCountryHeatmap();
  }

  async function loadForensicHeatmaps() {
    syncHeatmapToolbar();
    const qs = new URLSearchParams();
    if (v3.fSinceEpoch > 0) qs.set("since_epoch", String(v3.fSinceEpoch));
    if (v3.hmActorFilter) qs.set("actor_filter", v3.hmActorFilter);
    if (v3.hmSelectedDay) qs.set("selected_day", v3.hmSelectedDay);
    qs.set("include_services", $("hmChkServices")?.checked === false ? "0" : "1");
    qs.set("include_processes", $("hmChkProcesses")?.checked === false ? "0" : "1");
    qs.set("use_utc", v3.useUtc ? "1" : "0");

    const [hmRes] = await Promise.all([
      apiGet("/api/v1/heatmaps?" + qs.toString()),
      v3.hmMode === "world" ? ensureWorldAtlasLoaded() : Promise.resolve(),
    ]);
    if (hmRes.ok && hmRes.data) {
      v3.hmData = hmRes.data;
      v3.hmSelectedDay = hmRes.data.calendar?.selected_day || v3.hmSelectedDay;
      renderActiveHeatmap();
    }
  }

  function ringsToSvgPath(rings) {
    let d = "";
    for (const r of (rings || [])) {
      if (!r || r.length < 6) continue;
      for (let i = 0; i + 1 < r.length; i += 2) {
        const lon = (r[i] / 100.0).toFixed(2);
        const latY = (-r[i + 1] / 100.0).toFixed(2);
        d += (i === 0 ? "M" : "L") + lon + "," + latY;
      }
      d += "Z";
    }
    return d;
  }

  function heatColor(ratio, hasBlocks = false) {
    if (hasBlocks && ratio > 0.05) return `rgba(244, 63, 94, ${(0.35 + ratio * 0.55).toFixed(2)})`;
    if (ratio <= 0) return "#0d1826";
    if (ratio < 0.25) return "rgba(14, 116, 144, 0.55)";
    if (ratio < 0.55) return "rgba(56, 189, 248, 0.68)";
    if (ratio < 0.80) return "rgba(0, 224, 112, 0.76)";
    return "rgba(250, 204, 21, 0.86)";
  }

  async function renderWorldCountryHeatmap() {
    const wrap = $("heatmapCanvasWrap");
    if (!wrap) return;
    await ensureWorldAtlasLoaded();
    const atlas = v3.worldAtlas || { countries: [] };
    const world = v3.hmData?.world || { countries: [], city_pins: [] };
    const statsByIso = new Map((world.countries || []).map((c) => [c.iso, c]));
    const maxW = Math.max(1, ...Array.from(statsByIso.values()).map((c) => Number(c.weight || 1)));

    const [vx, vy, vw, vh] = v3.worldViewBox;
    const zoomFactor = 360.0 / Math.max(1, vw);
    if ($("hmStageTitle")) {
      $("hmStageTitle").textContent = v3.focusedCountryIso
        ? `SUB-NATIONAL STATE / PREFECTURE & CITY CALLOUT MAP — ${v3.focusedCountryIso} (ZOOM ${zoomFactor.toFixed(1)}×)`
        : "WORLD COUNTRY, STATE/PREFECTURE & CITY CALLOUT HEATMAP (241 COUNTRIES · 4,588 STATES · 3.39M CITY RANGES)";
    }

    const countryPaths = (atlas.countries || []).map((c) => {
      const st = statsByIso.get(c.iso);
      const ratio = st ? Math.min(1, Math.log10(1 + st.weight * 9) / Math.log10(1 + maxW * 9)) : 0;
      const isFocused = v3.focusedCountryIso && v3.focusedCountryIso === c.iso;
      const fill = isFocused ? "rgba(18, 52, 82, 0.46)" : (st ? heatColor(ratio, st.blocked > 0) : "#0c1624");
      const d = c._svgPath || (c._svgPath = ringsToSvgPath(c.rings));
      const tip = st
        ? `${c.name} (${c.iso}) — ${fmtByteSize(st.total_bytes)} · ${st.flows} flows (${st.blocked} blocked)`
        : `${c.name} (${c.iso}) — 0 flows`;
      return `<path class="country-path" data-iso="${esc(c.iso)}" d="${d}" fill="${fill}"><title>${esc(tip)}</title></path>`;
    }).join("");

    // Sub-national Admin-1 state/prefecture outlines + world cities when zoomed in
    let admin1Svg = "";
    let baseCitiesSvg = "";
    if (v3.focusedCountryIso && v3.countryDetailsCache[v3.focusedCountryIso]) {
      const det = v3.countryDetailsCache[v3.focusedCountryIso];
      const lblFont = Math.max(0.22, vw / 88).toFixed(2);
      admin1Svg = (det.admin1 || []).map((a) => {
        const ad = a._svgPath || (a._svgPath = ringsToSvgPath(a.rings));
        return `<path class="admin1-path" d="${ad}"/>` +
          (zoomFactor >= 2.6 ? `<text x="${a.label_lon}" y="${-a.label_lat}" fill="rgba(203,213,225,0.78)" font-size="${lblFont}" font-weight="600" text-anchor="middle" pointer-events="none">${esc(a.name)}</text>` : "");
      }).join("");
      const cFont = Math.max(0.17, vw / 112).toFixed(2);
      const cRad = Math.max(0.08, vw / 270).toFixed(2);
      baseCitiesSvg = (det.cities || []).slice(0, 55).map((ct) =>
        `<g pointer-events="none"><circle cx="${ct.lon}" cy="${-ct.lat}" r="${cRad}" fill="rgba(148,163,184,0.62)"/>` +
        `<text x="${(ct.lon + Number(cRad) * 1.6).toFixed(2)}" y="${(-ct.lat + Number(cRad) * 0.6).toFixed(2)}" fill="rgba(186,201,218,0.68)" font-size="${cFont}">${esc(ct.name)}</text></g>`
      ).join("");
    }

    // Active Traffic City GeoIP Pins (IPs & Domains from Database) with anti-overlap vertical staggering
    const pinR = Math.max(0.18, vw / 115).toFixed(2);
    const pinFont = Math.max(0.24, vw / 78).toFixed(2);
    const placedLbls = [];
    const pinsSvg = (world.city_pins || []).map((p, idx) => {
      const col = p.blocked > 0 ? "#ff5672" : "#00e070";
      const showLbl = zoomFactor >= 2.2 || idx < 10;
      const baseLblY = -p.lat + Number(pinR) * 0.4;
      let lblY = baseLblY;
      if (showLbl) {
        const minDy = Number(pinFont) * 1.42;
        const minDx = Number(pinFont) * 13.5;
        for (let pass = 0; pass < 7; pass++) {
          const hit = placedLbls.find((pl) => Math.abs(pl.x - p.lon) < minDx && Math.abs(pl.y - lblY) < minDy);
          if (!hit) break;
          const step = Math.ceil((pass + 1) / 2);
          const sign = ((pass + idx) % 2 === 0) ? 1 : -1;
          lblY = baseLblY + sign * step * minDy;
        }
        placedLbls.push({ x: p.lon, y: lblY });
      }
      return `<g class="city-pin-group" data-pinidx="${idx}">
        <title>${esc(`${p.city_state} (${p.iso}) · ${p.sample_domain} (${p.sample_ip}) · ${fmtByteSize(p.total_bytes)} · ${p.flows} flows`)}</title>
        <circle cx="${p.lon}" cy="${-p.lat}" r="${(Number(pinR) * 1.9).toFixed(2)}" fill="${p.blocked > 0 ? "rgba(244,63,94,0.26)" : "rgba(0,224,112,0.24)"}"/>
        <circle cx="${p.lon}" cy="${-p.lat}" r="${pinR}" fill="${col}" stroke="#070b12" stroke-width="${(Number(pinR) * 0.28).toFixed(2)}"/>
        ${showLbl ? `<text x="${(p.lon + Number(pinR) * 1.75).toFixed(2)}" y="${lblY.toFixed(2)}" fill="#e2e8f0" stroke="#050911" stroke-width="${(Number(pinFont) * 0.16).toFixed(2)}" paint-order="stroke" font-size="${pinFont}" font-weight="700" font-family="ui-monospace,monospace">${esc(p.city)} · ${esc(p.sample_domain)}</text>` : ""}
      </g>`;
    }).join("");

    wrap.innerHTML = `<svg id="worldMapSvg" class="world-svg" viewBox="${vx} ${vy} ${vw} ${vh}" preserveAspectRatio="xMidYMid meet">
      <g id="wmCountries">${countryPaths}</g>
      <g id="wmAdmin1">${admin1Svg}</g>
      <g id="wmBaseCities">${baseCitiesSvg}</g>
      <g id="wmTrafficPins">${pinsSvg}</g>
    </svg>`;

    const svg = $("worldMapSvg");
    if (!svg) return;

    svg.querySelectorAll(".country-path[data-iso]").forEach((el) => {
      el.addEventListener("click", (e) => {
        e.stopPropagation();
        focusCountrySubnational(el.dataset.iso);
      });
      el.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        e.stopPropagation();
        const iso = el.dataset.iso;
        const st = statsByIso.get(iso);
        const topTarget = (st?.top_domains?.[0]) || (st?.top_ips?.[0]) || "";
        showSpcContextMenu(e.clientX, e.clientY, `Country: ${st?.name || iso} (${iso})`, [
          { label: "🔍 Zoom to States, Prefectures & Cities", onClick: () => focusCountrySubnational(iso) },
          { label: "◈ Inspect Traffic & Process Flow in Network Traffic Analysis", onClick: () => pivotToNetworkTrafficFlow({ pid: st?.sample_pid || 0, actor: st?.top_actors?.[0] || "", target: topTarget }) },
          ...(topTarget ? [{ label: `🛑 Quick Block ${topTarget}`, onClick: () => apiAction("block", [topTarget]) }] : []),
        ]);
      });
    });

    svg.querySelectorAll(".city-pin-group[data-pinidx]").forEach((el) => {
      const pin = world.city_pins[Number(el.dataset.pinidx)];
      el.addEventListener("click", (e) => {
        e.stopPropagation();
        focusCountrySubnational(pin.iso);
      });
      el.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        e.stopPropagation();
        showSpcContextMenu(e.clientX, e.clientY, `${pin.city_state} (${pin.iso}) — ${pin.sample_domain}`, [
          { label: "◈ Inspect Traffic & Process Flow in Network Traffic Analysis", onClick: () => pivotToNetworkTrafficFlow({ pid: pin.sample_pid, actor: pin.sample_actor, target: pin.sample_ip }) },
          { label: `🛑 Block Endpoint (${pin.sample_domain})`, onClick: () => apiAction("block", [pin.sample_domain]) },
          { label: "🤖 Ask Forensics LLM to Analyze Endpoint", onClick: () => { switchTab("llm"); if ($("llmTargetFocusInput")) $("llmTargetFocusInput").value = pin.sample_domain; } },
        ]);
      });
    });

    // Smooth mouse-wheel zoom + drag pan on World Map
    svg.addEventListener("wheel", (e) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 0.80 : 1.25;
      const rect = svg.getBoundingClientRect();
      const rx = (e.clientX - rect.left) / Math.max(1, rect.width);
      const ry = (e.clientY - rect.top) / Math.max(1, rect.height);
      let [cx, cy, cw, ch] = v3.worldViewBox;
      const nw = Math.max(3.0, Math.min(360.0, cw * factor));
      const nh = Math.max(2.0, Math.min(145.0, ch * factor));
      const nx = cx + (cw - nw) * rx;
      const ny = cy + (ch - nh) * ry;
      v3.worldViewBox = [nx, ny, nw, nh];
      svg.setAttribute("viewBox", `${nx} ${ny} ${nw} ${nh}`);
    }, { passive: false });

    let panStart = null;
    svg.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      panStart = { x: e.clientX, y: e.clientY, vb: [...v3.worldViewBox] };
    });
    window.addEventListener("mousemove", (e) => {
      if (!panStart) return;
      const rect = svg.getBoundingClientRect();
      const dx = ((e.clientX - panStart.x) / Math.max(1, rect.width)) * panStart.vb[2];
      const dy = ((e.clientY - panStart.y) / Math.max(1, rect.height)) * panStart.vb[3];
      v3.worldViewBox = [panStart.vb[0] - dx, panStart.vb[1] - dy, panStart.vb[2], panStart.vb[3]];
      svg.setAttribute("viewBox", v3.worldViewBox.join(" "));
    });
    window.addEventListener("mouseup", () => { panStart = null; });
  }

  function renderCalendarHeatmap() {
    const wrap = $("heatmapCanvasWrap");
    const cal = v3.hmData?.calendar || { days: [], selected_day: "", hourly: [] };
    if ($("hmStageTitle")) $("hmStageTitle").textContent = `CALENDAR DAILY USAGE & 24-HOUR BREAKDOWN (${cal.selected_day || "Select any day"})`;
    if ($("hmStageHint")) $("hmStageHint").textContent = "Click any day for its 24-hour breakdown · Right-click any day or hour to inspect process flows";

    const maxDay = Math.max(1, ...(cal.days || []).map((d) => Number(d.weight || 1)));
    const maxHr = Math.max(1, ...(cal.hourly || []).map((h) => Number(h.weight || 1)));

    const daysHtml = (cal.days || []).map((d, idx) => {
      const ratio = Math.min(1, d.weight / maxDay);
      const sel = d.date === cal.selected_day ? " selected" : "";
      return `<div class="cal-tile${sel}" data-dayidx="${idx}" style="background:${heatColor(ratio, d.blocked > 0)}">
        <div class="mono" style="font-weight:700">${esc(d.date)}</div>
        <div class="emerald mono" style="font-size:13px;font-weight:800;margin-top:3px">${esc(fmtByteSize(d.total_bytes))}</div>
        <div class="muted mono" style="font-size:10px">↑ ${esc(fmtByteSize(d.up_bytes))} · ${d.flows} flows</div>
      </div>`;
    }).join("") || `<div class="muted">No daily usage recorded yet.</div>`;

    const hrsHtml = (cal.hourly || []).map((h, hidx) => {
      const ratio = h.weight > 0 ? Math.min(1, h.weight / maxHr) : 0;
      return `<div class="hour-tile" data-hridx="${hidx}" style="background:${heatColor(ratio, h.blocked > 0)}">
        <div class="mono" style="font-size:11px;font-weight:700">${esc(h.label)}</div>
        <div class="mono" style="font-size:11.5px;margin-top:2px">${h.total_bytes > 0 ? esc(fmtByteSize(h.total_bytes)) : "0 B"}</div>
        <div class="muted mono" style="font-size:9.5px">${h.flows} flows</div>
      </div>`;
    }).join("");

    wrap.innerHTML = `<div class="cal-split">
      <div><div class="cyan mono" style="font-weight:700;margin-bottom:8px">DAILY TOTAL &amp; OUTBOUND TRANSFER</div><div class="cal-grid">${daysHtml}</div></div>
      <div><div class="emerald mono" style="font-weight:700;margin-bottom:8px">24-HOUR BREAKDOWN FOR ${esc(cal.selected_day || "SELECTED DAY")}</div><div class="hour-grid">${hrsHtml}</div></div>
    </div>`;

    wrap.querySelectorAll(".cal-tile[data-dayidx]").forEach((el) => {
      const d = cal.days[Number(el.dataset.dayidx)];
      el.addEventListener("click", () => { v3.hmSelectedDay = d.date; loadForensicHeatmaps(); });
      el.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        showSpcContextMenu(e.clientX, e.clientY, `Date: ${d.date} (${fmtByteSize(d.total_bytes)})`, [
          { label: "📅 Load 24-Hour Breakdown", onClick: () => { v3.hmSelectedDay = d.date; loadForensicHeatmaps(); } },
          { label: "◈ Inspect Process Flows in Network Traffic Analysis", onClick: () => pivotToNetworkTrafficFlow({ pid: d.sample_pid, actor: d.top_actor }) },
        ]);
      });
    });
    wrap.querySelectorAll(".hour-tile[data-hridx]").forEach((el) => {
      const h = cal.hourly[Number(el.dataset.hridx)];
      el.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        showSpcContextMenu(e.clientX, e.clientY, `${cal.selected_day} @ ${h.label}`, [
          { label: "◈ Inspect Process Flows in Network Traffic Analysis", onClick: () => pivotToNetworkTrafficFlow({ pid: h.sample_pid, actor: h.top_actor }) },
        ]);
      });
    });
  }

  function renderActorsHeatmap() {
    const wrap = $("heatmapCanvasWrap");
    const list = v3.hmData?.actors || [];
    if ($("hmStageTitle")) $("hmStageTitle").textContent = "SERVICES & PROCESSES DATA USAGE TREEMAP";
    if ($("hmStageHint")) $("hmStageHint").textContent = "Right-click any service or process to send directly to World Map, Calendar Usage, Blue-Team Exposure, or Process Lineage";
    const maxW = Math.max(1, ...list.map((a) => Number(a.weight || 1)));

    wrap.innerHTML = `<div class="treemap-grid">` + (list.map((a, idx) => {
      const ratio = Math.min(1, a.weight / maxW);
      return `<div class="treemap-tile" data-aidx="${idx}" style="border-left:4px solid ${a.kind === "SERVICE" ? "var(--cyan)" : "var(--emerald)"};background:${heatColor(ratio * 0.7, a.blocked > 0)}">
        <div style="display:flex;justify-content:space-between;gap:6px">
          <b>${esc(a.actor)}</b>
          <span class="badge ${a.kind === "SERVICE" ? "b-lan" : "b-allowed"}">${esc(a.kind)}</span>
        </div>
        <div class="mono emerald" style="font-size:15px;font-weight:800;margin:4px 0">${esc(fmtByteSize(a.total_bytes))}</div>
        <div class="muted mono" style="font-size:10.5px">↓ ${esc(fmtByteSize(a.down_bytes))} · ↑ ${esc(fmtByteSize(a.up_bytes))} · ${a.flows} flows</div>
        <div class="muted mono" style="font-size:10px;margin-top:3px">Countries: ${esc((a.countries || []).join(", ") || "LAN")}</div>
      </div>`;
    }).join("") || `<div class="muted">No matching services or processes.</div>`) + `</div>`;

    wrap.querySelectorAll(".treemap-tile[data-aidx]").forEach((el) => {
      const a = list[Number(el.dataset.aidx)];
      const openMenu = (x, y) => showSpcContextMenu(x, y, `${a.kind}: ${a.actor}`, [
        { label: "🌍 Send to World Country Map (Filtered)", onClick: () => { v3.hmActorFilter = a.actor; v3.hmMode = "world"; loadForensicHeatmaps(); } },
        { label: "📅 Send to Calendar & Hourly Usage (Filtered)", onClick: () => { v3.hmActorFilter = a.actor; v3.hmMode = "calendar"; loadForensicHeatmaps(); } },
        { label: "🛡 Send to Blue-Team Exposure Matrix (Filtered)", onClick: () => { v3.hmActorFilter = a.actor; v3.hmMode = "exposure"; loadForensicHeatmaps(); } },
        { label: "◈ Open Process Lineage in Network Traffic Analysis", onClick: () => pivotToNetworkTrafficFlow({ pid: a.pid, actor: a.process }) },
      ]);
      el.addEventListener("contextmenu", (e) => { e.preventDefault(); openMenu(e.clientX, e.clientY); });
      el.addEventListener("click", (e) => openMenu(e.clientX, e.clientY));
    });
  }

  function renderExposureMatrixHeatmap() {
    const wrap = $("heatmapCanvasWrap");
    const exp = v3.hmData?.exposure || { vectors: [], rows: [] };
    if ($("hmStageTitle")) $("hmStageTitle").textContent = "BLUE-TEAM 8-VECTOR DEFENSIVE EXPOSURE MATRIX";
    if ($("hmStageHint")) $("hmStageHint").textContent = "Crosses active services & processes against 8 attack-surface vectors · Right-click any cell to inspect full process flow";

    const hdrs = exp.vectors.map((v) => `<th>${esc(v.label)}</th>`).join("");
    const body = exp.rows.map((r, ridx) => {
      const tds = exp.vectors.map((v) => {
        const c = r.cells[v.key] || { flows: 0, score: 0 };
        const bg = c.flows === 0 ? "transparent" : (v.key === "blocked_out" || v.key === "remote_admin" || v.key === "non_fvey"
          ? "rgba(244,63,94,0.34)" : "rgba(56,189,248,0.25)");
        return `<td><div class="exp-cell" data-ridx="${ridx}" data-vlbl="${esc(v.label)}" style="background:${bg}">${c.flows > 0 ? `${c.flows} (${fmtByteSize(c.bytes)})` : "—"}</div></td>`;
      }).join("");
      return `<tr><td><b>${esc(r.actor)}</b> <span class="muted mono">(${esc(r.kind)})</span></td>${tds}</tr>`;
    }).join("") || `<tr><td colspan="9" class="muted" style="padding:24px">No exposure telemetry in window.</td></tr>`;

    wrap.innerHTML = `<div style="padding:10px;overflow:auto"><table class="data-table exposure-matrix-table">
      <thead><tr><th>Service / Process Actor</th>${hdrs}</tr></thead><tbody>${body}</tbody></table></div>`;

    wrap.querySelectorAll(".exp-cell[data-ridx]").forEach((el) => {
      const r = exp.rows[Number(el.dataset.ridx)];
      el.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        showSpcContextMenu(e.clientX, e.clientY, `${r.actor} — ${el.dataset.vlbl}`, [
          { label: "◈ Inspect Process Lineage in Network Traffic Analysis", onClick: () => pivotToNetworkTrafficFlow({ pid: r.pid, actor: r.process }) },
          { label: "🌍 Filter World Country Map to Actor", onClick: () => { v3.hmActorFilter = r.actor; v3.hmMode = "world"; loadForensicHeatmaps(); } },
        ]);
      });
    });
  }

  function renderActiveHeatmap() {
    syncHeatmapToolbar();
    if (v3.hmMode === "world") renderWorldCountryHeatmap();
    else if (v3.hmMode === "calendar") renderCalendarHeatmap();
    else if (v3.hmMode === "actors") renderActorsHeatmap();
    else renderExposureMatrixHeatmap();
  }

  // --- PNG Screenshot Auto-Save & Local Folder Structure Browser ---
  async function renderElementOrSvgToPngDataUrl(targetEl, titleText) {
    const svg = targetEl?.tagName?.toLowerCase() === "svg" ? targetEl : targetEl?.querySelector("svg");
    const cvs = document.createElement("canvas");
    const w = Math.max(1280, Math.min(2400, (targetEl?.clientWidth || 1360)));
    const h = Math.max(720, Math.min(1440, (targetEl?.clientHeight || 760)));
    cvs.width = w;
    cvs.height = h;
    const ctx = cvs.getContext("2d");
    ctx.fillStyle = "#070b12";
    ctx.fillRect(0, 0, w, h);

    if (svg) {
      const clone = svg.cloneNode(true);
      clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
      clone.setAttribute("width", String(w));
      clone.setAttribute("height", String(h - 38));
      const xml = new XMLSerializer().serializeToString(clone);
      const url = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(xml);
      await new Promise((resolve) => {
        const img = new Image();
        img.onload = () => { ctx.drawImage(img, 0, 38, w, h - 38); resolve(); };
        img.onerror = () => resolve();
        img.src = url;
      });
    } else if (targetEl) {
      // Crisp canvas table/tile snapshot for HTML tables & calendar/matrix views
      ctx.fillStyle = "#0e1622";
      ctx.fillRect(16, 48, w - 32, h - 64);
      ctx.fillStyle = "#dae1ea";
      ctx.font = "12px ui-monospace, monospace";
      const lines = (targetEl.innerText || "").split("\n").map((s) => s.trim()).filter(Boolean).slice(0, 36);
      lines.forEach((ln, idx) => {
        ctx.fillText(ln.slice(0, 145), 30, 76 + idx * 18);
      });
    }

    ctx.fillStyle = "#0b111b";
    ctx.fillRect(0, 0, w, 36);
    ctx.fillStyle = "#00e070";
    ctx.font = "bold 13px ui-monospace, monospace";
    ctx.fillText(`SECUREPC v${state.status?.version || BOOT_UI_VERSION} · ${titleText} · ${new Date().toISOString().slice(0, 19)}Z`, 14, 23);
    return cvs.toDataURL("image/png");
  }

  async function browseLocalDirectory(dirPath = "") {
    const res = await apiGet("/api/v1/browse_dirs" + (dirPath ? `?dir=${encodeURIComponent(dirPath)}` : ""));
    if (!res.ok || !res.data) return;
    const d = res.data;
    if ($("folderPickerPathInput")) $("folderPickerPathInput").value = d.current;
    const list = $("folderBrowserList");
    if (!list) return;
    const items = [];
    if (d.parent && d.parent !== d.current) {
      items.push(`<div class="folder-item" data-fdir="${esc(d.parent)}">📁 <b>.. (Parent Folder)</b></div>`);
    }
    for (const sub of (d.subdirs || [])) {
      const full = (d.current === "/" ? "" : d.current) + "/" + sub;
      items.push(`<div class="folder-item" data-fdir="${esc(full)}">📁 ${esc(sub)}</div>`);
    }
    if (v3.folderPickerMode === "gguf") {
      for (const gf of (d.gguf_files || [])) {
        const fullG = (d.current === "/" ? "" : d.current) + "/" + gf;
        items.push(`<div class="folder-item" data-gguf="${esc(fullG)}">🧠 <span class="emerald">${esc(gf)}</span></div>`);
      }
    }
    list.innerHTML = items.join("") || `<div class="muted" style="padding:10px">No subdirectories found in ${esc(d.current)}.</div>`;
    list.querySelectorAll(".folder-item[data-fdir]").forEach((el) => {
      el.addEventListener("click", () => browseLocalDirectory(el.dataset.fdir));
    });
    list.querySelectorAll(".folder-item[data-gguf]").forEach((el) => {
      el.addEventListener("click", () => {
        if ($("setGgufPath")) $("setGgufPath").value = el.dataset.gguf;
        $("folderPickerBackdrop")?.classList.add("hidden");
        toast(`Selected GGUF model: ${el.dataset.gguf}`);
      });
    });
  }

  async function openScreenshotFolderPicker(targetEl, defaultSlug, titleText) {
    v3.folderPickerMode = "screenshot";
    v3.pendingPngDataUrl = await renderElementOrSvgToPngDataUrl(targetEl, titleText);
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    if ($("folderPickerTitle")) $("folderPickerTitle").textContent = "Select Local Folder to Auto-Save PNG Screenshot";
    $("folderFileNameWrap")?.classList.remove("hidden");
    if ($("btnFolderConfirm")) $("btnFolderConfirm").textContent = "Save PNG Here";
    if ($("folderFileNameInput")) $("folderFileNameInput").value = `SecurePC-${defaultSlug}-${stamp}.png`;
    $("folderPickerBackdrop")?.classList.remove("hidden");
    await browseLocalDirectory($("folderPickerPathInput")?.value || "");
  }

  $("btnFolderUp")?.addEventListener("click", () => {
    const cur = ($("folderPickerPathInput")?.value || "/").trim();
    const par = cur.includes("/") ? (cur.slice(0, cur.lastIndexOf("/")) || "/") : "/";
    browseLocalDirectory(par);
  });
  $("btnFolderGo")?.addEventListener("click", () => browseLocalDirectory($("folderPickerPathInput")?.value || ""));
  $("folderPickerClose")?.addEventListener("click", () => $("folderPickerBackdrop")?.classList.add("hidden"));
  $("btnFolderCancel")?.addEventListener("click", () => $("folderPickerBackdrop")?.classList.add("hidden"));
  $("btnFolderConfirm")?.addEventListener("click", async () => {
    const folder = ($("folderPickerPathInput")?.value || "").trim();
    if (v3.folderPickerMode === "gguf") {
      $("folderPickerBackdrop")?.classList.add("hidden");
      return;
    }
    const filename = ($("folderFileNameInput")?.value || "SecurePC-Map.png").trim();
    const headers = { "Content-Type": "application/json" };
    const csrf = getCookie("spc_csrf");
    if (csrf) headers["X-SecurePC-CSRF"] = csrf;
    const res = await fetch("/api/v1/save_screenshot", {
      method: "POST",
      credentials: "same-origin",
      headers,
      body: JSON.stringify({ folder, filename, png_base64: v3.pendingPngDataUrl }),
    }).then((r) => r.json()).catch((e) => ({ ok: false, error: String(e) }));
    if (res.ok) {
      $("folderPickerBackdrop")?.classList.add("hidden");
      toast(`Saved PNG screenshot to ${res.path}`);
    } else {
      toast(res.error || "Screenshot save failed", true);
    }
  });

  $("btnFgScreenshot")?.addEventListener("click", () => openScreenshotFolderPicker($("flowGraphStage"), "Network-Flow", "Network Traffic Analysis"));
  $("btnAccScreenshot")?.addEventListener("click", () => openScreenshotFolderPicker($("accTopoStage"), "Local-System-Topology", "Local System Analysis"));
  $("btnTrackerScreenshot")?.addEventListener("click", () => openScreenshotFolderPicker($("dataTrackerCard"), "Data-Tracker", "Forensic Data Tracker"));
  $("btnHeatmapScreenshot")?.addEventListener("click", () => openScreenshotFolderPicker($("heatmapCanvasWrap"), `Heatmap-${v3.hmMode}`, `Forensic Heatmap (${v3.hmMode})`));
  $("btnLlmMapScreenshot")?.addEventListener("click", () => openScreenshotFolderPicker($("llmDiscoveryMapWrap"), "LLM-Discovery-Map", "LLM Forensic Discovery Map"));
  $("btnPopoutScreenshot")?.addEventListener("click", () => {
    const el = state.popoutMode === "forensics" ? $("flowGraphStage") : $("accTopoStage");
    openScreenshotFolderPicker(el, `Popout-${state.popoutMode || "Map"}`, "Full-Screen Forensic Map");
  });

  // --- Multi-Agent Defensive Forensics LLM Workspace ---
  function switchLlmSub(sub) {
    v3.lSub = sub;
    document.querySelectorAll("#pane-llm .subtab-btn[data-lsub]").forEach((b) => b.classList.toggle("active", b.dataset.lsub === sub));
    document.querySelectorAll("#pane-llm > .subpage-pane").forEach((p) => p.classList.toggle("active", p.id === `lsub-${sub}`));
    if (sub === "map" && v3.llmData) renderLlmDiscoveryMap(v3.llmData.discovery_map);
  }
  document.querySelectorAll("#pane-llm .subtab-btn[data-lsub]").forEach((b) => b.addEventListener("click", () => switchLlmSub(b.dataset.lsub)));

  async function loadLlmWorkspace() {
    const res = await apiGet("/api/v1/llm");
    if (!res.ok || !res.data) return;
    v3.llmData = res.data;
    const d = res.data;
    if ($("llmStatusPill")) {
      $("llmStatusPill").textContent = d.mode || "STOPPED";
      $("llmStatusPill").className = "badge mono " + (d.mode === "AUTO" ? "b-lan" : (d.mode === "RUNNING" ? "b-allowed" : "b-muted"));
    }
    if ($("llmDirectorBriefingBox")) $("llmDirectorBriefingBox").textContent = d.director_briefing || "";
    if ($("llmLastSweepLbl")) {
      $("llmLastSweepLbl").textContent = d.last_sweep_ts ? `Last sweep: ${new Date(d.last_sweep_ts * 1000).toISOString().slice(0, 19)}Z` : "Ready";
    }
    const agOrder = ["director", "sub_web", "sub_proc", "sub_binary", "sub_lan"];
    if ($("llmAgentCardsGrid")) {
      $("llmAgentCardsGrid").innerHTML = agOrder.map((k) => {
        const a = (d.agents || {})[k] || { name: k, status: "IDLE", summary: "" };
        const bCls = a.status === "ALERT" || a.status === "ERROR" ? "b-blocked" : (a.status === "ONLINE" || a.status === "VERIFIED" || a.status === "ACTIVE" ? "b-allowed" : "b-muted");
        return `<div class="agent-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:4px">
            <b style="font-size:12px">${esc(a.name)}</b>
            <span class="badge ${bCls}">${esc(a.status)}</span>
          </div>
          <div class="muted" style="font-size:11px;line-height:1.38">${esc(a.summary)}</div>
        </div>`;
      }).join("");
    }
    if ($("llmBinaryAuditTbody")) {
      $("llmBinaryAuditTbody").innerHTML = (d.binary_verifications || []).map((b) => {
        const cls = b.trust_tone === "crimson" ? "b-blocked" : (b.trust_tone === "amber" ? "b-flagged" : "b-allowed");
        return `<tr>
          <td class="mono">${b.pid}</td>
          <td class="mono">${esc(b.binary)}</td>
          <td>${esc(b.package_name || "unpackaged")}</td>
          <td class="mono muted">${esc(b.installed_at || "—")}</td>
          <td class="mono">${b.suspicious_module_count || 0}</td>
          <td class="mono muted" title="${esc(b.sha256)}">${esc((b.sha256 || "").slice(0, 16))}…</td>
          <td><span class="badge ${cls}">${esc(b.trust_verdict)}</span></td>
          <td>${b.sha256 ? `<button type="button" class="btn btn-xs btn-cyan" data-vtsha="${esc(b.sha256)}">VT Check</button>` : "—"}</td>
        </tr>`;
      }).join("") || `<tr><td colspan="8" class="muted" style="text-align:center;padding:20px">Click Run Correlated Sweep Now to verify active Linux binaries &amp; .so modules.</td></tr>`;
      $("llmBinaryAuditTbody").querySelectorAll("button[data-vtsha]").forEach((btn) => {
        btn.addEventListener("click", () => runVirusTotal(btn.dataset.vtsha));
      });
    }
    renderLlmDecisionsTable();
    renderLlmDiscoveryMap(d.discovery_map);
  }
  window._spcLoadLlmTab = loadLlmWorkspace;

  function renderLlmDecisionsTable() {
    if (!v3.llmData || !$("llmDecisionsTbody")) return;
    const showIgn = !!$("llmShowIgnoredDec")?.checked;
    const rows = (v3.llmData.decisions || []).filter((d) => {
      if (!showIgn && d.ignored) return false;
      if (v3.llmDecFilter !== "ALL" && d.status !== v3.llmDecFilter) return false;
      return true;
    });
    $("llmDecisionsTbody").innerHTML = rows.map((d) => {
      const sCls = d.status === "BLOCKED" ? "b-blocked" : (d.status === "ALLOWED" ? "b-allowed" : "b-flagged");
      return `<tr>
        <td class="mono">${esc(fmtV3Timestamp(d.ts_iso, d.ts_epoch))}</td>
        <td><span class="badge ${d.severity === "CRITICAL" ? "b-blocked" : "b-flagged"}">${esc(d.severity)}</span></td>
        <td class="mono cyan">${esc(d.verb)}</td>
        <td class="mono"><b>${esc(d.target)}</b></td>
        <td><span class="badge ${sCls}">${esc(d.status)}</span>${d.ignored ? ' <span class="badge b-muted">IGNORED</span>' : ""}</td>
        <td>${esc(d.reason)}</td>
        <td>
          <div class="action-row" style="gap:4px">
            <button type="button" class="btn btn-xs btn-emerald" data-dact="ALLOW" data-did="${esc(d.id)}">Allow</button>
            <button type="button" class="btn btn-xs btn-crimson" data-dact="BLOCK" data-did="${esc(d.id)}">Block</button>
            <button type="button" class="btn btn-xs" data-dact="${d.ignored ? "UNIGNORE" : "IGNORE"}" data-did="${esc(d.id)}">${d.ignored ? "Unignore" : "Ignore"}</button>
            <button type="button" class="btn btn-xs btn-cyan" data-dmap="${esc(d.target)}">Map ↗</button>
          </div>
        </td>
      </tr>`;
    }).join("") || `<tr><td colspan="7" class="muted" style="text-align:center;padding:24px">No decisions in this filter.</td></tr>`;

    $("llmDecisionsTbody").querySelectorAll("button[data-dact]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const r = await apiIpcOp("llm_decision_override", { id: btn.dataset.did, action: btn.dataset.dact });
        toast(r.ok ? `Applied operator override (${btn.dataset.dact}).` : (r.error || "Override failed"), !r.ok);
        loadLlmWorkspace();
      });
    });
    $("llmDecisionsTbody").querySelectorAll("button[data-dmap]").forEach((btn) => {
      btn.addEventListener("click", () => pivotToNetworkTrafficFlow({ target: btn.dataset.dmap }));
    });
  }

  document.querySelectorAll("#llmDecFilterBtns button[data-ldec]").forEach((btn) => {
    btn.addEventListener("click", () => {
      v3.llmDecFilter = btn.dataset.ldec;
      document.querySelectorAll("#llmDecFilterBtns button[data-ldec]").forEach((b) => b.classList.toggle("btn-cyan", b === btn));
      renderLlmDecisionsTable();
    });
  });
  $("llmShowIgnoredDec")?.addEventListener("change", renderLlmDecisionsTable);

  function renderLlmDiscoveryMap(dm) {
    const wrap = $("llmDiscoveryMapWrap");
    if (!wrap) return;
    const nodes = dm?.nodes || [];
    const edges = dm?.edges || [];
    if ($("llmDiscoveryMapTitle") && dm?.title) $("llmDiscoveryMapTitle").textContent = dm.title.toUpperCase();
    if (!nodes.length) {
      wrap.innerHTML = `<div class="empty-state">Run a Forensics Director sweep to build a Forensic Discovery &amp; Containment Map.</div>`;
      return;
    }
    const tiers = [[], [], []];
    nodes.forEach((n) => tiers[Math.max(0, Math.min(2, n.tier || 0))].push(n));
    const pos = {};
    tiers.forEach((list, ti) => list.forEach((n, ri) => { pos[n.id] = { x: 40 + ti * 360, y: 34 + ri * 78 }; }));
    const eSvg = edges.filter((e) => pos[e.from] && pos[e.to]).map((e) => {
      const a = pos[e.from], b = pos[e.to];
      return `<path d="M${a.x + 270},${a.y + 30} C${a.x + 315},${a.y + 30} ${b.x - 45},${b.y + 30} ${b.x},${b.y + 30}" fill="none" stroke="#38bdf8" stroke-opacity="0.55" stroke-width="1.8"/>`;
    }).join("");
    const nSvg = nodes.map((n) => {
      const p = pos[n.id];
      const stroke = n.tone === "crimson" ? "#ff5672" : (n.tone === "amber" ? "#fcc826" : (n.tone === "emerald" ? "#00e070" : "#38bdf8"));
      return `<g transform="translate(${p.x},${p.y})">
        <rect width="270" height="60" rx="7" fill="#0e1622" stroke="${stroke}" stroke-width="1.8"/>
        <text x="12" y="23" fill="#dae1ea" font-size="12" font-weight="700" font-family="ui-monospace,monospace">${esc((n.label || "").slice(0, 32))}</text>
        <text x="12" y="43" fill="#9aaabc" font-size="10" font-family="ui-monospace,monospace">${esc((n.sub || "").slice(0, 38))}</text>
      </g>`;
    }).join("");
    const maxH = Math.max(420, Math.max(...tiers.map((t) => t.length)) * 82 + 60);
    wrap.innerHTML = `<svg id="llmDiscSvg" width="100%" height="${maxH}" viewBox="0 0 1120 ${maxH}">${eSvg}${nSvg}</svg>`;
  }

  async function setLlmModeFromUi(mode) {
    toast(`Setting Defensive LLM Engine to ${mode}…`);
    const res = await apiIpcOp("llm_set_mode", { mode });
    const stRes = await apiGet("/api/v1/status");
    if (stRes.ok) renderStatus(stRes.data);
    if (state.activeTab === "llm") await loadLlmWorkspace();
    if (!res.ok) toast(res.error || "LLM mode update failed (check Settings → Software Logs)", true);
  }
  $("btnTopLlmStart")?.addEventListener("click", () => setLlmModeFromUi("RUNNING"));
  $("btnTopLlmStop")?.addEventListener("click", () => setLlmModeFromUi("STOPPED"));
  $("btnTopLlmAuto")?.addEventListener("click", () => setLlmModeFromUi("AUTO"));

  async function runLlmSweepNow() {
    toast("Running Forensics Director & 4 Sub-Agent correlated sweep…");
    const target = ($("llmTargetFocusInput")?.value || "").trim();
    const question = ($("llmQuestionInput")?.value || "").trim();
    const res = await apiIpcOp("llm_sweep", { target, question });
    await loadLlmWorkspace();
    if (res.ok && res.data && !res.data.ok && res.data.error) {
      toast(res.data.error, true);
    } else {
      toast("Completed Forensics Director & 4 Sub-Agent sweep.");
    }
  }
  $("btnLlmRunSweepNow")?.addEventListener("click", runLlmSweepNow);
  $("btnLlmAskTarget")?.addEventListener("click", async () => {
    await runLlmSweepNow();
    switchLlmSub("map");
  });

  // --- Settings 3-Sub-Pages (1:1 Font Scale, LLM & GGUF Sandbox, Non-Wiping Comms & Discord) ---
  document.querySelectorAll("#pane-settings .subtab-btn[data-ssub]").forEach((btn) => {
    btn.addEventListener("click", () => {
      v3.sSub = btn.dataset.ssub;
      document.querySelectorAll("#pane-settings .subtab-btn[data-ssub]").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll("#pane-settings > .subpage-pane").forEach((p) => p.classList.toggle("active", p.id === `ssub-${v3.sSub}`));
      if (v3.sSub === "llm" || v3.sSub === "comms") loadV3Settings(false);
    });
  });

  function applyTrue1to1FontPx(px) {
    v3.fontPx = Math.max(11.0, Math.min(16.0, Number(px || 12.5)));
    document.body.style.fontSize = v3.fontPx + "px";
    if ($("lblFontPx")) $("lblFontPx").textContent = v3.fontPx.toFixed(1) + "px";
  }
  $("btnFontDec")?.addEventListener("click", () => applyTrue1to1FontPx(v3.fontPx - 0.5));
  $("btnFontInc")?.addEventListener("click", () => applyTrue1to1FontPx(v3.fontPx + 0.5));
  $("chkUseUtc")?.addEventListener("change", () => {
    v3.useUtc = !!$("chkUseUtc").checked;
    if ($("fTzBadge")) $("fTzBadge").textContent = v3.useUtc ? "ZULU (UTC)" : "LOCAL TZ";
    renderDataTrackerRows();
    renderLlmDecisionsTable();
    if (v3.fSub === "heatmaps") loadForensicHeatmaps();
  });

  function applyLlamaRuntimeBadge(rt) {
    if (!rt) return;
    if ($("llamaSandboxBadge")) {
      $("llamaSandboxBadge").textContent = rt.badge || (rt.installed ? "✓ NON-ROOT SANDBOX" : "NOT INSTALLED");
      $("llamaSandboxBadge").className = "badge mono " + (rt.installed ? "b-allowed" : "b-flagged");
    }
    if ($("btnAutoInstallLlama")) {
      $("btnAutoInstallLlama").textContent = rt.installed ? "↻ Update llama.cpp" : "⬇ Auto-Install llama.cpp (GPU)";
    }
  }

  function applyCommsRuntimeStatusOnly(snap) {
    // CRITICAL NON-WIPING INVARIANT: Updates ONLY status badges & sealed pills — NEVER overwrites user input values!
    if (!snap) return;
    const cfg = snap.config || {};
    const rt = snap.runtime || {};
    $("pillSmtpSealed")?.classList.toggle("hidden", !cfg.smtp_app_token_sealed);
    $("pillTelSealed")?.classList.toggle("hidden", !cfg.telephony_auth_token_sealed);
    $("pillDiscordSealed")?.classList.toggle("hidden", !cfg.discord_bot_token_sealed);
    if (cfg.smtp_app_token_sealed && $("setSmtpAppToken") && !$("setSmtpAppToken").value) $("setSmtpAppToken").value = "••••••••••••••••";
    if (cfg.telephony_auth_token_sealed && $("setTelToken") && !$("setTelToken").value) $("setTelToken").value = "••••••••••••••••";
    if (cfg.discord_bot_token_sealed && $("setDiscordToken") && !$("setDiscordToken").value) $("setDiscordToken").value = "••••••••••••••••";
    if ($("lblEmailStatus")) $("lblEmailStatus").textContent = rt.email_last_error || rt.email_last_status || "IDLE";
    if ($("pillDiscordState")) {
      const ds = rt.discord_state || "DISABLED";
      $("pillDiscordState").textContent = rt.discord_bot_user ? `${ds} · ${rt.discord_bot_user}` : ds;
      $("pillDiscordState").className = "badge mono " + (ds === "CONNECTED" ? "b-allowed" : (ds.includes("ERROR") ? "b-blocked" : "b-muted"));
    }
  }

  async function loadV3Settings(populateInputsOnce = true) {
    const [llmRes, commsRes, telRes] = await Promise.all([
      apiGet("/api/v1/llm"),
      apiGet("/api/v1/comms"),
      apiGet("/api/v1/telemetry"),
    ]);
    if (llmRes.ok && llmRes.data) {
      const s = llmRes.data.settings || {};
      applyLlamaRuntimeBadge(llmRes.data.llama_runtime);
      $("pillLlmKeySealed")?.classList.toggle("hidden", !s.cloud_key_sealed);
      if (!v3.llmSettingsLoadedOnce && populateInputsOnce) {
        v3.llmSettingsLoadedOnce = true;
        if ($("setActivateLlm")) $("setActivateLlm").checked = !!s.activate_llm;
        if ($("setLlmConnType")) $("setLlmConnType").value = s.connection_type || "LOCAL_URL";
        if ($("setLlmAutoMins")) $("setLlmAutoMins").value = s.auto_interval_minutes || 5;
        if ($("setLlmLocalUrl")) $("setLlmLocalUrl").value = s.local_url || "http://127.0.0.1:11434";
        if ($("setLlmLocalModel")) $("setLlmLocalModel").value = s.local_model || "llama3.2:3b";
        if ($("setLlmCloudProv")) $("setLlmCloudProv").value = s.cloud_provider || "openai";
        if ($("setLlmCloudModel")) $("setLlmCloudModel").value = s.cloud_model || "gpt-4o-mini";
        if (s.cloud_key_sealed && $("setLlmCloudKey")) $("setLlmCloudKey").value = "••••••••••••••••";
        if ($("setLlmAutoContain")) $("setLlmAutoContain").checked = s.auto_contain_high_confidence !== false;
        if ($("setGgufPath")) $("setGgufPath").value = s.gguf_path || "";
        if ($("setGgufGpuLayers")) $("setGgufGpuLayers").value = String(s.gguf_gpu_layers ?? 99);
        if ($("setGgufCtx")) $("setGgufCtx").value = String(s.gguf_ctx_size ?? 8192);
      }
    }
    if (commsRes.ok && commsRes.data) {
      const c = commsRes.data.config || {};
      if (!v3.commsLoadedOnce && populateInputsOnce) {
        v3.commsLoadedOnce = true;
        if ($("setCommsEmailOn")) $("setCommsEmailOn").checked = !!c.email_enabled;
        if ($("setSmtpHost")) $("setSmtpHost").value = c.smtp_host || "smtp.gmail.com";
        if ($("setSmtpPort")) $("setSmtpPort").value = String(c.smtp_port || 587);
        if ($("setSmtpSender")) $("setSmtpSender").value = c.smtp_sender || "";
        if ($("setSmtpRecips")) $("setSmtpRecips").value = c.smtp_recipients || "";
        if ($("setTripwireOn")) $("setTripwireOn").checked = c.tripwire_enabled !== false;
        if ($("setTelSid")) $("setTelSid").value = c.telephony_account_sid || "";
        if ($("setGvCallerId")) $("setGvCallerId").value = c.google_voice_caller_id || "";
        if ($("setPresetSms")) $("setPresetSms").value = c.preset_sms_numbers || "";
        if ($("setPresetCalls")) $("setPresetCalls").value = c.preset_call_numbers || "";
        if ($("setSmsVoiceOn")) $("setSmsVoiceOn").checked = !!c.sms_voice_enabled;
        if ($("setAutoVoiceCall")) $("setAutoVoiceCall").checked = c.make_automated_voice_call !== false;
        if ($("setDiscordChanId")) $("setDiscordChanId").value = c.discord_channel_id || "";
        if ($("setDiscordUsers")) $("setDiscordUsers").value = c.allowed_discord_user_ids || "";
        if ($("setDiscordOn")) $("setDiscordOn").checked = !!c.discord_enabled;
        if ($("setDiscordFwdAlerts")) $("setDiscordFwdAlerts").checked = c.forward_emergency_alerts_to_discord !== false;
      }
      applyCommsRuntimeStatusOnly(commsRes.data);
    }
    if (telRes.ok && telRes.data && $("osTelemetrySummaryBox")) {
      const t = telRes.data;
      const chs = Object.entries(t.channels || {}).map(([k, v]) => `${k}:${v}`).join(" · ") || "Ready";
      $("osTelemetrySummaryBox").textContent =
        `Sealed Records: ${t.total_records || 0} · Segments: ${t.segment_count || 0} · mlock: ${t.mlocked_dek ? "ACTIVE" : "STD"} · Channels: ${chs}`;
    }
  }
  window._spcLoadV3Settings = () => loadV3Settings(true);

  $("btnSaveLlmSettings")?.addEventListener("click", async () => {
    const payload = {
      activate_llm: !!$("setActivateLlm")?.checked,
      connection_type: $("setLlmConnType")?.value || "LOCAL_URL",
      auto_interval_minutes: Number($("setLlmAutoMins")?.value || 5),
      local_url: $("setLlmLocalUrl")?.value || "http://127.0.0.1:11434",
      local_model: $("setLlmLocalModel")?.value || "llama3.2:3b",
      cloud_provider: $("setLlmCloudProv")?.value || "openai",
      cloud_model: $("setLlmCloudModel")?.value || "gpt-4o-mini",
      cloud_api_key: $("setLlmCloudKey")?.value || "",
      auto_contain_high_confidence: !!$("setLlmAutoContain")?.checked,
      gguf_path: $("setGgufPath")?.value || "",
      gguf_gpu_layers: Number($("setGgufGpuLayers")?.value || 99),
      gguf_ctx_size: Number($("setGgufCtx")?.value || 8192),
    };
    const r = await apiIpcOp("llm_settings_save", payload);
    toast(r.ok ? "Saved Defensive LLM settings." : (r.error || "Failed to save LLM settings"), !r.ok);
    const stRes = await apiGet("/api/v1/status");
    if (stRes.ok) renderStatus(stRes.data);
    loadV3Settings(false);
  });

  $("btnBrowseGguf")?.addEventListener("click", async () => {
    v3.folderPickerMode = "gguf";
    if ($("folderPickerTitle")) $("folderPickerTitle").textContent = "Select Local .gguf Model File";
    $("folderFileNameWrap")?.classList.add("hidden");
    if ($("btnFolderConfirm")) $("btnFolderConfirm").textContent = "Done";
    $("folderPickerBackdrop")?.classList.remove("hidden");
    await browseLocalDirectory("");
  });

  $("btnAutoInstallLlama")?.addEventListener("click", async () => {
    toast("Downloading & SHA-256 verifying official ggml-org/llama.cpp Linux runtime…");
    $("btnAutoInstallLlama").disabled = true;
    const r = await apiIpcOp("llama_install", {});
    $("btnAutoInstallLlama").disabled = false;
    if (r.ok && r.data) {
      applyLlamaRuntimeBadge(r.data);
      toast(`Installed official llama.cpp (${r.data.release_tag} · ${r.data.gpu_backend}) in non-root sandbox!`);
    } else {
      toast(r.error || "llama.cpp auto-install failed (see Software Logs)", true);
    }
  });

  $("btnScanGguf")?.addEventListener("click", async () => {
    const p = ($("setGgufPath")?.value || "").trim();
    if (!p) return toast("Select a .gguf model path first.", true);
    const r = await apiIpcOp("gguf_scan", { path: p });
    const d = r.data || {};
    if ($("ggufScanResultBox")) {
      const fTxt = (d.findings || []).map((f) => `[${f.severity}:${f.code}] ${f.detail}`).join(" | ") || "0 malicious structures, 0 SSTI gadgets, 0 EOF polyglots.";
      $("ggufScanResultBox").textContent = `Verdict: ${d.verdict || "ERROR"} · Tensors: ${d.tensor_count ?? 0} · KV: ${d.kv_count ?? 0} · ${fTxt}`;
    }
    toast(`gguf-recon verdict: ${d.verdict || r.error}`, !d.safe_to_load);
  });

  $("btnCdrCleanGguf")?.addEventListener("click", async () => {
    const p = ($("setGgufPath")?.value || "").trim();
    if (!p) return toast("Select a .gguf model path first.", true);
    const r = await apiIpcOp("gguf_cdr", { path: p });
    if (r.ok && r.data) {
      if ($("setGgufPath")) $("setGgufPath").value = r.data.clean_path;
      if ($("ggufScanResultBox")) $("ggufScanResultBox").textContent = `CDR Clean Copy Created: ${r.data.clean_path} (stripped ${r.data.stripped_trailing_bytes} slack bytes · verdict=${r.data.scan?.verdict})`;
      toast(`Created disarmed .clean.gguf copy!`);
    } else {
      toast(r.error || "Lossless CDR failed", true);
    }
  });

  $("btnStartEmbeddedLlama")?.addEventListener("click", async () => {
    const p = ($("setGgufPath")?.value || "").trim();
    const r = await apiIpcOp("llama_start", {
      path: p,
      gpu_layers: Number($("setGgufGpuLayers")?.value || 99),
      ctx_size: Number($("setGgufCtx")?.value || 8192),
    });
    toast(r.ok ? "Launched model inside non-root llama.cpp loopback sandbox." : (r.error || "Sandbox launch failed"), !r.ok);
    loadV3Settings(false);
  });
  $("btnStopEmbeddedLlama")?.addEventListener("click", async () => {
    await apiIpcOp("llama_stop", {});
    toast("Stopped embedded llama.cpp sandbox.");
    loadV3Settings(false);
  });

  $("btnSaveCommsAll")?.addEventListener("click", async () => {
    const payload = {
      email_enabled: !!$("setCommsEmailOn")?.checked,
      smtp_host: $("setSmtpHost")?.value || "smtp.gmail.com",
      smtp_port: Number($("setSmtpPort")?.value || 587),
      smtp_sender: $("setSmtpSender")?.value || "",
      smtp_recipients: $("setSmtpRecips")?.value || "",
      smtp_app_token: $("setSmtpAppToken")?.value || "",
      tripwire_enabled: !!$("setTripwireOn")?.checked,
      telephony_account_sid: $("setTelSid")?.value || "",
      telephony_auth_token: $("setTelToken")?.value || "",
      google_voice_caller_id: $("setGvCallerId")?.value || "",
      preset_sms_numbers: $("setPresetSms")?.value || "",
      preset_call_numbers: $("setPresetCalls")?.value || "",
      sms_voice_enabled: !!$("setSmsVoiceOn")?.checked,
      make_automated_voice_call: !!$("setAutoVoiceCall")?.checked,
      discord_bot_token: $("setDiscordToken")?.value || "",
      discord_channel_id: $("setDiscordChanId")?.value || "",
      allowed_discord_user_ids: $("setDiscordUsers")?.value || "",
      discord_enabled: !!$("setDiscordOn")?.checked,
      forward_emergency_alerts_to_discord: !!$("setDiscordFwdAlerts")?.checked,
    };
    const r = await apiIpcOp("comms_save", payload);
    if (r.ok && r.settings) {
      applyCommsRuntimeStatusOnly(r.settings);
      toast("Saved Encrypted Alerts, Public-Port Tripwire & Private Discord settings (secrets sealed with PQC).");
    } else {
      toast(r.error || "Validation error saving Comms settings", true);
    }
  });

  $("btnTestCommsEmail")?.addEventListener("click", async () => {
    const r = await apiIpcOp("comms_test_email", {});
    toast(r.ok ? r.message : (r.error || "Email test failed"), !r.ok);
    loadV3Settings(false);
  });
  $("btnTestCommsSms")?.addEventListener("click", async () => {
    const r = await apiIpcOp("comms_test_sms", {});
    toast(r.ok ? r.message : (r.error || "SMS / Voice test failed"), !r.ok);
    loadV3Settings(false);
  });
  $("btnTestDiscord")?.addEventListener("click", async () => {
    const r = await apiIpcOp("comms_test_discord", {});
    toast(r.ok ? r.message : (r.error || "Discord test failed"), !r.ok);
    loadV3Settings(false);
  });
  $("btnIngestOsLogsNow")?.addEventListener("click", async () => {
    const r = await apiIpcOp("telemetry_ingest", {});
    toast(r.ok ? `Sealed Linux OS logs into AES-256-GCM PQC database (${r.data?.total_records || 0} records).` : (r.error || "OS log ingest failed"), !r.ok);
    loadV3Settings(false);
  });

  async function exportMultiMapForensicReport() {
    toast("Generating OpenXML .docx & Dark-Obsidian .html Multi-Map Forensic Report…");
    const r = await apiIpcOp("report_export", {});
    if (r.ok && r.data) {
      toast(`Generated forensic reports: ${r.data.docx_path} (${fmtByteSize(r.data.docx_bytes)})`);
    } else {
      toast(r.error || "Report generation failed", true);
    }
  }
  $("btnSettingsExportReport")?.addEventListener("click", exportMultiMapForensicReport);
  $("btnLlmExportReport")?.addEventListener("click", exportMultiMapForensicReport);

  init();
})();
