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
    nodePositions: {},
    graphZoom: 1.0,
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
    forensics: "accent-amber",
    access: "accent-cyan", // SECUREPC_ACCESS_ANALYTICS_PATCH_V7
    privesc: "accent-crimson",
    hardening: "",
    about: "",
  };

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.toggle("active", p.id === `pane-${tabName}`));
    $("deckFrame").className = "deck-frame " + (tabAccents[tabName] || "");
    if (tabName === "live") refreshLiveSnapshot();
    if (tabName === "lan") loadLanView();
    if (tabName === "blocked") loadBlockedView();
    if (tabName === "whitelist") loadWhitelistView();
    if (tabName === "ignored") loadIgnoredView();
    if (tabName === "scanner") runBlueTeamScan();
    if (tabName === "policy") loadPolicyTab();
    if (tabName === "forensics") populateObservedProcesses();
    if (tabName === "access") loadAccessTab(false);
    if (tabName === "privesc") loadPrivescTab(false);
    if (tabName === "hardening") loadHardeningTab(false);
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
  $("topShield")?.addEventListener("click", jumpToActiveFirewallAlerts);
  $("chipPqc")?.addEventListener("click", () => handleKpiAction("policy"));

  const BOOT_UI_VERSION = "2.3.4";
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
    if (st.shield_state === "blocked_outbound") {
      sh.classList.add("state-crimson");
      fwChip.textContent = `FW · ALERT (${outBlk})`;
      fwChip.className = "chip chip-crimson";
    } else if (st.shield_state === "blocked_inbound") {
      sh.classList.add("state-amber");
      fwChip.textContent = `FW · FLAG (${inBlk + nonUs})`;
      fwChip.className = "chip chip-amber";
    } else {
      fwChip.textContent = `FW · ${(st.backend || "nftables").toUpperCase()} ON`;
      fwChip.className = "chip chip-emerald";
    }

    $("footLeft").textContent = `Service Running · Enforcing (${st.backend || "nftables"}) · NFQUEUE Bypass Active · ${dbc.total_events || 0} Events`;
    $("footRight").textContent = `${st.db_backend || "SQLCipher"} · ${kemShort}+X448 · ${sigShort}${dualTag} · 239 CC Tracked`;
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

  async function loadBlockedView(forceMode) {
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
    sel.innerHTML = `<option value="">— Select an active or recent process (${map.size}) —</option>` +
      Array.from(map.entries()).map(([pid, lbl]) => `<option value="${pid}">${esc(lbl)}</option>`).join("");
    if (cur) sel.value = cur;
  }

  $("observedProcSelect").addEventListener("change", () => {
    const pid = Number($("observedProcSelect").value || 0);
    if (pid > 0) {
      $("forensicsPidInput").value = pid;
      loadForensics(pid);
    }
  });

  async function loadForensics(pid, binary = "") {
    if (!pid || pid <= 0) return;
    $("flowGraphStage").innerHTML = `<div class="empty-state">Collecting /proc ancestry, ELF SHA-256, dpkg manifest verification, capabilities &amp; browser attribution for PID ${pid}…</div>`;
    const res = await apiGet(`/api/v1/forensics?pid=${pid}&binary=${encodeURIComponent(binary)}`);
    if (!res.ok) {
      $("flowGraphStage").innerHTML = `<div class="empty-state crimson">${esc(res.error)}</div>`;
      return;
    }
    state.forensicReport = res.data;
    state.collapsedSubtrees = new Set();
    state.nodePositions = {};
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

    const pkgBadge = t.package.status === "verified"
      ? `<span class="badge b-allowed">VERIFIED (${esc(t.package.package)})</span>`
      : (t.package.status === "modified"
        ? `<span class="badge b-blocked">MODIFIED!</span>`
        : `<span class="badge b-flagged">${esc((t.package.status || "unknown").toUpperCase())}</span>`);

    $("fCardIdentity").innerHTML = `
      <table class="kv-table">
        <tr><td>Process</td><td><b>${esc(t.comm)}</b> (PID ${t.pid} · PPID ${t.ppid}) ${t.is_frozen ? '<span class="badge b-lan">FROZEN</span>' : ""}</td></tr>
        <tr><td>User / Service</td><td>${esc(t.user)} (UID ${t.uid}) · ${esc(t.service)}</td></tr>
        <tr><td>Executable</td><td>${esc(t.exe)}</td></tr>
        <tr><td>SHA-256</td><td>${esc(t.sha256 || "n/a")}</td></tr>
        <tr><td>Command Line</td><td>${esc(t.cmdline)}</td></tr>
        <tr><td>Started / State</td><td>${esc(t.started_at || "n/a")} · ${esc(t.state)} (${t.threads} thr)</td></tr>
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

  function renderFlowGraph(rep) {
    const fg = rep.flow_graph || { nodes: [], edges: [] };
    const allNodes = fg.nodes.filter((n) => n.leg === "target" || state.visibleLegs[n.leg]);
    if (!allNodes.length) {
      $("flowGraphStage").innerHTML = `<div class="empty-state">No graph nodes visible.</div>`;
      return;
    }

    const nodeById = new Map(allNodes.map((n) => [n.id, n]));
    const validEdges = fg.edges.filter((e) => nodeById.has(e.from) && nodeById.has(e.to));

    // Build adjacency map (parent -> direct children) for recursive branch collapsing
    const childrenOf = new Map();
    for (const e of validEdges) {
      if (!childrenOf.has(e.from)) childrenOf.set(e.from, []);
      childrenOf.get(e.from).push(e.to);
    }

    function collectDescendants(rootId, acc = new Set()) {
      for (const ch of (childrenOf.get(rootId) || [])) {
        if (!acc.has(ch)) {
          acc.add(ch);
          collectDescendants(ch, acc);
        }
      }
      return acc;
    }

    // Compute hidden nodes from collapsedSubtrees
    const hiddenSet = new Set();
    const hiddenCountByParent = new Map();
    for (const cid of state.collapsedSubtrees) {
      if (!nodeById.has(cid)) continue;
      const desc = collectDescendants(cid);
      hiddenCountByParent.set(cid, desc.size);
      for (const d of desc) hiddenSet.add(d);
    }

    const visNodes = allNodes.filter((n) => !hiddenSet.has(n.id));
    const visIds = new Set(visNodes.map((n) => n.id));
    const visEdges = validEdges.filter((e) => visIds.has(e.from) && visIds.has(e.to));

    $("graphNodeMeta").textContent = `${visNodes.length} visible (${hiddenSet.size} collapsed) · Drag cards freely · [−]/[+N] collapses branch · Right-click expands`;

    // Auto-layout any nodes without saved dragged coordinates
    const nodeW = 248, nodeH = 62, colGap = 72, rowGap = 18;
    const colMap = { browser: 0, ancestry: 1, target: 2, children: 3, network: 3 };
    const cols = [[], [], [], []];
    allNodes.forEach((n) => cols[colMap[n.leg] ?? 2].push(n));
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

    function computeCanvasBounds() {
      let maxX = 1280, maxY = 320;
      for (const n of visNodes) {
        const p = state.nodePositions[n.id];
        if (!p) continue;
        maxX = Math.max(maxX, p.x + nodeW + 60);
        maxY = Math.max(maxY, p.y + nodeH + 50);
      }
      return { w: maxX, h: maxY };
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

    const bounds = computeCanvasBounds();
    const edgesSvg = visEdges.map((e, i) => {
      const a = state.nodePositions[e.from], b = state.nodePositions[e.to];
      return `<path class="fg-edge" data-idx="${i}" data-from="${esc(e.from)}" data-to="${esc(e.to)}" d="${edgePath(a, b)}" fill="none" stroke="#2f566a" stroke-width="1.8" />`;
    }).join("");

    const nodesSvg = visNodes.map((n) => {
      const p = state.nodePositions[n.id];
      const st = legStyles[n.leg] || legStyles.network;
      const stroke = n.severity === "critical" ? "#ff5672" : (n.severity === "safe" ? "#00e070" : st.stroke);
      const fill = n.severity === "critical" ? "#2c0b16" : st.fill;
      const descCnt = collectDescendants(n.id).size;
      const isCollapsed = state.collapsedSubtrees.has(n.id);
      let collapseBtn = "";
      if (descCnt > 0) {
        const badgeLbl = isCollapsed ? `+${hiddenCountByParent.get(n.id) || descCnt}` : "−";
        const bw = isCollapsed ? 34 : 20;
        const bx = nodeW - bw - 7;
        const bfill = isCollapsed ? "#3b2307" : "#111b2a";
        const bstroke = isCollapsed ? "#fcc826" : "#3b5b6b";
        const btxt = isCollapsed ? "#fcc826" : "#f3f7fa";
        collapseBtn = `
          <g class="fg-collapse-btn" data-cid="${esc(n.id)}" transform="translate(${bx},6)">
            <rect width="${bw}" height="16" rx="4" fill="${bfill}" stroke="${bstroke}" stroke-width="1.2" />
            <text x="${bw / 2}" y="11.5" text-anchor="middle" fill="${btxt}" font-size="10" font-weight="800" font-family="ui-monospace,monospace">${badgeLbl}</text>
          </g>`;
      }
      return `
        <g class="fg-node" data-nid="${esc(n.id)}" transform="translate(${p.x},${p.y})">
          <rect class="fg-card-rect" width="${nodeW}" height="${nodeH}" rx="7" fill="${fill}" stroke="${stroke}" stroke-width="1.8" />
          <text x="10" y="16" fill="${stroke}" font-size="8.5" font-weight="800" font-family="ui-monospace,monospace">${esc(st.hdr)}</text>
          <text x="10" y="35" fill="#f3f7fa" font-size="11.5" font-weight="700" font-family="ui-monospace,monospace">${esc(n.label.slice(0, 30))}</text>
          <text x="10" y="51" fill="#9aaabc" font-size="9.5" font-family="ui-monospace,monospace">${esc((n.sub || "").slice(0, 35))}</text>
          ${collapseBtn}
        </g>`;
    }).join("");

    const z = state.graphZoom;
    $("zoomPct").textContent = Math.round(z * 100) + "%";
    const stage = $("flowGraphStage");
    stage.innerHTML = `
      <svg id="fgSvg" width="${Math.round(bounds.w * z)}" height="${Math.round(bounds.h * z)}" viewBox="0 0 ${bounds.w} ${bounds.h}">
        <g id="fgEdgesLayer">${edgesSvg}</g>
        <line id="snapGuideV" x1="0" y1="0" x2="0" y2="${bounds.h}" stroke="#38bdf8" stroke-dasharray="4,4" stroke-width="1" visibility="hidden" />
        <line id="snapGuideH" x1="0" y1="0" x2="${bounds.w}" y2="0" stroke="#38bdf8" stroke-dasharray="4,4" stroke-width="1" visibility="hidden" />
        <g id="fgNodesLayer">${nodesSvg}</g>
      </svg>`;

    const svg = $("fgSvg");
    const snapV = $("snapGuideV");
    const snapH = $("snapGuideH");

    // Per-branch [−] / [+N] collapse button handler
    svg.querySelectorAll(".fg-collapse-btn").forEach((btn) => {
      btn.addEventListener("mousedown", (e) => e.stopPropagation());
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const cid = btn.dataset.cid;
        if (state.collapsedSubtrees.has(cid)) state.collapsedSubtrees.delete(cid);
        else state.collapsedSubtrees.add(cid);
        renderFlowGraph(rep);
      });
    });

    // Free-range drag-to-move with magnetic snap guides + click-to-inspect + right-click expand
    svg.querySelectorAll(".fg-node").forEach((el) => {
      const nid = el.dataset.nid;
      el.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        if (state.collapsedSubtrees.has(nid)) {
          state.collapsedSubtrees.delete(nid);
          renderFlowGraph(rep);
        } else if (collectDescendants(nid).size > 0) {
          state.collapsedSubtrees.add(nid);
          renderFlowGraph(rep);
        }
      });

      el.addEventListener("mousedown", (e) => {
        if (e.button !== 0 || e.target.closest(".fg-collapse-btn")) return;
        e.stopPropagation();
        const startX = e.clientX, startY = e.clientY;
        const orig = { ...state.nodePositions[nid] };
        let moved = false;
        el.classList.add("dragging");

        const onMove = (me) => {
          const dx = (me.clientX - startX) / state.graphZoom;
          const dy = (me.clientY - startY) / state.graphZoom;
          if (Math.abs(dx) > 3 || Math.abs(dy) > 3) moved = true;
          let nx = Math.max(8, Math.round(orig.x + dx));
          let ny = Math.max(8, Math.round(orig.y + dy));

          // Magnetic snap (8px threshold) to neighboring cards
          let snappedX = false, snappedY = false;
          for (const other of visNodes) {
            if (other.id === nid) continue;
            const op = state.nodePositions[other.id];
            if (!snappedX && Math.abs(nx - op.x) <= 8) {
              nx = op.x;
              snapV.setAttribute("x1", nx);
              snapV.setAttribute("x2", nx);
              snapV.setAttribute("visibility", "visible");
              snappedX = true;
            }
            if (!snappedY && Math.abs(ny - op.y) <= 8) {
              ny = op.y;
              snapH.setAttribute("y1", ny);
              snapH.setAttribute("y2", ny);
              snapH.setAttribute("visibility", "visible");
              snappedY = true;
            }
          }
          if (!snappedX) snapV.setAttribute("visibility", "hidden");
          if (!snappedY) snapH.setAttribute("visibility", "hidden");

          state.nodePositions[nid] = { x: nx, y: ny };
          el.setAttribute("transform", `translate(${nx},${ny})`);

          // Live-update all connected curved edges
          svg.querySelectorAll(`.fg-edge[data-from="${nid}"], .fg-edge[data-to="${nid}"]`).forEach((pe) => {
            const pa = state.nodePositions[pe.dataset.from];
            const pb = state.nodePositions[pe.dataset.to];
            if (pa && pb) pe.setAttribute("d", edgePath(pa, pb));
          });
        };

        const onUp = () => {
          window.removeEventListener("mousemove", onMove);
          window.removeEventListener("mouseup", onUp);
          el.classList.remove("dragging");
          snapV.setAttribute("visibility", "hidden");
          snapH.setAttribute("visibility", "hidden");
          if (!moved) {
            const node = fg.nodes.find((x) => x.id === nid);
            if (node) {
              openModal(`Forensic Node — ${node.label}`, `<pre style="white-space:pre-wrap;font-family:var(--font-mono);color:var(--text-secondary)">${esc(JSON.stringify(node.details, null, 2))}</pre>`);
            }
          } else {
            // Expand SVG canvas smoothly if card was dragged past previous edge
            const nb = computeCanvasBounds();
            svg.setAttribute("viewBox", `0 0 ${nb.w} ${nb.h}`);
            svg.setAttribute("width", Math.round(nb.w * state.graphZoom));
            svg.setAttribute("height", Math.round(nb.h * state.graphZoom));
          }
        };
        window.addEventListener("mousemove", onMove);
        window.addEventListener("mouseup", onUp);
      });
    });

    // Click-and-drag background canvas to pan
    svg.addEventListener("mousedown", (e) => {
      if (e.button !== 0 || e.target.closest(".fg-node")) return;
      const sx = e.clientX, sy = e.clientY;
      const sl = stage.scrollLeft, stp = stage.scrollTop;
      stage.classList.add("grabbing");
      const pm = (me) => {
        stage.scrollLeft = sl - (me.clientX - sx);
        stage.scrollTop = stp - (me.clientY - sy);
      };
      const pu = () => {
        window.removeEventListener("mousemove", pm);
        window.removeEventListener("mouseup", pu);
        stage.classList.remove("grabbing");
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
  $("btnCollapseAll").addEventListener("click", () => {
    if (!state.forensicReport) return;
    const targetNode = (state.forensicReport.flow_graph?.nodes || []).find((n) => n.leg === "target");
    if (targetNode) state.collapsedSubtrees.add(targetNode.id);
    renderFlowGraph(state.forensicReport);
  });
  $("btnExpandAll").addEventListener("click", () => {
    state.collapsedSubtrees.clear();
    if (state.forensicReport) renderFlowGraph(state.forensicReport);
  });
  $("btnResetLayout").addEventListener("click", () => {
    state.nodePositions = {};
    state.graphZoom = 1.0;
    if (state.forensicReport) renderFlowGraph(state.forensicReport);
  });
  $("btnZoomIn").addEventListener("click", () => { state.graphZoom = Math.min(1.8, state.graphZoom + 0.15); if (state.forensicReport) renderFlowGraph(state.forensicReport); });
  $("btnZoomOut").addEventListener("click", () => { state.graphZoom = Math.max(0.5, state.graphZoom - 0.15); if (state.forensicReport) renderFlowGraph(state.forensicReport); });
  $("btnZoomFit").addEventListener("click", () => { state.graphZoom = 1.0; if (state.forensicReport) renderFlowGraph(state.forensicReport); });
  $("btnSaveSvg").addEventListener("click", () => {
    const svg = $("fgSvg");
    if (!svg) return toast("No flow graph rendered yet.", true);
    const blob = new Blob([svg.outerHTML], { type: "image/svg+xml" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `securepc-flowgraph-${Date.now()}.svg`;
    a.click();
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
        ["sudo securepc log-policy <MB> <DAYS> <ROT>", "Configure SecurePC Software Log max size & retention timeframe (default 50MB / 90d)."],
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
    if ($("abtHostUptime")) {
      $("abtHostUptime").textContent = m.daemon_uptime_sec ? `Active · ${fmtUptimeShort(m.daemon_uptime_sec)}` : "Active · Enforcing";
    }
    if ($("abtHostSub")) {
      $("abtHostSub").textContent = `${m.hostname || "localhost"} · Linux ${(m.kernel_release || "").split("-")[0] || "kernel"}`;
      $("abtHostSub").title = `${m.os_pretty || "Linux"} · Kernel ${m.kernel_release || ""}`;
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

  // SecurePC Software Logs & Retention Policy Manager (inside #pane-about)
  const softLogsState = {
    selectedFile: "securepc-app.log",
    selectedTitle: "Internal App & Daemon Events",
    streams: [],
    lines: [],
    policy: { max_size_mb: 50, retention_days: 90, max_rotations: 14, compress: true },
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
    const r = await apiAction("allow", ["--log-policy", maxMb, days, rots, comp]);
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

  function loadAboutTab() {
    renderAboutSystemMeta(state.status || {});
    refreshAboutTelemetry(false);
    loadAboutSoftwareLogs();
    if (!aboutCheckedOnce) {
      aboutCheckedOnce = true;
      checkGithubUpdates(true);
    }
  }
  $("btnRefreshAboutMeta")?.addEventListener("click", () => {
    refreshAboutTelemetry(true);
    loadAboutSoftwareLogs();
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

  async function pullUpdateFromGithub(force = false) {
    const label = force ? "Pull & reinstall SecurePC directly from https://github.com/CROWInnovations/SecurePC via Polkit?" : "Pull & install the newer SecurePC release from https://github.com/CROWInnovations/SecurePC via Polkit? Existing /etc/securepc configs, PQC keys, and logs are preserved.";
    if (!confirm(label)) return;
    const targetVer = ($("updRemoteVer")?.textContent || "").replace(/^v/i, "").trim();
    const startVer = String((state.status && state.status.version) || BOOT_UI_VERSION);
    updateInProgress = true;
    $("updStatusBadge").textContent = "PULLING FROM GITHUB…";
    $("updStatusBadge").className = "badge b-flagged";
    $("updComparison").innerHTML = `<span class="amber">Downloading &amp; installing latest release from <b>github.com/CROWInnovations/SecurePC</b>…</span>`;
    $("btnInstallUpdate").disabled = true;
    $("btnForceUpdate").disabled = true;

    // Parallel live status watcher: detects immediately when daemon restarts onto targetVer
    // even while post-install doctor check or console hot-swap is completing!
    const watchTimer = setInterval(async () => {
      try {
        const r = await fetch(`/api/v1/status?_=${Date.now()}`, { credentials: "same-origin", cache: "no-store" });
        if (!r.ok) return;
        const j = await r.json();
        const v = j && j.ok && j.data && j.data.version ? String(j.data.version) : "";
        if (v && ((targetVer && v === targetVer && v !== startVer) || (!force && v !== startVer))) {
          clearInterval(watchTimer);
          updateInProgress = false;
          triggerConsoleAutoReload(v);
        }
      } catch (_) {}
    }, 1500);

    try {
      const res = await apiAction(force ? "update-force" : "update", []);
      clearInterval(watchTimer);
      if (reloadScheduled) return;
      // Wait past the 2.5s post-install detached console hot-swap window
      if (res.ok || res.network_restart) {
        $("updStatusBadge").textContent = "FINALIZING & RELOADING…";
        $("updStatusBadge").className = "badge b-allowed";
        $("updComparison").innerHTML = `<span class="emerald">Install finished — waiting for Console hot-swap and reloading…</span>`;
        await new Promise((r) => setTimeout(r, 3100));
        let finalVer = targetVer || startVer;
        for (let attempt = 0; attempt < 10; attempt++) {
          try {
            const stRes = await fetch(`/api/v1/status?_=${Date.now()}`, { credentials: "same-origin", cache: "no-store" });
            if (stRes.ok) {
              const sj = await stRes.json();
              if (sj && sj.ok && sj.data && sj.data.version) finalVer = String(sj.data.version);
              break;
            }
          } catch (_) {}
          await new Promise((r) => setTimeout(r, 500));
        }
        updateInProgress = false;
        triggerConsoleAutoReload(finalVer);
      } else {
        updateInProgress = false;
        await checkGithubUpdates(true);
      }
    } finally {
      clearInterval(watchTimer);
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
        await apiGet("/api/v1/twin?ui_prefs_op=set&payload=" + encodeURIComponent(serialized));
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
    ledgerView: "ip_summary", // "ip_summary" | "events"
    lastRenderSig: "",
    data: null,
    inFlight: false,
  };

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
    if (accessState.inFlight) return;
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
      } else if ($("accToDt") && accessState.rangePreset !== "custom") {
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
        : "Click any node or chart bar to isolate path";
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

  // Client Micro-Renderer 1: 4-Tier Directed Access Topology & Privilege Flow SVG
  function renderAccessTopologySvg(topo) {
    const stage = $("accTopoStage");
    if (!stage) return;
    const nodes = topo.nodes || [];
    const edges = topo.edges || [];
    if (!nodes.length) {
      stage.innerHTML = `<div class="empty-state">No authentication or privilege events in the selected date/time window.</div>`;
      return;
    }

    const tierTitles = [
      "1. AUTHENTICATED SOURCE IPs & BMC",
      "2. ENTRY VECTORS (PORTS / TTY)",
      "3. LOGGED-IN OS ACCOUNTS",
      "4. PRIVILEGE SWITCH (SU / SUDO)",
    ];
    const colX = [24, 344, 654, 964];
    const cardW = 236;
    const cardH = 60;
    const gapY = 14;
    const topPad = 42;

    const byTier = [[], [], [], []];
    for (const n of nodes) {
      const t = Math.max(0, Math.min(3, Number(n.tier || 0)));
      byTier[t].push(n);
    }
    const maxRows = Math.max(1, ...byTier.map((arr) => arr.length));
    const svgW = 1228;
    const svgH = Math.max(255, topPad + maxRows * (cardH + gapY) + 18);

    const posMap = new Map();
    byTier.forEach((list, tIdx) => {
      const colSpanH = list.length * cardH + Math.max(0, list.length - 1) * gapY;
      const startY = topPad + Math.max(0, Math.floor((svgH - topPad - 14 - colSpanH) / 2));
      list.forEach((n, rIdx) => {
        posMap.set(n.id, { x: colX[tIdx], y: startY + rIdx * (cardH + gapY), node: n });
      });
    });

    const edgeColor = (kind) => {
      if (kind === "xrdp") return "#00e070";
      if (kind === "ssh") return "#38bdf8";
      if (kind === "console") return "#a78bfa";
      if (kind === "su") return "#f59e0b";
      return "#fb7185";
    };

    const colHeadersSvg = tierTitles.map((tt, i) => `
      <rect x="${colX[i]}" y="8" width="${cardW}" height="22" rx="4" fill="#0b1322" stroke="#1e3446" stroke-width="1" />
      <text x="${colX[i] + 10}" y="22.5" fill="#7dd3fc" font-size="9.5" font-weight="800" font-family="monospace">${esc(tt)}</text>
    `).join("");

    const edgesSvg = edges.map((e) => {
      const pa = posMap.get(e.from);
      const pb = posMap.get(e.to);
      if (!pa || !pb) return "";
      const x1 = pa.x + cardW;
      const y1 = pa.y + cardH / 2;
      const x2 = pb.x;
      const y2 = pb.y + cardH / 2;
      const dx = Math.max(36, (x2 - x1) * 0.48);
      const dPath = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      const col = edgeColor(e.kind);
      const sw = Math.min(6.2, 1.5 + Math.log2(Math.max(1, Number(e.weight || 1)) + 1) * 0.85).toFixed(2);
      const mx = Math.round((x1 + x2) / 2);
      const my = Math.round((y1 + y2) / 2);
      const lbl = String(e.label || "");
      const pillW = Math.max(46, lbl.length * 6.1 + 14);
      return `
        <g class="acc-topo-edge">
          <path d="${dPath}" fill="none" stroke="${col}" stroke-width="${sw}" stroke-opacity="${e.live ? "0.88" : "0.52"}" />
          ${lbl ? `
            <rect x="${mx - pillW / 2}" y="${my - 9}" width="${pillW}" height="17" rx="8" fill="#070d17" stroke="${col}" stroke-opacity="0.7" stroke-width="1" />
            <text x="${mx}" y="${my + 3}" text-anchor="middle" fill="#e2e8f0" font-size="9.5" font-family="monospace">${esc(lbl)}</text>
          ` : ""}
        </g>`;
    }).join("");

    const nodesSvg = Array.from(posMap.values()).map(({ x, y, node }) => {
      const isSelected =
        (node.filter_type === "ip" && accessState.ipFilter === node.filter_value) ||
        (node.filter_type === "user" && accessState.userFilter === node.filter_value) ||
        (node.filter_type === "vector" && accessState.vecFilter === node.filter_value);
      const borderCol = isSelected
        ? "#facc15"
        : (node.live ? "#00e070" : (node.tier === 0 ? "#38bdf8" : (node.tier === 1 ? "#2dd4bf" : (node.tier === 2 ? "#f59e0b" : "#fb7185"))));
      const bgCol = isSelected ? "#172235" : "#0b121e";
      const tShort = String(node.title || "").slice(0, 27);
      const sShort = String(node.subtitle || "").slice(0, 33);
      const mShort = String(node.metrics || "").slice(0, 34);
      return `
        <g class="acc-topo-node" data-ftype="${esc(node.filter_type)}" data-fval="${esc(node.filter_value)}" transform="translate(${x},${y})">
          <rect class="acc-node-box" width="${cardW}" height="${cardH}" rx="6" fill="${bgCol}" stroke="${borderCol}" stroke-width="${isSelected ? "2.2" : "1.25"}" />
          <rect width="4" height="${cardH}" rx="2" fill="${borderCol}" />
          ${node.live ? `
            <circle cx="${cardW - 38}" cy="14" r="3.5" fill="#00e070" />
            <text x="${cardW - 31}" y="17.2" fill="#00e070" font-size="8.8" font-weight="800" font-family="monospace">LIVE</text>
          ` : ""}
          <text x="12" y="18" fill="#f8fafc" font-size="11.5" font-weight="700" font-family="monospace">${esc(tShort)}</text>
          <text x="12" y="33.5" fill="#94a3b8" font-size="10" font-family="sans-serif">${esc(sShort)}</text>
          <text x="12" y="49.5" fill="${node.fails > 0 ? "#fca5a5" : "#67e8f9"}" font-size="10" font-weight="600" font-family="monospace">${esc(mShort)}</text>
        </g>`;
    }).join("");

    const dispW = Math.round(svgW * accessState.topoZoom);
    const dispH = Math.round(svgH * accessState.topoZoom);
    stage.innerHTML = `<svg id="accTopoSvg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${svgW} ${svgH}" width="${dispW}" height="${dispH}">${colHeadersSvg}${edgesSvg}${nodesSvg}</svg>`;

    stage.querySelectorAll(".acc-topo-node").forEach((el) => {
      el.addEventListener("click", () => {
        const ft = el.dataset.ftype;
        const fv = el.dataset.fval;
        if (ft === "ip") accessState.ipFilter = accessState.ipFilter === fv ? "ALL" : fv;
        else if (ft === "user") accessState.userFilter = accessState.userFilter === fv ? "ALL" : fv;
        else if (ft === "vector") accessState.vecFilter = accessState.vecFilter === fv ? "ALL" : fv;
        loadAccessTab(false);
      });
    });
  }

  // Client Micro-Renderer 2: Stacked Daily / Hourly Activity Timeline SVG (Click Day to Zoom!)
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
      box.innerHTML = `<div class="empty-state" style="padding:28px 8px">No timeline activity in window.</div>`;
      return;
    }

    const w = 520, h = 175;
    const padL = 32, padR = 10, padT = 12, padB = 30;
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
        <text x="${padL - 5}" y="${y + 3}" text-anchor="end" fill="#64748b" font-size="9" font-family="monospace">${val}</text>`;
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
        ? `<text x="${xCenter.toFixed(1)}" y="${h - 10}" text-anchor="middle" fill="#94a3b8" font-size="8.8" font-family="monospace">${esc(b.label)}</text>`
        : "";
      return `
        <g class="acc-tbar-hit" data-bkey="${esc(b.key)}" data-gran="${esc(tl.granularity)}">
          <title>${esc(tip)}</title>
          <rect class="acc-tbar-bg" x="${(padL + idx * step).toFixed(1)}" y="${padT}" width="${step.toFixed(1)}" height="${plotH}" fill="transparent" />
          ${rects.join("")}
          ${lblSvg}
        </g>`;
    }).join("");

    box.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" style="width:100%;height:100%">${gridSvg}${barsSvg}</svg>`;

    box.querySelectorAll(".acc-tbar-hit").forEach((g) => {
      g.addEventListener("click", () => {
        if (g.dataset.gran !== "day") return;
        const dayStr = g.dataset.bkey; // YYYY-MM-DD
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
  $("btnAccZoomIn")?.addEventListener("click", () => {
    accessState.topoZoom = Math.min(1.65, accessState.topoZoom + 0.15);
    if (accessState.data) renderAccessTopologySvg(accessState.data.topology);
  });
  $("btnAccZoomOut")?.addEventListener("click", () => {
    accessState.topoZoom = Math.max(0.65, accessState.topoZoom - 0.15);
    if (accessState.data) renderAccessTopologySvg(accessState.data.topology);
  });
  $("btnAccZoomFit")?.addEventListener("click", () => {
    accessState.topoZoom = 1.0;
    if (accessState.data) renderAccessTopologySvg(accessState.data.topology);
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
  $("btnAccViewIpSum")?.addEventListener("click", () => switchAccessLedgerView("ip_summary"));
  $("btnAccViewEvents")?.addEventListener("click", () => switchAccessLedgerView("events"));
  $("accTableSearch")?.addEventListener("input", renderAccessTablesOnly);

  // Sleep-When-Hidden Live Timer: 0 requests and 0% UI load unless #pane-access is open & visible!
  setInterval(() => {
    if (state.activeTab === "access" && !document.hidden && $("accLiveToggle")?.checked) {
      loadAccessTab(false);
    }
  }, 6000);

  // Bootstrap + SSE
  async function init() {
    initSortableMovableTables();
    syncIgnoreRulesQuiet();
    const hash = (location.hash || "").replace("#", "");
    if (["live", "lan", "blocked", "whitelist", "ignored", "scanner", "policy", "forensics", "access", "privesc", "hardening", "about"].includes(hash)) switchTab(hash);

    const [liveRes, lanRes] = await Promise.all([apiGet("/api/v1/live?limit=200"), apiGet("/api/v1/lan?limit=100")]);
    if (lanRes.ok) {
      const nic = (lanRes.data.interfaces || []).find((i) => i.kind === "lan-nic") || (lanRes.data.interfaces || [])[0];
      if (nic && nic.ipv4 && nic.ipv4.length) $("chipNic").textContent = `NIC · ${nic.name} · ${nic.ipv4[0]}`;
    }
    if (liveRes.ok) {
      state.liveEvents = liveRes.data.events || [];
      state.rates = liveRes.data.rates || [];
      renderStatus(liveRes.data.status);
      renderLiveTable();
      drawSparkline();
      populateObservedProcesses();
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
            drawSparkline();
          }
        } else if (msg.type === "event" && msg.event) {
          state.liveEvents.unshift(msg.event);
          if (state.liveEvents.length > 350) state.liveEvents.pop();
          if (!$("livePause").checked) renderLiveTable();
        }
      } catch (_) {}
    };
  }

  init();
})();
