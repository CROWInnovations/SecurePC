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
  };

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
    const res = await fetch("/api/v1/action", {
      method: "POST",
      credentials: "same-origin",
      headers,
      body: JSON.stringify({ action, args }),
    });
    const data = await res.json();
    toast(data.ok ? (data.message || `Action '${action}' succeeded.`) : (data.error || "Action failed."), !data.ok);
    return data;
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
  const tabAccents = {
    live: "",
    lan: "accent-cyan",
    blocked: "accent-crimson",
    scanner: "",
    policy: "accent-orange",
    forensics: "accent-amber",
    privesc: "accent-crimson",
    hardening: "",
    about: "",
  };

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.toggle("active", p.id === `pane-${tabName}`));
    $("deckFrame").className = "deck-frame " + (tabAccents[tabName] || "");
    if (tabName === "lan") loadLanView();
    if (tabName === "blocked") loadBlockedView();
    if (tabName === "scanner") runBlueTeamScan();
    if (tabName === "policy") loadPolicyTab();
    if (tabName === "forensics") populateObservedProcesses();
    if (tabName === "privesc") loadPrivescTab(false);
    if (tabName === "hardening") loadHardeningTab(false);
    if (tabName === "about") loadAboutTab();
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));

  // Render Topbar + 6 KPI Cards + Footer
  function renderStatus(st) {
    if (!st) return;
    state.status = st;
    const dbc = st.db_counts || {};
    const pqc = st.pqc_vault || {};

    $("verBadge").textContent = "v" + (st.version || "2.2.0");
    $("chipRates").textContent = `↓ ${fmtBytes(st.rx_bps)} ↑ ${fmtBytes(st.tx_bps)}`;

    const outBlk = Number(st.unread_outbound_blocks || 0);
    const inBlk = Number(st.unread_inbound_blocks || 0);
    const nonUs = Number(st.unread_non_us || 0);
    const lanPeers = Number(st.lan_peer_count || 0);

    $("kAllowed").textContent = state.liveEvents.filter((e) => e.verdict === "ALLOWED").length || dbc.public_events || 0;
    $("kAllowedSub").textContent = `${dbc.total_events || 0} SQLCipher records logged`;
    $("kLanPeers").textContent = lanPeers;
    $("kLanSub").textContent = `${lanPeers} active peers · ${dbc.lan_events || 0} LAN flows`;
    $("kOutBlk").textContent = dbc.blocked_outbound ?? outBlk;
    $("kOutSub").textContent = outBlk > 0 ? `${outBlk} unread outbound block(s)!` : "Geo · Public SSH · DoH";
    $("kInBlk").textContent = (dbc.blocked_inbound || 0) + (dbc.flagged_non_us || 0);
    $("kInSub").textContent = `${inBlk} inbound · ${nonUs} non-US flags`;
    $("tabBlkCount").textContent = outBlk + inBlk;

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
    $("btnSelTemp").disabled = !has;
    $("btnSelBlock").disabled = !has;
  }

  function renderLiveTable() {
    const q = ($("globalFilter").value || "").toLowerCase();
    const sc = $("liveScopeFilter").value;
    const vd = $("liveVerdictFilter").value;

    let filtered = state.liveEvents.filter((ev) => {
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
    $("liveMeta").textContent = `${grouped.length} rows (${filtered.length} flows)`;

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
          <td>${vBadge} <button class="btn btn-xs btn-crimson" data-act="block" data-target="${esc(peerIp)}">Block</button></td>
        </tr>`;
    }).join("");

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
  $("btnSelTemp").addEventListener("click", async () => {
    const ev = state.selectedEvent;
    if (!ev) return;
    const peer = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
    if (confirm(`Allow ${peer} for 15 minutes in kernel nftables?`)) {
      await apiAction("allow-temp", [peer, "15"]);
    }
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
    } else if (act === "temp") {
      const target = btn.dataset.target;
      if (confirm(`Temporarily allow ${target} for 15 minutes in nftables?`)) {
        await apiAction("allow-temp", [target, "15"]);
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

  // BLOCKED VIEW
  async function loadBlockedView() {
    const res = await apiGet("/api/v1/events?verdict=BLOCKED&limit=200");
    if (!res.ok) return;
    const rows = res.data.events || [];
    $("blockedTbody").innerHTML = rows.map((ev) => {
      const peerIp = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
      return `
        <tr class="row-blocked">
          <td>${esc((ev.ts_iso || "").slice(0, 19))}</td>
          <td><span class="badge b-blocked">${esc(ev.category || "BLOCKED")}</span></td>
          <td>${esc(ev.direction)}</td>
          <td>${esc(ev.country_label)}</td>
          <td><b>${esc(ev.software)}</b> (${ev.pid})</td>
          <td>${esc(ev.src_ip)}:${ev.src_port}</td>
          <td><b class="crimson">${esc(ev.dst_ip)}:${ev.dst_port}</b></td>
          <td title="${esc(ev.note)}">${esc(ev.domain)}</td>
          <td>
            <div class="action-row">
              ${ev.pid > 0 ? `<button class="btn btn-xs btn-cyan" data-act="forensics" data-pid="${ev.pid}" data-bin="${esc(ev.binary)}">Forensics</button>` : ""}
              <button class="btn btn-xs btn-orange" data-act="temp" data-target="${esc(peerIp)}">Allow 15m</button>
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:36px">Zero blocked threat attempts in the encrypted SQLCipher database — perimeter clean.</td></tr>`;
  }
  $("btnRefreshBlocked").addEventListener("click", loadBlockedView);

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

  // Blue Team Log Scanner
  async function runBlueTeamScan() {
    const qs = new URLSearchParams({ limit: "250" });
    if ($("scSearch").value.trim()) qs.set("search", $("scSearch").value.trim());
    if ($("scScope").value !== "ALL") qs.set("scope", $("scScope").value);
    if ($("scVerdict").value !== "ALL") qs.set("verdict", $("scVerdict").value);
    if ($("scCountry").value.trim()) qs.set("country", $("scCountry").value.trim());
    if ($("scIp").value.trim()) qs.set("ip", $("scIp").value.trim());
    if ($("scPort").value.trim()) qs.set("port", $("scPort").value.trim());
    if ($("scDomain").value.trim()) qs.set("domain", $("scDomain").value.trim());
    if ($("scPid").value.trim()) qs.set("pid", $("scPid").value.trim());
    const win = Number($("scWindow").value || 0);
    if (win > 0) qs.set("since_epoch", String(Math.floor(Date.now() / 1000) - win));

    const res = await apiGet("/api/v1/events?" + qs.toString());
    if (!res.ok) { $("scannerMeta").textContent = res.error; return; }
    const d = res.data;
    $("scannerMeta").textContent = `Matched ${d.total} SQLCipher records (showing ${d.events.length})`;
    $("scannerTbody").innerHTML = d.events.map((ev) => {
      const peerIp = ev.direction === "INBOUND" ? ev.src_ip : ev.dst_ip;
      const vBadge = ev.verdict === "BLOCKED" ? '<span class="badge b-blocked">BLOCKED</span>' : (ev.verdict === "FLAGGED" ? '<span class="badge b-flagged">NON-US</span>' : (ev.scope === "LAN" ? '<span class="badge b-lan">LAN</span>' : '<span class="badge b-allowed">ALLOWED</span>'));
      return `
        <tr class="${rowClass(ev)}">
          <td>#${ev.id}</td>
          <td>${esc((ev.ts_iso || "").slice(0, 19))}</td>
          <td>${vBadge}</td>
          <td>${esc(ev.scope)} ${ev.direction === "INBOUND" ? "IN" : "OUT"}</td>
          <td>${esc(ev.country_cc)}</td>
          <td><b>${esc(ev.software)}</b> (${ev.pid})</td>
          <td>${esc(ev.src_ip)}:${ev.src_port} → ${esc(ev.dst_ip)}:${ev.dst_port}</td>
          <td>${esc((ev.domain || "").split(" [cert:")[0])}</td>
          <td>
            <div class="action-row">
              ${ev.pid > 0 ? `<button class="btn btn-xs btn-cyan" data-act="forensics" data-pid="${ev.pid}" data-bin="${esc(ev.binary)}">Forensics</button>` : ""}
              <button class="btn btn-xs btn-crimson" data-act="block" data-target="${esc(peerIp)}">Block</button>
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:30px">No matching records.</td></tr>`;
  }
  $("btnRunScan").addEventListener("click", runBlueTeamScan);

  $("btnExportSigned").addEventListener("click", async () => {
    const qs = new URLSearchParams();
    if ($("scSearch").value.trim()) qs.set("search", $("scSearch").value.trim());
    if ($("scScope").value !== "ALL") qs.set("scope", $("scScope").value);
    if ($("scVerdict").value !== "ALL") qs.set("verdict", $("scVerdict").value);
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
        ["sudo securepc allow <CIDR>", "Permanently allowlist an IP/CIDR (enforces min /16 IPv4, /48 IPv6) & reload."],
        ["sudo securepc allow-temp <CIDR> [MIN]", "Add a kernel auto-expiring temporary allowlist (default 15 minutes)."],
        ["sudo securepc ack", "Clear unread alert & Non-US flag queues without touching historical logs."],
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

  // ABOUT TAB & GITHUB SEMVER UPDATER
  let aboutCheckedOnce = false;
  function loadAboutTab() {
    const v = "v" + ((state.status && state.status.version) || "2.2.0");
    $("aboutInstalledVer").textContent = v;
    $("updLocalVer").textContent = v;
    const pqc = (state.status && state.status.pqc_vault) || {};
    if ($("aboutPqcBadge") && pqc.pqc_tier) {
      $("aboutPqcBadge").textContent = pqc.pqc_tier;
      $("aboutPqcBadge").className = "badge " + (pqc.cnsa_2_0_compliant ? "b-allowed" : "b-flagged");
    }
    if (!aboutCheckedOnce) {
      aboutCheckedOnce = true;
      checkGithubUpdates(true);
    }
  }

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
    $("updStatusBadge").textContent = "PULLING FROM GITHUB…";
    $("updStatusBadge").className = "badge b-flagged";
    $("updComparison").innerHTML = `<span class="amber">Downloading &amp; installing latest release from <b>github.com/CROWInnovations/SecurePC</b>…</span>`;
    const res = await apiAction(force ? "update-force" : "update", []);
    if (res.ok) {
      $("updStatusBadge").textContent = "UPDATED FROM GITHUB";
      $("updStatusBadge").className = "badge b-allowed";
      checkGithubUpdates(true);
    } else {
      checkGithubUpdates(true);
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

  // Bootstrap + SSE
  async function init() {
    const hash = (location.hash || "").replace("#", "");
    if (["live", "lan", "blocked", "scanner", "policy", "forensics", "privesc", "hardening", "about"].includes(hash)) switchTab(hash);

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
