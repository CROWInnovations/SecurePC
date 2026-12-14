# SecurePC Linux Upgrade & Multi-Distro Architecture Blueprint (`v2.4.3` -> `v3.0.3`)

**Parity Reference:** `WinSecurePC v2.0.5` (Full 1:1 Functional, Visual, Forensic, Sandboxed-LLM, Alerting & CNSA 2.0 PQC Parity)  
**Target Platforms:** Modern & LTS Linux Desktops, Workstations, and Servers (`x86_64` & `aarch64`) — Debian, Ubuntu, Linux Mint, Pop!_OS, Kali, Fedora, RHEL / Rocky / AlmaLinux, Arch / Manjaro, openSUSE, and Alpine  

> [!IMPORTANT]
> **OPSEC & Data Integrity Mandate:** All examples use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 7042 (`00:53:00:...`), and RFC 2606 (`.example`) synthetic values. Unmeasured telemetry (such as unmetered stateless UDP byte counts or disabled `auditd` rules) must always render honestly as `—`, `0`, or `NOT_ENABLED`—never fabricated or estimated.

---

## 1. Executive `v2.4.3` -> `v3.0.3` Parity Matrix

| Subsystem | `WinSecurePC v2.0.5` Reference Implementation | `SecurePC v3.0.3` Linux Native Implementation | Primary Linux Modules |
| :--- | :--- | :--- | :--- |
| **Header, Centered LLM Controls, `BLOCK` Octagon & Footer** | Clickable brand logo -> `About`; no `"SERVICE ON"` pill; `NIC` dropdown; `WAN` `City, State (CC)` 3/3 quorum; centered `LLM: Start \| Stop \| Auto` (hidden unless `Activate LLM` is ON); stacked `Pause / Row / Updates`; red `BLOCK TRAFFIC` octagon; `FW` + `↓/↑` speeds moved to bottom footer left of `CNSA 2.0` | Identical 2-banner + bottom-footer geometry and anti-glare soft white/grey palette (`#dae1ea` primary text) across `web/index.html`, `web/styles.css`, `web/app.js`, and `bin/securepc-tray.py` | `web/index.html`, `web/styles.css`, `web/app.js`, `bin/securepc-tray.py` |
| **4-Sub-Page Red `Forensics` Workspace** | `1. Network Traffic Analysis` (with `🌐 All Browsers` 6-tier multi-account QUIC/HTTPS map), `2. Local System Analysis`, `3. Data Tracker` (deduplicated columns, drag-resize & double-click auto-fit), `4. Forensic Heatmaps` (4 modes + zoom + right-click pivots + `📷 Screenshot` PNG auto-save) | Identical 4 red-underlined sub-pages sharing a zero-shift Zulu/Local timeframe bar, full right-click cross-map context menus, `⧉ Full Screen` pop-out, and 1-click `📷 Screenshot` PNG auto-save | `bin/securepc_forensics.py`, `bin/securepc_browser_quic.py`, `bin/securepc_transfers.py`, `bin/securepc_heatmaps.py`, `web/app.js` |
| **Sub-National World, State & City Atlas (`3.39M` Ranges)** | `world-countries.bin` (`241` countries), `world-admin1.bin.gz` (`4,588` states/prefectures), `world-cities.bin` (`1,248` cities), `geoip-city.bin.gz` (`3,398,343` IPv4/IPv6 city ranges) | Binary-compatible Python `mmap`/`struct` reader (`bin/securepc_world_atlas.py`) rendering sovereign borders, click-to-zoom state/prefecture outlines, and city IP/domain pins on an interactive HTML5/SVG canvas | `bin/securepc_world_atlas.py`, `lists/world-*.bin*`, `lists/geoip-city.bin.gz`, `web/app.js` |
| **Deterministic Linux Binary & Package Integrity** | Microsoft `.cat` SHA-256 catalog check, anti-clone root-CA pin, per-PID `svchost` DLL unmasking, loaded DLL audit, VirusTotal v3 | Package manifest digest verification (`dpkg --verify` / `/var/lib/dpkg/info/*.md5sums`, `rpm -Vf`, `pacman -Qkk`, `apk audit`), ELF `PT_GNU_STACK`/`RUNPATH`/IMA signature check, `/proc/<pid>/maps` unsigned/unlinked `.so` injection check, systemd `Unit` unmasking, and popup-first VirusTotal v3 | `bin/securepc_binary_trust.py`, `bin/securepc_forensics.py` |
| **Optional Multi-Agent LLM & Non-Root `llama.cpp` + `gguf-recon`** | Director + 4 Sub-Agents (`Web/Network`, `Service/Process`, `Binary/Catalog`, `Local IP/Port`); SHA-256 verified `llama.cpp` GPU auto-installer; runs outside Admin/`SYSTEM` (`Low Integrity`); pre-load `gguf-recon` AST/polyglot/CDR gate; `Allow`/`Block`/`Ignore` ledger & Discovery Map | Identical Director + 4 Sub-Agents (`bin/securepc_llm_engine.py`); official `ggml-org/llama.cpp` Linux Vulkan/CPU SHA-256 auto-installer (`engine/llama/llama-server`); de-elevated non-root `nobody`/`securepc-llm` UID + `PR_SET_NO_NEW_PRIVS` + `RLIMIT_NPROC=1` + `noexec` cache + `nftables skuid` / `unshare -n` `127.0.0.1` air-gap; native Python `securepc_gguf_recon.py` + Lossless CDR | `bin/securepc_gguf_recon.py`, `bin/securepc_llama_sandbox.py`, `bin/securepc_llm_engine.py`, `web/app.js` |
| **Public-Port Tripwire (`20,21,22,23,3389,666`), Encrypted Alerts & Discord Bot** | Immediate block + emergency alert on outbound `20,21,22,23,3389,666` to public IPs/domains (RFC1918/ULA LAN permitted & logged-only); TLS Gmail (`587`/`465`); SMS + Automated Voice Call Preset List (Google Voice Caller ID); Private Discord Bot Bridge + sanitized inline setup guides + persistent `••••••••` sealed fields | `nftables` `chain public_port_tripwire` + NFQUEUE event hook (exempting RFC1918/CGNAT/ULA LAN); `bin/securepc_comms_alerts.py` (mandatory TLS SMTP, Twilio/Telnyx SMS & Voice Call Preset List, Private Discord Bot Bridge with live LLM chat, headless PNG screenshots, `.docx` reports, and offline keywords `status`, `connections`, `blocks`, `dashboard`, `worldmap`, `report`) | `bin/securepc_comms_alerts.py`, `bin/build-firewall-ruleset.py`, `web/index.html`, `web/app.js` |
| **Holistic CNSA 2.0 `AES-256-GCM` OS Event DB & Multi-Map Reports** | `VirtualLock` + `CryptProtectMemory` in-memory key vault; CNG `AES-256-GCM` + `ML-KEM-1024` + `ML-DSA-87`/`SLH-DSA-256f` sealed Windows Event DB; `.docx`/`.html` Multi-Map Forensic Report Generator | `mlock()` ctypes non-paged key vault (`bin/securepc_pqc_crypto.py`); `AES-256-GCM` + `ML-KEM-1024` + `ML-DSA-87`/`SLH-DSA-256f` sealed Linux telemetry segments ingesting `journald`, `auth.log`/`secure`, `auditd` (`EXECVE`), `ufw`/`nft`, `sshd`, `sudo`/`polkit`, and `AppArmor`/`SELinux`; native Python OpenXML `.docx` + `.html` Multi-Map Report Generator | `bin/securepc_telemetry_db.py`, `bin/securepc_report_gen.py`, `bin/securepc_pqc_crypto.py` |

---

## 2. Color Palette, Eye-Comfort Contrast & Exact Layout Architecture

### 2.1 Anti-Glare Obsidian & Cyber-Emerald Design Tokens (`web/styles.css`)
Pure `#FFFFFF` text causes eye fatigue during extended SOC investigations. `SecurePC v3.0.3` adopts `WinSecurePC v2.0.5`'s calibrated soft white/grey primary text (`#dae1ea` — predominantly crisp white softened with cool slate grey) across every label, table cell, card title, and SVG node:

| Token | Hex / Value | Purpose |
| :--- | :--- | :--- |
| `--bg-window` | `#070b12` | Root full-viewport dark obsidian canvas |
| `--bg-header` | `#0b111b` | Top banner, navigation deck bar, and bottom status footer |
| `--bg-card` / `--bg-card-alt` | `#0e1622` / `#121d2c` | Sleek content-fitted cards (`10–14px` internal padding, `6px` radius) |
| `--bg-input` | `#090f18` | Text inputs, dropdowns, and sealed password boxes |
| `--text-primary` | `#dae1ea` | Eye-comfort soft white/grey mix (never `#ffffff`) |
| `--text-secondary` / `--text-muted` | `#9aaabc` / `#687a8e` | Field labels, timestamps, units, and secondary captions (`>= 4.5:1` contrast) |
| `--emerald` / `--emerald-dim` | `#00e070` / `rgba(0,224,112,0.16)` | Allowed traffic, active PQC vault, clean GGUF/package verdicts |
| `--crimson-bright` / `--crimson-dim` | `#ff5672` / `rgba(244,63,94,0.18)` | Blocked traffic, Forensics tab/sub-tab underline, `BLOCK TRAFFIC` octagon |
| `--amber-bright` / `--amber-dim` | `#fcc826` / `rgba(245,158,11,0.18)` | Non-FVEY logged flows, tripwire warnings, operator review decisions |
| `--cyan` / `--cyan-dim` | `#38bdf8` / `rgba(56,189,248,0.15)` | Heatmaps, LLM active sweep indicators, `📷 Screenshot` & `⧉ Full Screen` |

### 2.2 Three-Bar Chrome Geometry (Top Banner, 2nd Navigation Bar & Bottom Status Footer)

```mermaid
flowchart TB
    subgraph TOP["Top Banner (38px Fixed Height · --bright-toprow)"]
        TL["Left: [Clickable Shield + SECUREPC v3.0.3 -> About] · [NIC Dropdown] · [WAN IP · City, State (CC)] · [Data Total]"]
        TC["Center (Auto-Aligned · Hidden Unless Activate LLM = ON): [LLM: ▶ Start | ■ Stop | ↻ Auto]"]
        TR["Right: [● Live N] [● LAN N] [● Blocked N] [● Logged N] [✓ Ack Alerts] [? Help]"]
    end

    subgraph NAV["2nd Navigation & Tactical Bar (Zero-Shift 2.5px Active Bottom Underline)"]
        NT["Tabs: Live Connections | Local Network | Blocked | Allowlist & System | Ignored | Logging | Policies | Forensics | LLM* | PrivEsc & SUID | Hardening & Twin | Settings | About"]
        NR["Right Tools: [Quick Block + Block] [Filter] [↺ Cols] [☐ Pause / Row / Updates (3-Line Stacked)] [🛑 BLOCK TRAFFIC Octagon]"]
    end

    subgraph FOOT["Bottom Status Footer (28px Fixed Height)"]
        FL["Left: Live Action & Diagnostic Notice"]
        FR["Right: [FW Private · ON] · [↓ 2.48 MB/s ↑ 312 KB/s] · [CNSA 2.0 Dual-PQC · GeoIP (239 CC) · FVEY Tracked]"]
    end

    TOP --> NAV --> FOOT
```

---

## 3. Complete Page & Sub-Page Functional Specification

### 3.1 `Forensics` Workspace — 4 Red-Underlined Sub-Pages (`0px` Vertical Shift)
All four sub-pages share a single standardized Zulu/Local timeframe bar (`[ZULU (UTC)] Timeframe: [All][1h][Today][24h][7d][30d][90d] From/Time -> To/Time [Apply][Clear]`):

1. **Sub-Page 1: `◈ Network Traffic Analysis`**
   * Target process selector with top entry **`🌐 All Browsers & Accounts (Unified Map)`** plus toolbar button **`🌐 All Browsers`**.
   * **Single-Process 5-Tier Lineage:** `Parent (PPID) -> Investigated Process / Unmasked systemd Service & Package (Installed timestamp shown on card face) -> Config/Unit Files & Visited Websites -> Cross-Origin Ad/Iframe Triggers -> Allowed & Blocked Network Destinations`.
   * **Unified All-Browsers 6-Tier Lineage (`__ALL_BROWSERS__`):** Discovers all Linux profiles across Chromium, Google Chrome (`~/.config/google-chrome`), Brave (`~/.config/BraveSoftware/Brave-Browser`), Microsoft Edge (`~/.config/microsoft-edge`), Vivaldi (`~/.config/vivaldi`), and Firefox (`~/.mozilla/firefox` + Snap/Flatpak profile paths), snapshots locked SQLite WAL `History` + `Network Persistent State` (`h3` `UDP/443` QUIC endpoints) without locking running browsers, resolves signed-in accounts & `/u/N/` Google MultiLogin slots, and maps `Desktop Session -> Browser Engines -> Profiles & Accounts -> Websites -> Ad/Iframe Subframes -> QUIC/HTTPS Endpoints`.
   * Viewpoints: `⇄ Tiered Flow`, `⇣ Waterfall`, `◎ Orbiting`, `⬚ Select` marquee, collapse-into-parent `+N` pills, `🤖 LLM Analyze & Map`, popup-first `VirusTotal Analyze`, **`📷 Screenshot`** (auto-saves high-DPI `.png` to user's chosen directory), and **`⧉ Full Screen`**.

2. **Sub-Page 2: `⛨ Local System Analysis`** *(positioned directly between `Network Traffic Analysis` and `Data Tracker`)*
   * Correlates `/var/log/auth.log*`, `/var/log/secure*`, `systemd-journald` cursors, `/var/log/xrdp-sesman.log*`, `wtmp`, `sudo`, `su`, and `pkexec` across `⇄ Tiered Flow`, `⇣ Waterfall`, and `◎ Orbiting` maps with **`📷 Screenshot`** and **`⧉ Full Screen`**.

3. **Sub-Page 3: `⇅ Data Tracker`** *(renamed from `Data Transfer & Speeds`)*
   * Deduplicated columns (`Date & Time`, `Interface` *[includes link speed, e.g. `eth0 (1 Gbps)` — redundant `Type` column removed]*, `Dir`, `Process / Service`, `Port / Proto`, `Site / Domain`, `Remote IP` + `WHOIS`, `Peer / GW MAC`, `Down (↓)`, `Up (↑)`, `Total`, `Speed`, `Verdict`).
   * **Interactive Column Resizing:** Drag any column header divider to resize manually; **double-click any divider** to auto-fit column width to measured cell text; **`📷 Screenshot`** and **`⧉ Full Screen`** included.

4. **Sub-Page 4: `▤ Forensic Heatmaps`** *(4 Interactive Modes + Right-Click Cross-Map Pivoting + `📷 Screenshot`)*
   * **Mode 0 — `🌍 World Country Callouts`:** Renders real Natural Earth `1:50m` country outlines (`241` countries). Clicking any country (or scrolling mouse wheel) zooms smoothly (`1.0x .. 18.0x`) to reveal **`4,588` sub-national state/province/prefecture borders** and **`1,248` city pins** populated from the `3.39M`-range offline City/State GeoIP database. **Right-click** any country or city pin -> `Inspect Traffic & Process Flow in Network Traffic Analysis`, `Quick Block IP / Domain`, or `Ask LLM to Analyze`.
   * **Mode 1 — `📅 Calendar & Hourly Usage`:** Monthly outbound/total byte calendar heatmap; clicking any day renders its 24-hour (`00:00..23:00`) hourly heat tiles. **Right-click** any day or hour -> `Inspect Process Flows for Window in Network Traffic Analysis`.
   * **Mode 2 — `⚙ Services & Processes`:** Proportional treemap + ranked table with **`[✓] Services`** and **`[✓] Processes`** filter checkboxes. **Right-click** any service or process -> `Send to World Country Map (Filtered)`, `Send to Calendar & Hourly Usage (Filtered)`, `Send to Blue-Team Exposure Matrix (Filtered)`, or `Open Process Lineage in Network Traffic Analysis`.
   * **Mode 3 — `🛡 Blue-Team Exposure Matrix`:** Crosses top active daemons and processes against 8 defensive exposure vectors (`HTTPS 443`, `Cleartext 80/21`, `DNS 53/853`, `Remote Admin 22/3389`, `SMB/RPC`, `High/Custom Ports`, `Non-FVEY Foreign Geo`, `Outbound Ratio / Blocked`). **Right-click** any matrix cell -> `Inspect Actor Lineage in Network Traffic Analysis`.
   * Every heatmap mode includes **`📷 Screenshot`** (both in main window and `⧉ Full Screen` pop-out).

---

### 3.2 `LLM` Multi-Agent Defensive Forensics Workspace *(Hidden Unless `Activate LLM` = ON)*
1. **`◈ Director & Sub-Agents`:** On-demand Target (`PID / Service / IP / Domain`) + Forensic Question bar (`Analyze Target & Build Map`), 5 sleek agent status cards (`1. Forensics Director`, `2. Web & External Traffic`, `3. Services & Processes`, `4. Binary Hash & Signatures`, `5. Local IP & Port Traffic`), Executive Director Briefing, and Linux Package / ELF / Loaded `.so` / VirusTotal Verification Table.
2. **`⛨ Traffic & Threat Decisions`:** Filter tabs (`All Decisions`, `Blocked / Stopped`, `Suspicious Alerts`, `Allowed / Verified`, `Services & Binaries`) with 1-click operator **`Allow`**, **`Block`**, **`Ignore` / `Unignore`**, and **`Map ↗`** overrides.
3. **`🗺 Forensic Discovery Map`:** Full interactive flow map generated from LLM investigations with **`📷 Screenshot`** PNG export.

---

### 3.3 `Settings` Workspace — 3 Sub-Pages *(Non-Wiping Form State & Persistent `••••••••` Sealed Fields)*
* **Critical UX Invariant:** Background status polls and `Test` button callbacks (`applyCommsRuntimeStatusOnly`) update **only** status pills and counters—they **never** overwrite or blank out user input fields, and saved secret fields keep `••••••••` + `✓ Sealed` visible across saves and tab switches.
1. **`⚙ Display & Software Logs`:** `1:1` App/Tab Font `A−`/`A+`, Zulu/Local timezone, 7 date formats, 8 Zone & Color Brightness sliders (`45%..150%`), and 7 `.gz`-rotated software log streams (capturing detailed HTTP/socket/TLS error reasons for LLM, Discord, SMTP, and IPC diagnostics in `securepc-app.log`).
2. **`◈ LLM Engine & Local GGUF`:**
   * `Activate LLM` toggle + Connection selector: `Local / LAN LLM (URL + Port)`, `Embedded Local GGUF (llama.cpp GPU Sandbox)`, or `Cloud LLM API (ChatGPT / Claude / Gemini / Grok / Mistral / Groq / OpenRouter)`.
   * **Embedded Non-Root `llama.cpp` Sandbox Card:** `.gguf` file browser, **`🛡 Scan GGUF (gguf-recon)`**, **`✨ Lossless CDR Clean Copy`**, **`⬇ Auto-Install llama.cpp (GPU)`** (switches to `↻ Update llama.cpp` + `✓ NON-ROOT SANDBOX · bXXXXX` once installed), GPU Offload (`-ngl 99/48/24/0`), and Context Window (`4096/8192/16384`).
3. **`🚨 Emergency Alerts, Discord Bot & OS Logs`:**
   * **Card 1 — Encrypted Gmail / SMTP (`TLS 587 STARTTLS` or `465 Implicit TLS` Mandatory):** Sender, Recipients, 16-char Google App Token ID (`••••••••` `✓ Sealed`), `✉ Test Encrypted Email`, and copyable sanitized **Google App Token ID Setup Guide**.
   * **Card 2 — Outbound Public-Port Tripwire (`20, 21, 22, 23, 3389, 666`) + SMS & Automated Voice Call Preset List:** Blocks public IP/domain outbound connections on `20,21,22,23,3389,666` (RFC1918/ULA LAN logged-only), Twilio/Telnyx gateway + Verified Google Voice Caller ID + Preset Call/SMS List + `📞 Test SMS / Automated Call`.
   * **Card 3 — Private Discord Channel Bot Bridge:** Bot Token (`••••••••` `✓ Sealed`), numeric Private Channel ID, Allowed User ID(s), Forward Alerts toggle, live `CONNECTED` pill, `💬 Test Discord & Send Dashboard PNG`, and copyable sanitized **Discord Private Channel Bot Setup Guide**.
   * **Card 4 — Holistic Linux Event Log PQC Database (`AES-256-GCM`) & Multi-Map Report Export:** Ingests `journald`, `auth.log`/`secure`, `auditd`, `nftables`/`ufw`, `sshd`, `sudo`/`polkit`, and `AppArmor`/`SELinux` into hash-chained `AES-256-GCM` + `ML-DSA-87` segments, paired with **`📄 Export Multi-Map Report (.docx/.html)`**.

---

## 4. Linux Non-Root `llama.cpp` Sandbox & Cross-Distro Hardening Architecture

```mermaid
flowchart LR
    ZIP["Official ggml-org/llama.cpp\nLinux x64 Vulkan/CPU Tar/Zip\nTLS 1.3 + Full SHA-256 Gate"] --> BIN["/var/lib/securepc/engine/llama\nroot:root 0755 (Read+Exec Only)"]
    MOD["Local .gguf Model"] --> RECON["securepc_gguf_recon.py\nGGUF v2/v3 Bounds + EOF Polyglot\n+ Jinja2 AST + O_RDONLY Lock"]
    RECON --> DROP["De-Elevated Non-Root Spawn\nsetgid/setuid(nobody / securepc-llm)\nPR_SET_NO_NEW_PRIVS + RLIMIT_NPROC=1\n+ noexec Cache + Loopback Air-Gap"]
    BIN --> DROP
    DROP --> GATE["LlmActionSafetyGate\n5 Containment Verbs Only\n(Zero rm / Zero exec / Zero start)"]
```

1. **Zero-Root Execution:** `securepc_llama_sandbox.py` drops all supplementary groups, `setgid`/`setuid`s to an unprivileged dedicated `securepc-llm` (or `nobody` `65534`) account (`euid != 0`), sets `prctl(PR_SET_NO_NEW_PRIVS, 1)`, applies `resource.RLIMIT_NPROC = (1, 1)` / `bwrap --unshare-net` (or `nftables meta skuid securepc-llm ip daddr != 127.0.0.0/8 drop` + `ip6 daddr != ::1 drop`) so `llama-server` cannot spawn child shells, cannot modify any user `/home/*` or system file, and cannot send a single non-loopback packet.
2. **Seamless Top-Distro Compatibility (`install.sh`):**
   * Supports **Debian 12/13**, **Ubuntu 22.04/24.04/25.04+**, **Linux Mint 21/22**, **Pop!_OS**, **Kali**, **Fedora 40–42+**, **RHEL / Rocky / AlmaLinux 8–10**, **Arch / Manjaro**, **openSUSE Leap / Tumbleweed**, and **Alpine 3.19–3.21+**.
   * Isolates all firewall rules strictly inside `table inet securepc` (`priority filter - 15`) so `ufw`, `firewalld`, `Docker`, `Podman`, `WireGuard`, and `Tailscale` coexist with zero rule clobbering, runs `restorecon` automatically when `SELinux` is enforcing, and auto-selects `SQLCipher` or native `cryptography` `AES-256-GCM` storage so database encryption works out-of-the-box on every distro even when `libsqlcipher` is absent from base repositories.
