# SecurePC (`v3.0.3`) — General User Guide: Linux Installation, Configuration & Daily Operations

This guide covers installing **SecurePC `v3.0.3`** across modern Linux distributions, navigating the dark-obsidian console and GTK3 system tray, investigating processes and browser sessions across all four Forensics sub-pages, configuring optional local/cloud LLM triage, and setting up encrypted Gmail, SMS/Google Voice tripwire alerts, and a private Discord bot channel.

> [!NOTE]
> For internal `nftables`/`NFQUEUE` packet pipelines, binary atlas schemas, non-root `llama.cpp` + `gguf-recon` sandbox enforcement, and CNSA 2.0 Post-Quantum Cryptography internals, see the **[Deep-Dive Technical & Architecture Guide](TECHNICAL_GUIDE.md)**.

---

## Table of Contents
1. [Supported Linux Distributions & Installation](#1-supported-linux-distributions--installation)
2. [Console Layout: Top Banner, Tactical Toolbar, Tabs & Status Footer](#2-console-layout-top-banner-tactical-toolbar-tabs--status-footer)
3. [Live Network Defense, LAN Visibility, Whitelist, Ignored & Emergency `BLOCK`](#3-live-network-defense-lan-visibility-whitelist-ignored--emergency-block)
4. [Forensics Suite: 4 Sub-Pages, World/State/City Heatmaps, Right-Click Pivots & PNG Screenshots](#4-forensics-suite-4-sub-pages-worldstatecity-heatmaps-right-click-pivots--png-screenshots)
5. [Optional Multi-Agent Forensics LLM & Non-Root `llama.cpp` / `gguf-recon` Setup](#5-optional-multi-agent-forensics-llm--non-root-llamacpp--gguf-recon-setup)
6. [Emergency Alerts (Mandatory-TLS Gmail, SMS/Voice, Public-Port Tripwire) & Private Discord Bot](#6-emergency-alerts-mandatory-tls-gmail-smsvoice-public-port-tripwire--private-discord-bot)
7. [Linux PrivEsc & SUID Auditor + Self-Aware Hardening & System Twin](#7-linux-privesc--suid-auditor--self-aware-hardening--system-twin)
8. [Display Ergonomics, 90-Day Log Retention, Report Export & Troubleshooting](#8-display-ergonomics-90-day-log-retention-report-export--troubleshooting)

---

## 1. Supported Linux Distributions & Installation

### Supported Linux Platforms
SecurePC `v3.0.3` automatically detects your distribution, package manager, init supervisor (`systemd`, `OpenRC`, `SysVinit`), and firewall backend (`nftables` primary, `iptables`/`ipset` fallback):
* **Debian / Ubuntu / Mint Family (`apt`):** Ubuntu `20.04` / `22.04` / `24.04+`, Debian `11` / `12` / `13`, Linux Mint `21` / `22`, Pop!_OS, Kali Linux, Zorin OS, Raspberry Pi OS (`x86_64` & `aarch64`).
* **Fedora / Enterprise Linux Family (`dnf` / `yum`):** Fedora `39–41+`, RHEL `8` / `9`, Rocky Linux `8` / `9`, AlmaLinux `8` / `9`, Oracle Linux.
* **Arch Family (`pacman`):** Arch Linux, Manjaro, EndeavourOS.
* **SUSE & Alpine (`zypper` / `apk`):** openSUSE Leap / Tumbleweed, SLES 15, Alpine Linux `3.19+`.

### Standard Installation
```bash
git clone https://github.com/CROWInnovations/SecurePC.git
cd SecurePC
sudo ./install.sh
```

What `sudo ./install.sh` configures automatically:
1. Installs required OS packages (`nftables`, `libsqlcipher`, `python3-cryptography`, `polkit`, `iproute2`, `logrotate`, `acl`, and GTK3 tray bindings).
2. Creates the `securepc` operator group (so your desktop user can view telemetry read-only without running the UI as `root`) and the strictly unprivileged `securepc-llm` system account (`UID != 0`, `/usr/sbin/nologin`) for optional local `.gguf` sandboxing.
3. Initializes your host's unique **CNSA 2.0 Post-Quantum Vault** (`/var/lib/securepc/keys`, `0700 root:root`) and encrypted **SQLCipher** forensic database (`/var/lib/securepc/events.db`).
4. Loads the atomic `table inet securepc` kernel firewall with anti-lockout exemptions for active `SSH`/`XRDP` LAN sessions, starts `securepc-monitor.service` and `securepc-access-engine.service`, and installs the desktop launcher + GTK3 system tray autostart entry.

### Optional Installer Flags
* `--backend <auto|nftables|iptables>` — Force a specific firewall backend (`auto` prefers `nftables`).
* `--no-public-ssh-block` — Disable public inbound/outbound `TCP/22` perimeter blocks (only use on dedicated public jump hosts).
* `--no-browser-policy` — Skip installing managed Chromium/Firefox DNS-over-HTTPS anti-bypass drop-ins.

### Launching the Console & System Tray
```bash
# Open the 127.0.0.1 Forensic Console in your default browser
securepc console

# Start the native GTK3 System Tray Shield (auto-starts on desktop login)
securepc tray &

# Run the 11-point system & PQC vault health check
securepc doctor
```

---

## 2. Console Layout: Top Banner, Tactical Toolbar, Tabs & Status Footer

<p align="center">
  <img src="../assets/console-live.png" alt="SecurePC v3.0.3 Main Console Layout" width="100%">
</p>

### Eye-Comfort Palette
All typography uses a soft, high-contrast white-grey (`#dae1ea`) over deep obsidian (`#070b12` / `#0e1622`) rather than harsh `#ffffff` glare, designed for extended SOC and blue-team sessions.

### Top Header Banner
* **Clickable SecurePC Brand Shield & Title (Top-Left):** Click the **SECUREPC** shield or title at any time to navigate directly to the **About** & Architecture Telemetry page (notice the obsolete `"SERVICE ON"` pill has been removed for a cleaner top deck).
* **NIC & Verified WAN City/State Quorum Chips:** Displays your active primary interface (`NIC · eth0 · ...`), your 3-provider TLS 1.3 quorum-verified public IP with offline **City, State, and Country** (`WAN · 198.51.100.42 · Washington, DC (US)`), and live session byte volume.
* **Auto-Centered LLM Controls (`LLM: ▶ Start | ■ Stop | ↻ Auto`):** Centered automatically in the top header **only** when **`Activate LLM`** is enabled in **Settings -> LLM Engine & Local GGUF**. When `Activate LLM` is unchecked, these controls and the `LLM` tab remain completely hidden.
* **PQC Tier Badge, Help & Acknowledge Alerts (Top-Right):** Shows active CNSA 2.0 vault status and 1-click alert queue acknowledgement.

### Navigation Bar & 2nd Tactical Toolbar
* **Theme-Matched Active Tab Underlines:** Every main tab and sub-page tab displays a crisp `2.5px` accent underline when active (`emerald`, `cyan`, or `crimson`) with zero vertical layout shift when switching tabs.
* **Quick Block & Filter Bar:** Instantly block any IP, CIDR subnet, or domain (`Quick Block`), filter visible rows, reset movable column order, toggle stacked **`PAUSE / ROW / UPDATES`** to freeze scrolling while copying cells, or engage the red **`BLOCK`** octagon for `< 50 ms` emergency external network lockdown.

### Bottom Status Footer
* Consolidates live enforcement posture on the left and places **`FW · NFTABLES ON`** plus live **`↓` Download / `↑` Upload transfer speeds** immediately to the left of the **`CNSA 2.0 · sqlcipher-aes256-hmac-sha512`** cryptographic summary.

---

## 3. Live Network Defense, LAN Visibility, Whitelist, Ignored & Emergency `BLOCK`

<p align="center">
  <img src="../assets/console-lan.png" alt="Local Network Interfaces, Docker Bridges & Active Peers" width="49%">
  <img src="../assets/console-blocked.png" alt="Blocked Connections, Public-Port Tripwire & Regional Flags" width="49%">
</p>

* **Live Connections:** Real-time view of outbound and inbound TCP/UDP sockets merged with kernel `NFQUEUE` TLS SNI, DNS, X.509 certificate verification (`View Cert`), PID/daemon attribution, and 1-click **`Ignore`** or **`Block`** controls.
* **Local Network (LAN):** Dedicated view of physical NICs, Docker/Podman/KVM bridges, active RFC1918/link-local peers, and local listening ports (`sshd`, `postgres`, `llama-server`) with 1-click **`Forensics`** inspection.
* **Blocked, Whitelist & Ignored:**
  * **Blocked:** Reviews every firewall block, malvertising domain drop, Public-Port Tripwire containment (`PUBLIC-PORT-TRIPWIRE-22`), and non-FVEY regional flag with **`Allow Domain`**, **`Allow IP`**, and **`Allow 15m`** controls.
  * **Whitelist:** Manages permanent IP/CIDR (`@custom_allow` kernel `nftables` set) and Domain (`Exact + *.domain` NFQUEUE DPI) bypasses.
  * **Ignored:** Suppresses repeating unread alert badges for noisy background daemons (`Process + Target`, `Domain`, or `IP`) while keeping **100% of kernel firewall blocks and SQLCipher audit logging active**.

<p align="center">
  <img src="../assets/console-whitelist.png" alt="Kernel nftables & NFQUEUE Domain Whitelist" width="49%">
  <img src="../assets/console-ignored.png" alt="Smart Alert Suppression (Ignored Rules)" width="49%">
</p>

* **Region & FVEY Policy:** Inspects the SQLCipher `ML-DSA-87` hash chain, rotates the database DEK, configures optional on-demand VirusTotal lookup, and toggles country-level blocks across all `239` RIR country allocations.

<p align="center">
  <img src="../assets/console-policy.png" alt="239-Country Sovereign GeoIP Policy & PQC Vault Controls" width="85%">
</p>

---

## 4. Forensics Suite: 4 Sub-Pages, World/State/City Heatmaps, Right-Click Pivots & PNG Screenshots

Opening the **Forensics** tab presents four specialized sub-pages in left-to-right investigative order, every one equipped with a **`📷 Screenshot`** button (both in standard view and in **`⧉ Full Screen`** pop-out windows) that opens a clean local Linux directory tree browser to auto-save crisp `.png` evidence snapshots anywhere in your home or case folder:

### 4.1 `◈ Network Traffic Analysis` & Unified All-Browsers QUIC/Account Flow Map
* Select any active process/PID—or choose **`🌐 All Browsers & Accounts (Unified QUIC/HTTPS Map)`** (or click **`🌐 All Browsers`**)—to render the interactive multi-tier causal graph tracing parent session ancestry -> browser engines (`Chrome`, `Chromium`, `Brave`, `Edge`, `Vivaldi`, `Firefox` across native, Snap, and Flatpak paths) -> individual profile directories & signed-in accounts (`/u/0`, `/u/1` MultiLogin) -> visited tabs & cross-origin ad subframes -> `UDP/443` QUIC (`h3`) and `TCP/443` network endpoints.
* Includes deterministic Linux package verification (`VERIFIED_OS_PACKAGE` via `dpkg`/`rpm`/`pacman` without needing an LLM), ELF capability/preload heuristics, card collapse (`−` -> `+`), rubber-band multi-select, **`📷 Screenshot`**, and **`⧉ Full Screen`**.

<p align="center">
  <img src="../assets/console-forensics.png" alt="Forensics — Network Traffic Analysis & Unified All-Browsers Flow Map" width="100%">
</p>

### 4.2 `⛨ Local System Analysis` & Multi-Monitor Pop-Out Map
* Powered by the zero-network `securepc-access-engine` sidecar, maps every authenticated source IP and console -> entry vector (`OpenSSH TCP/22`, `XRDP 3389`, `Physical/BMC TTY`) -> Linux user account -> `su`/`sudo` privilege escalation across **`⇄ Tiered Flow`**, **`⇣ Waterfall`**, and **`◎ Host Core Orbit`** views, paired with clickable daily/hourly authentication timelines and **`⧉ Full Screen`** pop-out mode.

<p align="center">
  <img src="../assets/console-access.png" alt="Forensics — Local System Analysis & Privilege Flow Map" width="49%">
  <img src="../assets/console-access-popout.png" alt="Full-Screen Multi-Monitor Pop-Out Live Topology Map" width="49%">
</p>

### 4.3 `⇅ Data Tracker` (Deduplicated, Resizable & Double-Click Auto-Fit Columns)
* Combines live kernel `ss -tinp` `tcp_info` socket counters with historical SQLCipher flow telemetry.
* **Deduplicated Layout:** Embeds link speed directly inside **`INTERFACE`** (`eth0 (2.5 Gbps)`), eliminating redundant adapter-type columns.
* **Interactive Column Sizing:** Drag any column header divider to resize manually, **double-click any divider** to auto-fit column width to its contents, or **right-click any row** to pivot straight into `Network Traffic Analysis` for that process.

<p align="center">
  <img src="../assets/console-data-tracker.png" alt="Forensics — Deduplicated Per-Socket Data Tracker" width="100%">
</p>

### 4.4 `▤ Forensic Heatmaps` (4 Interactive Modes + Right-Click Cross-Map Pivoting)
1. **🌍 World Country Callouts (with Sub-National State/Prefecture & City Zoom):**
   * Renders a true offline vector world map of **`241` countries** shaded by data volume and threat blocks, overlaid with glowing green (allowed) and crimson (blocked) city pins resolved from **`3,398,343` offline City GeoIP ranges**.
   * **Click any country** (or scroll the mouse wheel) to zoom smoothly into its **`4,588` states, provinces, and prefectures** plus major cities and staggered city `IP / Domain` callout labels. Click **`↺ World View`** to reset zoom.
   * **Right-click any country or city pin** to open **`◈ Inspect Traffic & Process Flow in Network Traffic Analysis`**, jumping directly to the exact initiating PID and process lineage graph.

<p align="center">
  <img src="../assets/console-heatmap-world.png" alt="World Country & City Callouts Heatmap" width="49%">
  <img src="../assets/console-heatmap-us-zoom.png" alt="Zoomed United States Sub-National State Borders & Staggered City Domain Pins" width="49%">
</p>

2. **📅 Calendar & Hourly Usage:**
   * Displays daily total and outbound byte volume tiles; **click any day** to load its **24-hour (`00:00–23:00`) hourly breakdown** on the right, and **right-click any day or hour** to inspect the exact processes responsible in `Network Traffic Analysis`.
3. **⚙ Services & Processes:**
   * Visualizes top data consumers with independent **`☑ Services`** and **`☑ Processes`** filter checkboxes. **Right-click (or click) any tile** to send that specific service or process directly to **`🌍 World Country Map`**, **`📅 Calendar & Hourly Usage`**, **`🛡 Blue-Team Exposure Matrix`**, or **`◈ Process Lineage`**.
4. **🛡 Blue-Team Exposure Matrix:**
   * Cross-correlates every active Linux daemon and process against **8 defender exposure vectors** (`HTTPS 443`, `Cleartext 80/21`, `DNS 53/853`, `Remote Admin 22/3389`, `SMB/RPC`, `High/Custom Ports`, `Non-FVEY Foreign Geo`, and `Blocked / Tripwire`). **Right-click any matrix cell** to trace its full process flow.

<p align="center">
  <img src="../assets/console-heatmap-calendar.png" alt="Calendar Daily & 24-Hour Hourly Usage Heatmap" width="32%">
  <img src="../assets/console-heatmap-actors.png" alt="Services & Processes Usage Treemap with Filter Checkboxes" width="32%">
  <img src="../assets/console-heatmap-exposure.png" alt="Blue-Team 8-Vector Defensive Exposure Matrix" width="32%">
</p>

---

## 5. Optional Multi-Agent Forensics LLM & Non-Root `llama.cpp` / `gguf-recon` Setup

SecurePC operates at 100% deterministic capability with **no LLM connected**. If you choose to enable AI-assisted triage, open **Settings -> `◈ LLM Engine & Local GGUF`**:

<p align="center">
  <img src="../assets/console-settings-llm.png" alt="Settings — Optional LLM Engine, Non-Root llama.cpp Auto-Installer & gguf-recon Gate" width="100%">
</p>

### 3 Supported Connection Modes
1. **Embedded Local GGUF (`llama.cpp` Non-Root GPU Sandbox):**
   * Click **`⬇ Auto-Install llama.cpp (GPU)`** to download the official `ggml-org/llama.cpp` Linux Vulkan/CPU release verified against GitHub's published SHA-256 digest.
   * Select a local `.gguf` model (`Browse...`), click **`🛡 Scan GGUF (gguf-recon)`** (or **`✨ Lossless CDR Clean Copy`** to strip unreferenced trailing bytes and dangerous Jinja2 templates into `.clean.gguf`), and click **`▶ Load in Sandbox`**.
   * `llama-server` runs strictly outside `root` (`securepc-llm` / `nobody` `UID != 0`, `PR_SET_NO_NEW_PRIVS=1`, `RLIMIT_CORE=0`, bound exclusively to `127.0.0.1`).
2. **Local / SSH-Tunneled Endpoint URL & Port:**
   * Connect to Ollama, `llama-server`, vLLM, or LM Studio (for example `http://127.0.0.1:11434` locally or over an SSH tunnel). Any connection or model-tag errors are logged with actionable detail in **Settings -> Display & Software Logs (`securepc-app.log`)**.
3. **Cloud API Key (CNSA 2.0 PQC Sealed):**
   * Supports OpenAI (`ChatGPT`), Anthropic (`Claude`), Google (`Gemini`), and xAI (`Grok`). Keys seal at rest with hybrid `ML-KEM-1024 + X448` + `AES-256-GCM`.

### Using the `LLM` Workspace (`Director & Sub-Agents`, `Traffic & Threat Decisions`, `Forensic Discovery Map`)
* Once **`Activate LLM`** is checked, use the centered top-banner **`▶ Start`**, **`■ Stop`**, and **`↻ Auto`** buttons (or **`▶ Run Correlated Sweep Now`**) to dispatch the **Forensics Director** and its 4 sub-agents (`Web & External Traffic`, `Services & Processes`, `Binary Hash & Signatures`, `Local IP & Port Traffic`).
* Review every automated action in **`Traffic & Threat Decisions`**, where you remain in final command with 1-click **`Allow`**, **`Block`**, **`Ignore`**, and **`Map ↗`** overrides, and export visual discovery graphs from **`Forensic Discovery Map`**.
* **Strict Containment Boundary:** The LLM can only flag suspicious activity, block public IPs/domains, or stop compromised non-protected daemons/PIDs—it **cannot** delete files, install software, start services/processes, or connect to external hosts.

<p align="center">
  <img src="../assets/console-llm-director.png" alt="LLM Director, 4 Sub-Agents & Deterministic Package/ELF Audit" width="32%">
  <img src="../assets/console-llm-decisions.png" alt="LLM Traffic & Threat Decisions with Allow/Block/Ignore Overrides" width="32%">
  <img src="../assets/console-llm-map.png" alt="LLM Forensic Discovery & Containment Map" width="32%">
</p>

---

## 6. Emergency Alerts (Mandatory-TLS Gmail, SMS/Voice, Public-Port Tripwire) & Private Discord Bot

Open **Settings -> `🚨 Emergency Alerts, Discord Bot & OS Logs`** to configure encrypted out-of-band notifications and the Private Discord SOC Bridge. Saving any section seals secrets with PQC and **never wipes or clears previously saved tokens**.

<p align="center">
  <img src="../assets/console-settings-comms.png" alt="Settings — Encrypted Gmail, Public-Port Tripwire, SMS/Voice, Private Discord Bot & Holistic OS Log DB" width="100%">
</p>

### 6.1 Outbound Public-Port Tripwire (`20, 21, 22, 23, 3389, 666`)
* When **`Tripwire Active`** is checked, any process attempting a direct outbound connection on ports **`20`, `21`, `22`, `23`, `3389`, or `666`** to a **Public Internet IP or external domain** is immediately blocked at the kernel/daemon layer and triggers high-priority Email, SMS / Automated Voice Call, and Discord notifications.
* **Private LAN Exemption:** Your everyday `SSH` (`22`), `FTP` (`21`), and `XRDP`/`RDP` (`3389`) administration inside private local subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, Tailscale `100.64.0.0/10`, `fc00::/7`) is **automatically permitted** and logged cleanly to `private-lan.log`.

### 6.2 Encrypted Gmail / SMTP Setup (Mandatory `STARTTLS 587` or `Implicit TLS 465`)
1. Ensure 2-Step Verification (Google Authenticator or Security Key) is active on your Google account at `https://myaccount.google.com/security`.
2. Visit `https://myaccount.google.com/apppasswords`, generate an App Password named `SecurePC`, and paste the 16-character token into **Google 16-Char App Token ID** (spaces are stripped automatically and sealed under PQC; plaintext port `25` is rejected).
3. Click **`✉ Test Encrypted Email`** to verify end-to-end TLS delivery.

### 6.3 SMS & Automated Emergency Voice Call Preset List (Verified Google Voice Caller ID)
* Enter your Twilio or Telnyx Account SID & Auth Token, set your **Verified Google Voice / Caller ID** (`+1...`), add your personal mobile number under **Preset SMS Number(s)**, and enter one or more numbers in **Automated Emergency Voice Call Preset List** to receive spoken automated voice callouts during critical tripwire blocks.

### 6.4 Private Discord Channel Bot Setup (Interactive Chat, Live Status & PNG Screenshots)
1. Open `https://discord.com/developers/applications` -> **New Application** -> **Bot**, enable **Message Content Intent**, and copy the **Bot Token** (starts with `MT...`) into **Discord Bot Token**.
2. Copy your **Application ID** from **General Information** (not the bot token) and invite the bot to your private server with `View Channels + Send Messages + Embed Links + Attach Files + Read Message History` (`permissions=117760`):
   `https://discord.com/oauth2/authorize?client_id=<YOUR_APPLICATION_ID>&scope=bot&permissions=117760`
3. In Discord **User Settings -> Advanced**, enable **Developer Mode**, right-click your private SOC channel -> **Copy Channel ID**, and right-click your own username -> **Copy User ID** into **Allowed Discord User ID(s)**.
4. Check **`Enable Discord Bridge`** and click **`Save Alerts & Discord`**. From your private channel you can type `status`, `connections`, `blocks`, `dashboard`, `worldmap`, `report`, `help`, or chat directly with the connected Forensics LLM.

---

## 7. Linux PrivEsc & SUID Auditor + Self-Aware Hardening & System Twin

SecurePC preserves and integrates two dedicated Linux kernel and privilege defense tabs:
* **`PrivEsc & SUID`:** Scans SUID/SGID binaries against package manifests and GTFOBins escalation patterns, audits Linux file capabilities (`cap_net_raw`, `cap_sys_admin`, etc.), flags root-owned writable files in userspace, and inspects `/etc/ld.so.preload` and `/etc/sudoers*`.
* **`Hardening & Twin`:** Runs a 43-check Linux `sysctl`, `AppArmor`/`SELinux`, `sshd`, and `systemd` audit guided by the **Continuous System Twin**, automatically guarding active `Docker`, `WireGuard`, `Tailscale`, and GPU workloads against disruptive changes while providing 1-click **`Apply Safe Tier-A Bundle`** and Dual-PQC signed **`Rollback Last`**.

<p align="center">
  <img src="../assets/console-privesc.png" alt="Linux PrivEsc, SUID/SGID & File Capabilities Scanner" width="49%">
  <img src="../assets/console-hardening.png" alt="Workload-Aware Linux Hardening & Continuous System Twin" width="49%">
</p>

---

## 8. Display Ergonomics, 90-Day Log Retention, Report Export & Troubleshooting

<p align="center">
  <img src="../assets/console-settings.png" alt="Settings — Display 1:1 Font Scale, Zulu/Local Time & Verbose App Logs" width="49%">
  <img src="../assets/console-about.png" alt="About — CNSA 2.0 Vault Telemetry, Release Verification & Architecture" width="49%">
</p>

* **True `1:1` Font Scale & Zulu/Local Time:** Adjust physical UI font size (`A-` / `A+`) at exact `1:1` pixel scale and toggle **`Zulu (UTC)`** vs local timezone at the top-right of **Settings**.
* **Multi-Map Forensic Reports (`.docx` & `.html`):** Click **`📄 Export Multi-Map Report (.docx/.html)`** in **Settings** or **LLM -> Forensic Discovery Map** to generate an executive Word `.docx` and dark-obsidian `.html` forensic report bundling your verified binary digests, network findings, and map telemetry into `/var/lib/securepc/reports/`.
* **In-App Upgrades & Automatic Obsolete-File Cleanup:** In **About -> Check GitHub -> Install Release** (or `sudo securepc update`), SecurePC installs the new release atomically and automatically removes retired runtime scripts, obsolete web assets, retired static lists tracked in `.install-manifest.json`, and stale `__pycache__/*.pyc` caches—while preserving your `/etc/securepc` policies, CNSA 2.0 PQC keys, SQLCipher `events.db`, `.gguf` models, and logs.
* **Troubleshooting Connection or Daemon Issues:**
  1. Open **Settings -> Display & Software Logs -> `securepc-app.log`** to read exact timestamped connection, TLS, HTTP status, IPC, or model errors.
  2. Run `securepc doctor` (or `sudo securepc heal`) from a terminal to verify and self-heal `nftables`, `/run/securepc` socket permissions, and the CNSA 2.0 SQLCipher database.
