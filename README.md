<p align="center">
  <img src="securepc_banner.jpg" alt="SecurePC — Linux Kernel nftables Firewall, Endpoint Forensics & Post-Quantum Defense" width="100%">
</p>

# SecurePC (`v3.0.3`)

**Autonomous Linux Kernel `nftables` / `NFQUEUE` Firewall, Deterministic ELF & Package Forensics, Offline Sub-National GeoIP Telemetry, Self-Healing Hardening, and CNSA 2.0 Post-Quantum Containment Platform.**

[![Version](https://img.shields.io/badge/Release-v3.0.3-0f766e.svg)](CHANGELOG.md)
[![Distros](https://img.shields.io/badge/Linux-Debian%20%7C%20Ubuntu%20%7C%20Mint%20%7C%20Fedora%20%7C%20RHEL%20%7C%20Arch%20%7C%20openSUSE%20%7C%20Alpine-1e3a8a.svg)](docs/USER_GUIDE.md#1-supported-linux-distributions--installation)
[![PQC](https://img.shields.io/badge/Cryptography-CNSA%202.0%20ML--KEM--1024%20%7C%20ML--DSA--87%20%7C%20SLH--DSA%20%7C%20SQLCipher-065f46.svg)](docs/TECHNICAL_GUIDE.md#7-cnsa-20-post-quantum-cryptography-posix-mlock--holistic-os-event-db)
[![Telemetry](https://img.shields.io/badge/Forensics-100%25%20Local%20Measured%20Data-334155.svg)](docs/TECHNICAL_GUIDE.md)
[![License](https://img.shields.io/badge/License-GNU%20GPL%20v3.0-991b1b.svg)](LICENSE)

---

## Documentation

| Document | Scope |
| :--- | :--- |
| **[General User Guide (`docs/USER_GUIDE.md`)](docs/USER_GUIDE.md)** | Multi-distro Linux installation, console & GTK3 tray navigation, 4-deck Forensics maps & heatmaps, optional non-root `llama.cpp` setup, encrypted Gmail / SMS / Voice alerts, private Discord bot bridge, and report export. |
| **[Deep-Dive Technical Guide (`docs/TECHNICAL_GUIDE.md`)](docs/TECHNICAL_GUIDE.md)** | Full subsystem engineering breakdown, Mermaid architecture & packet-flow diagrams, binary atlas schemas, `nftables` + `NFQUEUE` DPI, non-root `llama.cpp` + `gguf-recon` containment, deterministic `dpkg`/`rpm`/`pacman` ELF verification, and CNSA 2.0 PQC specifications. |
| **[Linux Parity Upgrade Guide (`UPGRADE_GUIDE.md`)](UPGRADE_GUIDE.md)** | File-by-file architectural blueprint and `WinSecurePC v2.0.5` -> `SecurePC v3.0.3` cross-platform parity specification. |
| **[Changelog (`CHANGELOG.md`)](CHANGELOG.md)** | Release history and semantic versioning record through `v3.0.3`. |
| **[IP & Range Inventory (`IP-AND-RANGE-INVENTORY.md`)](IP-AND-RANGE-INVENTORY.md)** | Sovereign GeoIP blocklists, RFC private exemptions, and protocol range reference. |

---

## Overview

SecurePC is a zero-cloud Linux endpoint defense, network containment, and forensic triage platform engineered for full operational parity with **WinSecurePC** alongside native Linux privilege-escalation and kernel-hardening engines. Every network rule enforces inside kernel `nftables` (`table inet securepc`, with `iptables`/`ipset` fallback) and verdict-first `NFQUEUE` deep packet inspection; every binary digest, socket byte counter, browser `UDP/443` QUIC attribution, and `journald`/`auditd` correlation derives strictly from measured local OS state; and all persisted forensic databases, keys, and emergency alert credentials are sealed at rest under NIST FIPS 203/204/205 Post-Quantum Cryptography.

### Supported Linux Distributions
Out-of-the-box dependency resolution, init integration (`systemd`, `OpenRC`, `SysVinit`), and package manifest verification across:
* **Debian & Ubuntu Family (`apt` / `dpkg`):** Ubuntu (`20.04` / `22.04` / `24.04+`), Debian (`11` / `12` / `13`), Linux Mint (`21` / `22`), Pop!_OS, Kali Linux, Zorin OS, Elementary OS, Raspberry Pi OS.
* **Enterprise RHEL & Fedora Family (`dnf` / `yum` / `rpm`):** Fedora (`39–41+`), Red Hat Enterprise Linux (`8` / `9`), Rocky Linux (`8` / `9`), AlmaLinux (`8` / `9`), Oracle Linux.
* **Arch Family (`pacman`):** Arch Linux, Manjaro, EndeavourOS, Garuda.
* **SUSE & Alpine (`zypper` / `apk`):** openSUSE Leap & Tumbleweed, SLES 15, Alpine Linux (`3.19+`).

---

## Capability Matrix

| Subsystem | Operational Function | Enforcement & Verification Mechanism |
| :--- | :--- | :--- |
| **Kernel `nftables` Perimeter & Tripwires** | Regional GeoIP/SNI blocking, `< 50 ms` `BLOCK` emergency lockdown, and outbound high-risk port tripwire (`20, 21, 22, 23, 3389, 666`) | Atomic dual-stack `table inet securepc` + verdict-first `NFQUEUE` TLS SNI / DNS / split-SSH DPI; blocks public endpoints on tripwire ports while exempting and auditing private RFC1918/ULA LAN administration; `SSH/XRDP` anti-lockout guards |
| **Live Socket, QUIC & Browser Attribution** | Dual-stack TCP/UDP `/proc` PID tracking, multi-profile browser `UDP/443` QUIC (`h3`) logging, and signed-in account correlation | Kernel `ss -tinp` `tcp_info` per-socket RX/TX byte counters, immutable SQLite WAL snapshots across Chrome/Chromium/Brave/Edge/Vivaldi/Firefox (native, Snap, Flatpak), `/u/N/` MultiLogin attribution, and 3/3 TLS 1.3 WAN City/State quorum |
| **4-Deck Forensics & Sub-National Heatmaps** | Process/daemon causal graphs, Unified All-Browsers 6-Tier Flow Map, Local System Access Topology, Data Tracker, and 4-Mode Heatmaps | `Tiered Flow`, `Waterfall`, and `Host Core Orbit` canvases; Natural Earth Offline World Atlas (`241` countries, `4,588` states/prefectures, `1,248` cities, `3.39M` City GeoIP ranges); Calendar/24h Hourly; Services/Processes; Blue-Team 8-Vector Matrix; 1-click PNG `Screenshot` & right-click cross-map process-flow pivoting |
| **Deterministic Linux Binary & PrivEsc Forensics** | Offline ELF & OS package integrity, `systemd` unit unmasking, shared-object injection checks, and SUID/capability auditing | Deterministic `dpkg` `.md5sums`, `rpm -Vf`, and `pacman -Qkk` digest verification (zero LLM required); ELF64/32 `PT_GNU_STACK`/`PIE`/IMA checks; `/proc/<pid>/maps` `.so` path audit; SUID/SGID/GTFOBins/Polkit/sudoers scanner; 43-check self-healing Hardening & System Twin |
| **Optional Multi-Agent LLM & `gguf-recon` Sandbox** | Director + 4 Specialist Sub-Agents (`Web/Traffic`, `Services/Processes`, `Binary/Package`, `LAN/Port Tripwire`) via Embedded `.gguf`, Local URL, or Cloud API | Built-in SHA-256 verified `llama.cpp` Linux Vulkan/CPU auto-installer; runs strictly outside `root` (`securepc-llm`/`nobody` `UID != 0`, `PR_SET_NO_NEW_PRIVS=1`, `RLIMIT_CORE=0`, `127.0.0.1` air-gap); pre-load `gguf-recon` tensor/EOF/Jinja2 AST gate & Lossless CDR; 5 containment verbs only (zero file-delete, zero process-spawn) |
| **CNSA 2.0 PQC Vault, Alerts & Reporting** | Tamper-evident `SQLCipher` + OS event database, encrypted emergency notifications, private Discord bridge, and multi-map forensic reports | Hybrid `ML-KEM-1024 + X448` (`HKDF-SHA-512`), `SQLCipher` (`AES-256 + HMAC-SHA512`), POSIX `mlock(2)` key buffers, dual `ML-DSA-87 + SLH-DSA-SHA2-256f` signatures, holistic `journald`/`auth.log`/`auditd` ingestion, mandatory-TLS Gmail + SMS/Google Voice Preset Call List, private Discord bot, and `.docx`/`.html` reports |

---

## Visual Overview (`v3.0.3`)

### Live Socket Telemetry, WAN City/State Quorum, Centered LLM Bar & Emergency `BLOCK` Control
<p align="center">
  <img src="assets/console-live.png" alt="SecurePC v3.0.3 Live Connections, WAN City/State Quorum & Perimeter Console" width="100%">
</p>

### Forensics — Unified All-Browsers & Multi-Account QUIC Flow Map + Local System Access Topology
<p align="center">
  <img src="assets/console-forensics.png" alt="Unified All-Browsers & Signed-In Accounts 6-Tier QUIC/HTTPS Flow Map" width="49%">
  <img src="assets/console-access.png" alt="Local System Access & Privilege Escalation Topology Map" width="49%">
</p>

### Sub-National World Country & US State/City Zoom Heatmaps
<p align="center">
  <img src="assets/console-heatmap-world.png" alt="World Country & City Callouts Heatmap (241 Countries · 3.39M City Ranges)" width="49%">
  <img src="assets/console-heatmap-us-zoom.png" alt="Sub-National State Boundaries & Staggered City IP/Domain Callout Pins" width="49%">
</p>

### Deduplicated Per-Socket Data Tracker, Calendar/24h Hourly & Blue-Team 8-Vector Exposure Matrix
<p align="center">
  <img src="assets/console-data-tracker.png" alt="Per-Socket & Historical Data Tracker with Resizable Auto-Fit Columns" width="32%">
  <img src="assets/console-heatmap-calendar.png" alt="Daily Calendar & 24-Hour Outbound Transfer Breakdown" width="32%">
  <img src="assets/console-heatmap-exposure.png" alt="Blue-Team 8-Vector Service & Process Exposure Matrix" width="32%">
</p>

### Optional Multi-Agent Forensics LLM Director, Discovery Map & Non-Root `llama.cpp` / `gguf-recon` Sandbox
<p align="center">
  <img src="assets/console-llm-director.png" alt="Forensics LLM Director, 4 Sub-Agents & Deterministic Linux Package/ELF Audit" width="49%">
  <img src="assets/console-settings-llm.png" alt="Non-Root llama.cpp GPU Auto-Installer & gguf-recon Malware Gate" width="49%">
</p>

### Encrypted Alerts, Public-Port Tripwire, Private Discord Bridge & Self-Healing Linux Hardening
<p align="center">
  <img src="assets/console-settings-comms.png" alt="Mandatory-TLS Gmail, SMS/Voice Tripwire, Private Discord Bot & Holistic PQC OS Log DB" width="49%">
  <img src="assets/console-hardening.png" alt="Self-Aware Linux Hardening & Continuous System Twin" width="49%">
</p>

---

## Install, Verify & Launch

Requires Linux (`python3` `3.9–3.14+`, `openssl`, `iproute2`). The installer automatically provisions `nftables`, `libsqlcipher`, `python3-cryptography`, `polkit`, `logrotate`, `acl`, and GTK3 system tray bindings across `apt`, `dnf`, `yum`, `pacman`, `zypper`, and `apk`:

```bash
# 1. Clone repository and run cross-distro installer
git clone https://github.com/CROWInnovations/SecurePC.git
cd SecurePC
sudo ./install.sh

# 2. Run the 17-suite offline security, PQC, firewall, sandbox, RCE/BoF, and upgrade verification test runner
python3 -m unittest tests/test_securepc_v2.py -v

# 3. Verify live daemon, nftables perimeter, and CNSA 2.0 SQLCipher vault health
securepc doctor

# 4. Launch the 127.0.0.1 offline Forensic Console (and native GTK3 System Tray Shield)
securepc console
securepc tray &
```

### Key CLI Commands (`securepc`)

| Command | Description |
| :--- | :--- |
| `securepc console [--port N]` | Open the `127.0.0.1` authenticated Forensic Console (`18443` default, single-use bootstrap nonce + exact-port CSRF) |
| `securepc tray` | Launch the native GTK3 System Tray Shield |
| `securepc status` / `securepc doctor [--fix]` | Inspect firewall/daemon health or run 11-point PQC vault & IPC self-healing diagnostics |
| `securepc forensics <PID>` | Run deterministic `/proc` lineage, ELF digest, `dpkg`/`rpm`/`pacman`, and socket forensics on a PID |
| `securepc privesc [--all]` | Audit SUID/SGID binaries, Linux file capabilities, userspace root executables, and `sudoers` |
| `securepc harden scan` / `sudo securepc harden apply TIER_A_BUNDLE` | Run the 43-check workload-aware hardening audit or apply transactional Tier-A fixes with Dual-PQC rollback |
| `sudo securepc harden rollback --last` / `sudo securepc heal` | Revert the latest hardening transaction or run immediate subsystem self-healing |
| `securepc db-verify` / `sudo securepc db-rekey` | Verify `ML-DSA-87 + SHA-512` SQLCipher hash chain or rotate the PQC-wrapped database DEK |
| `sudo securepc allow <TARGET> [NOTE]` / `sudo securepc block <TARGET>` | Whitelist or block an IP, CIDR, `IP:Port`, or Domain across `nftables` and `NFQUEUE` DPI |
| `sudo securepc ignore <SCOPE> <PROC> <TARGET>` | Suppress repeating alert badges (`PROC_TARGET`, `DOMAIN`, `IP`) while keeping kernel blocks & SQLCipher logging active |
| `securepc update --check` / `sudo securepc update` | Check or apply release updates from GitHub (automatically cleans up retired runtime/web/list files & stale `.pyc` caches while preserving PQC keys, SQLCipher DB, models, and configs) |

For full operational walkthroughs, alert/Discord setup instructions, and subsystem specifications, consult the **[General User Guide](docs/USER_GUIDE.md)** and **[Deep-Dive Technical Guide](docs/TECHNICAL_GUIDE.md)**.

---

## Security & Data Integrity Invariants

1. **CNSA 2.0 Post-Quantum Data Protection:** Database and credential keys are encapsulated via hybrid `ML-KEM-1024 + X448` (`HKDF-SHA-512`), active key material is pinned in non-swappable RAM via POSIX `mlock(2)` and zeroed on teardown, forensic tables encrypt under `SQLCipher` (`AES-256-CBC + HMAC-SHA512`) and `AES-256-GCM`, and audit checkpoints carry dual `ML-DSA-87 + SLH-DSA-SHA2-256f` signatures with `.key.bak` self-healing.
2. **Strictly Non-Root De-Elevated LLM Containment:** Embedded `llama.cpp` executes strictly outside `root` (`securepc-llm` or `nobody`, `UID != 0`, zero fallback to `UID 0`) under `PR_SET_NO_NEW_PRIVS=1`, `RLIMIT_CORE=0`, `O_RDONLY` anti-TOCTOU file descriptor locking, and `127.0.0.1` loopback binding. Every `.gguf` model must pass static `gguf-recon` header, tensor, trailing-EOF polyglot, and Jinja2 `chat_template` SSTI verification prior to loading.
3. **Zero Fabricated Telemetry:** Missing or unmeasured OS counters are reported transparently as `0`, `—`, or `UNRATED / INSUFFICIENT_DATA`—never synthesized, smoothed, or estimated.

---

## License

Copyright © CROW Innovations. Distributed under the **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)**.
