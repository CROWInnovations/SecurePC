![SecurePC Banner](./securepc_banner.jpg)

# SecurePC (`v2.4.3`)

Autonomous Linux endpoint firewall, local network telemetry, multi-engine access topology & privilege analytics, interactive process forensics, SUID/PrivEsc auditing, and self-healing system hardening—secured end-to-end with **NIST FIPS 203 / 204 / 205 & NSA CNSA 2.0** Post-Quantum Cryptography.

- **Docs:** [`CHANGELOG.md`](./CHANGELOG.md) · [`IP-AND-RANGE-INVENTORY.md`](./IP-AND-RANGE-INVENTORY.md) · [`VERSION`](./VERSION)
- **Author:** [CROW Innovations](https://CROWinnovations.com) · **License:** [GNU GPL v3.0](./LICENSE)

---

## Console & Forensics Showcase

### Live Connections, Local Network & Universal Movable Columns
Color-coded real-time visibility across Allowed, Private LAN / Docker, Flagged Non-US (with FVEY & NATO/EU Ally classification), and Blocked flows—featuring clickable KPI drill-downs, live `ESTABLISHED` socket merge, 1-click **Allow** / **Ignore** / **Block** actions, sortable & drag-rearrangeable columns persisted across reboots, a native GTK3 system tray shield, and a `127.0.0.1`-only offline web console.

![SecurePC Live Connections Console](./assets/console-live.png)

### Multi-Engine Access Topology, 3-View Interactive Flow Map & Pop-Out Multi-Monitor Mode
Powered by an isolated, low-priority zero-network sidecar (`securepc-access-engine.service`: `Nice=15`, `CPUQuota=15%`, `MemoryMax=128M`, `IPAddressDeny=any`), the **Access Logging** deck renders a full-screen-height interactive **Access Topology & Privilege Flow Map** (`Source IPs & BMC KVM → Entry Vectors (SSH/XRDP/TTY) → OS Accounts → su/sudo Privilege Escalations`) paired with a resizable single-column scrollable analytics dock (explicit color swatch keys, click-day-to-zoom-hourly **Authentication Timelines**, **Source IP & Account Privilege Breakdowns**, and **Access Ledgers**):
- **3 Switchable Topology Views:** `⇄ Tiered Flow` (default 4-column pipeline), `⇣ Waterfall` (top-down cascade), and `◎ Host Core Orbit` (concentric security rings with accounts & root at the core).
- **Collapse Into Previous Card (`−` → `+`):** Clicking `−` on any card tucks it (and its sub-branch) directly into its previous card with a glowing `+` / `+N` badge on the previous card's outgoing edge to pop it back out.
- **Multi-Card Group Selection, Smooth `Fit` & Pop-Out Live Window (`⧉ Full Screen`):** Select single cards or groups (`Ctrl+Click`, `⬚ Select`, or `Shift+Drag` marquee) to drag in formation, align rows/columns, or isolate paths; auto-size with smooth 60fps **`Fit`**, `±10%` synced zoom steps, and cursor-anchored wheel zoom; or pop the map out into a standalone resizable multi-monitor live-updating window (`/?popout=access` or `/?popout=forensics`).

![SecurePC Access Topology Split Workspace and Tightened Visual Analytics](./assets/console-access.png)

![SecurePC Pop-Out Multi-Monitor Live Access Topology Map](./assets/console-access-popout.png)

### Smart Alert Suppression ("Ignored" Traffic) & Domain/IP Whitelist
Mute repeating background update or telemetry alerts (`Process + Target`, `Domain`, or `IP:Port`)—including orphan kernel `<idle>` TCP tear-down packets—so unread badges stay clean while **100% of `nftables` / NFQUEUE enforcement and `ML-DSA-87` SQLCipher audit logging remain active**, paired with a dedicated **Whitelist** tab supporting IPs, CIDRs, `IP:Port`, and Domains (`Exact + *.domain`).

![SecurePC Ignored Traffic and Alert Suppression](./assets/console-ignored.png)

### Deep Process Forensics & Interactive Flow Graph
Trace `/proc` parent ancestry, child binaries, browser tab correlation, ELF SHA-256 hashes, `dpkg`/`rpm` package integrity, and live network endpoints on a full-stage smooth-zooming SVG canvas—featuring rubber-band multi-card selection & group drag, collapse-into-previous-card (`−` → `+`), 8px magnetic alignment snap guides, auto-**`Fit`**, **`⧉ Full Screen`** multi-monitor pop-out mode, SVG export, and on-demand VirusTotal lookup.

![SecurePC Interactive Process Forensics Graph](./assets/console-forensics.png)

### Self-Aware Hardening, Persistence Hunter & Continuous System Twin
Cross-distro hardware, kernel, LSM (`AppArmor`/`SELinux`), and workload (`Docker`, `WireGuard`, `Tailscale`, `NVIDIA`, `Chromium`) awareness with automatic conflict guardrails, 4-tier blast-radius safety gating, transactional Dual-PQC rollback snapshots, and continuous self-healing.

![SecurePC Hardening and System Twin Console](./assets/console-hardening.png)

### PrivEsc & SUID Audit Scanner
Audits SUID/SGID binaries (with batched package verification & GTFOBins detection), Linux file capabilities, root-owned/writable executables in user space, root systemd targets, `/etc/ld.so.preload`, and `/etc/sudoers*` rules with signed report export.

![SecurePC PrivEsc and SUID Audit Scanner](./assets/console-privesc.png)

### Dedicated Settings & High-Efficiency 90-Day Software Logs Manager
Dedicated **Settings** deck managing SecurePC's internal software log streams (`securepc-app.log`, `blocked-alerts.log`, `non-us-traffic.log`, `outbound-internet.log`, `private-lan.log`, `connections.log`, `deadman-watchdog.log`)—featuring proactive `50 MB` in-daemon size rollover, `90-day` retention, `14` immediately-compressed gzip archives, persistent line-buffered handles reopened on `SIGHUP`, automatic localhost (`127.0.0.1` / `::1`) noise suppression, an optional **JSONL Mirror Files** toggle (`off` by default), 1-click **Rotate & Prune Now** (with SQLCipher WAL compaction), and a full-height live internal log viewer.

![SecurePC Settings and Software Logs Manager](./assets/console-settings.png)

### Post-Quantum Telemetry, Storage Footprint & Core Defense Architecture
Streamlined **About** deck displaying live SQLCipher database size, forensic archive footprint, initial OS filesystem birth/install timestamp, GitHub SemVer release comparison & 1-click Polkit updater, and the 6-subsystem Core Defense Architecture matrix.

![SecurePC About Telemetry and Core Defense Architecture](./assets/console-about.png)

---

## Core Capabilities

- **Multi-Backend Kernel Firewall & Anti-Bypass:** Dual-stack atomic `nftables` (`table inet securepc`) with `iptables`/`ipset` and Solaris `pf` fallback. Default-drop public inbound (`policy drop`), regional IP/domain blocking (China, Russia, Iran, 16 Middle East countries + 239-country FVEY & NATO/EU Ally matrix), outbound Public SSH blocking (`TCP/22` + split-packet DPI), silent anti-QUIC (`UDP/443`) fallback, and DoT/DoQ (`853`) + DoH (`443`) + browser policy enforcement.
- **Verdict-First NFQUEUE DPI & Domain Whitelisting:** Issues kernel verdicts immediately before `/proc` correlation via a bounded worker pool, with 2 KiB per-flow TCP prefix reassembly defeating segmented `"SSH-"` and TLS ClientHello SNI evasion, plus first-class Domain (`allowlist-domains.txt`) and IP/CIDR (`allowlist-ips.txt`) bypasses.
- **Isolated Multi-Engine Access Analytics Sidecar:** 5 decoupled micro-engines (`IncrementalIngest`, `LiveSessionProbe`, `TopologyFlowGraph`, `TimelineActivity`, `AttributionMatrix`) tailing SSH, XRDP (`3389`), Physical/BMC Console (`login`/`lightdm`), `su`, and `sudo` activity in `< 3 ms` per query under strict systemd cgroup & `IPAddressDeny=any` isolation.
- **NIST FIPS 203/204/205 & NSA CNSA 2.0 PQC Vault:** Encrypts forensic logs in `SQLCipher` (`AES-256-CBC + HMAC-SHA512`, `0.5s` / `64`-row batched WAL commits, cached prepared statements & incremental auto-vacuum) wrapped with **Hybrid `X448 + ML-KEM-1024 → HKDF-SHA512 → AES-256-GCM`**, hash-chained with **`ML-DSA-87`**, and dual-family co-signed with stateless hash-based **`SLH-DSA-SHA2-256f`** (with lossless SQLite/SQLCipher auto-migration, `.key.bak` shadow redundancy, and 4-tier cross-distro self-healing).
- **Self-Aware Hardening & Continuous Self-Healing:** Adapts kernel & network rules to active workloads, applies isolated drop-ins (`99-securepc-hardening.conf`) with post-apply health checks & automatic error-correcting rollback, heals drifted Tier-A controls & corrupted drop-ins, and tracks drift in SQLCipher.
- **Strict Privilege Separation:** Read-only Unix IPC (`0660 root:securepc` with concurrency, path-traversal & SSRF guards), single-use console bootstrap nonces, exact-port CSRF protection, and zero-cache Polkit (`auth_admin`) gating for all privileged actions.

---

## Install & Update

Requires Linux (`Ubuntu` / `Debian` / `Kali` / `Mint`, `RHEL` / `Rocky` / `AlmaLinux` / `Fedora`, `Arch` / `Manjaro`, `openSUSE`, `Alpine` — or Solaris 11.4), `python3` (`3.9–3.14+`), `openssl`, and `iproute2` (installer automatically installs `libsqlcipher`, `python3-cryptography`, `polkit`, `logrotate`, `acl`, and GTK3 tray libraries across `apt`, `dnf`, `yum`, `pacman`, `zypper`, and `apk`):

```bash
git clone https://github.com/CROWInnovations/SecurePC.git
cd SecurePC
sudo ./install.sh
```

Installer flags: `--backend <auto|nftables|iptables|solaris_ipf>`, `--no-browser-policy`, `--no-public-ssh-block`.

Check or upgrade from GitHub:

```bash
securepc update --check
sudo securepc update
```

Contributors can enable the automated **pre-commit & pre-push OPSEC sanitization hooks** (which auto-strip image EXIF/PNG metadata chunks and block any hostnames, OS usernames, `/home/*` paths, local LAN IPs/MACs, or secrets before commit/push):

```bash
./scripts/install-git-hooks.sh
```

---

## CLI Reference (`securepc`)

| Command | Description |
| :--- | :--- |
| `securepc console [--port N]` | Launch the offline `127.0.0.1` Forensic Web Console (supports `#live`, `#access`, `#ignored`, `#whitelist`, `#settings`, `#about`) |
| `securepc tray` | Start the native GTK3 System Tray Shield |
| `securepc status` / `doctor` | Show active firewall, monitor & access-engine status or run the 11-point health & PQC vault check |
| `securepc forensics <PID>` | Run deep `/proc` process forensics & execution graph on a PID |
| `securepc privesc [--all]` | Audit SUID/SGID, Linux capabilities, userspace-root files & sudoers |
| `securepc harden scan [--all]` | Run the self-aware 43-check hardening & persistence posture audit |
| `sudo securepc harden apply TIER_A_BUNDLE` | Transactionally apply safe Tier-A fixes with Dual-PQC rollback snapshot |
| `sudo securepc harden rollback --last` | Instantly revert the latest (or `--all`) hardening transaction |
| `sudo securepc heal` | Run immediate self-healing verification & repair across all subsystems |
| `securepc twin` | Print live System Twin hardware, LSM, workload & safety guardrail report |
| `securepc db-verify` / `sudo securepc db-rekey` | Verify `ML-DSA-87` + `SHA-512` chain or rotate the PQC-wrapped SQLCipher DEK |
| `securepc outbound\|lan\|non-us\|blocked [N]` | Inspect categorized network telemetry & blocked attempts |
| `securepc lookup <TARGET>` / `cert <IP>` | Attribute traffic by domain/IP/PID or inspect GeoIP + X.509 certificate |
| `sudo securepc allow <TARGET> [NOTE]` | Whitelist an IP/CIDR, `IP:Port`, or Domain (auto-resolves endpoints) & reload |
| `sudo securepc unallow <TARGET>` | Remove an IP/CIDR, Domain, or temporary entry from the active Whitelist |
| `sudo securepc allow-temp <CIDR> [MIN]` | Temporarily allowlist an IP/CIDR for `N` minutes (default `15m` kernel timeout) |
| `sudo securepc block <IP_OR_DOMAIN>` | Permanently block an IP/CIDR in `nftables` or domain via NFQUEUE DPI |
| `sudo securepc ignore <SCOPE> <PROC> <TARGET>` | Mute repeating alert badges (`PROC_TARGET`, `DOMAIN`, `IP`) while keeping blocks & SQLCipher logs |
| `sudo securepc unignore <ID_OR_TARGET>` | Remove an alert suppression rule & restore normal unread badges |
| `sudo securepc ack` | Acknowledge & zero active unread alert queues (history remains accessible) |
| `sudo securepc log-policy <MB> <DAYS> <ROT> [GZIP] [JSONL]` | Configure SecurePC Software Log max size, retention days, archive count, gzip & optional `.jsonl` mirror (`50 MB` / `90d` default) |
| `sudo securepc log-rotate-now` | Trigger immediate SecurePC software log rollover, gzip compression, expired archive prune & SQLCipher WAL compaction |
| `securepc update [--check\|--force]` | Check GitHub SemVer & upgrade in place |
| `sudo securepc reload` / `uninstall` | Atomically reload firewall/daemon or cleanly uninstall |

---

## Configuration (`/etc/securepc/`)

Apply edits to `/etc/securepc/securepc.conf` with `sudo securepc reload`:

| Setting | Default | Purpose |
| :--- | :--- | :--- |
| `FIREWALL_BACKEND` | `"auto"` | `auto`, `nftables`, `iptables`, or `solaris_ipf` |
| `DEFAULT_DROP_INBOUND` | `"1"` | Default-drop unsolicited public inbound traffic (`policy drop`) |
| `ALLOW_LAN_INBOUND` | `"1"` | Allow audited unicast RFC1918 LAN inbound (container bridges always allowed independently) |
| `INBOUND_LAN_TCP_PORTS` / `UDP` | `"22,80,443,3389"` / `"443"` | Allowed physical LAN ports (including SSH `22` & XRDP `3389`) when `ALLOW_LAN_INBOUND="0"` |
| `BLOCK_DOH_DOT` | `"1"` | Block DoT/DoQ (`853`) & public DoH resolvers (`443`) + SNI bypasses |
| `BLOCK_PUBLIC_QUIC` | `"1"` | Silently reject public `UDP/443` so browsers use inspected TCP/443 TLS 1.3 |
| `ENFORCE_SYSTEM_DNS_ONLY` | `"0"` | Optional strict mode blocking direct external port 53 (exempts LAN/Tailscale/Docker) |
| `BLOCK_PUBLIC_SSH` | `"1"` | Block outbound public `TCP/22` and non-standard port `SSH-` handshakes |
| `ENABLE_NFQUEUE_DPI` | `"1"` | Synchronous verdict-first DNS/SNI/HTTP/SSH inspection (`NFQUEUE_NUM="5353"`) |
| `ENFORCE_BROWSER_POLICIES` | `"1"` | Lock off DoH & ECH in Firefox, Chrome, Chromium, Brave, Edge & Vivaldi |
| `EXTRA_BLOCKED_COUNTRIES` | `""` | Additional 2-letter ISO country codes to block (e.g. `"KP,BY"`) |
| `SANDBOX_LAN_ONLY_USERS` | `""` | Local usernames restricted strictly to RFC1918 LAN communication |

Managed policy & retention files in `/etc/securepc/`:
- `allowlist-ips.txt` — Whitelisted IPv4/IPv6 CIDRs (enforces min `/16` v4 & `/48` v6) with timestamp/port/note annotations.
- `allowlist-domains.txt` — Whitelisted FQDNs & root domains (`Exact + *.domain` NFQUEUE & Non-US bypass).
- `blocklist-ips.txt` & `blocklist-domains.txt` — Custom permanent kernel IP/CIDR and DPI domain blocks.
- `ignore-rules.json` — Scoped alert-badge suppression rules (`PROC_TARGET`, `DOMAIN`, `IP`) preserving full enforcement & SQLCipher logging.
- `log-policy.json` — Internal SecurePC software log size cap (`50 MB`), rollover retention days (`90`), archive count (`14`), immediate gzip setting (`true`), and optional `.jsonl` mirror flag (`write_jsonl: false`), synced to `/etc/logrotate.d/securepc`.

---

## License

Copyright (C) 2026 [CROW Innovations](https://CROWinnovations.com). Licensed under the [GNU General Public License v3.0](./LICENSE). Provided "AS IS" without warranty of any kind.
