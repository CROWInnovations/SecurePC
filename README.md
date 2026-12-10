![SecurePC Banner](./securepc_banner.jpg)

# SecurePC (`v2.2.0`)

Autonomous Linux endpoint firewall, local network telemetry, interactive process forensics, SUID/PrivEsc auditing, and self-healing system hardening—secured end-to-end with **NIST FIPS 203 / 204 / 205 & NSA CNSA 2.0** Post-Quantum Cryptography.

- **Docs:** [`CHANGELOG.md`](./CHANGELOG.md) · [`IP-AND-RANGE-INVENTORY.md`](./IP-AND-RANGE-INVENTORY.md) · [`VERSION`](./VERSION)
- **Author:** [CROW Innovations](https://CROWinnovations.com) · **License:** [GNU GPL v3.0](./LICENSE)

---

## Console & Forensics Showcase

### Live Connections, Local Network & PQC Telemetry
Color-coded real-time visibility across Allowed, Private LAN / Docker, Flagged Non-US, and Blocked flows, paired with a native GTK3 system tray shield out of window space and a `127.0.0.1`-only offline web console.

![SecurePC Live Connections Console](./assets/console-live.png)

### Deep Process Forensics & Interactive Flow Graph
Trace `/proc` parent ancestry, child binaries, browser tab correlation, ELF SHA-256 hashes, `dpkg`/`rpm` package integrity, and live network endpoints on a free-range draggable & branch-collapsible SVG canvas (`[−]`/`[+N]`, magnetic snap guides, right-click expand, SVG export, and on-demand VirusTotal lookup).

![SecurePC Interactive Process Forensics Graph](./assets/console-forensics.png)

### Self-Aware Hardening, Persistence Hunter & Continuous System Twin
Cross-distro hardware, kernel, LSM (`AppArmor`/`SELinux`), and workload (`Docker`, `WireGuard`, `Tailscale`, `NVIDIA`, `Chromium`) awareness with automatic conflict guardrails, 4-tier blast-radius safety gating, transactional Dual-PQC rollback snapshots, and continuous self-healing.

![SecurePC Hardening and System Twin Console](./assets/console-hardening.png)

### PrivEsc & SUID Audit Scanner
Audits SUID/SGID binaries (with batched package verification & GTFOBins detection), Linux file capabilities, root-owned/writable executables in user space, root systemd targets, `/etc/ld.so.preload`, and `/etc/sudoers*` rules with signed report export.

![SecurePC PrivEsc and SUID Audit Scanner](./assets/console-privesc.png)

---

## Core Capabilities

- **Multi-Backend Kernel Firewall & Anti-Bypass:** Dual-stack atomic `nftables` (`table inet securepc`) with `iptables`/`ipset` and Solaris `pf` fallback. Default-drop public inbound (`policy drop`), regional IP/domain blocking (China, Russia, Iran, 16 Middle East countries + 239-country FVEY matrix), outbound Public SSH blocking (`TCP/22` + split-packet DPI), silent anti-QUIC (`UDP/443`) fallback, and DoT/DoQ (`853`) + DoH (`443`) + browser policy enforcement.
- **Verdict-First NFQUEUE DPI:** Issues kernel verdicts immediately before `/proc` correlation via a bounded worker pool, with 2 KiB per-flow TCP prefix reassembly defeating segmented `"SSH-"` and TLS ClientHello SNI evasion.
- **NIST FIPS 203/204/205 & NSA CNSA 2.0 PQC Vault:** Encrypts forensic logs in `SQLCipher` (`AES-256-CBC + HMAC-SHA512`) wrapped with **Hybrid `X448 + ML-KEM-1024 → HKDF-SHA512 → AES-256-GCM`**, hash-chained with **`ML-DSA-87`**, and dual-family co-signed with stateless hash-based **`SLH-DSA-SHA2-256f`** (with automatic `.bak` self-healing and 4-tier cross-distro fallback).
- **Self-Aware Hardening & Continuous Self-Healing:** Adapts kernel & network rules to active workloads, applies isolated drop-ins (`99-securepc-hardening.conf`) with post-apply health checks & automatic error-correcting rollback, heals drifted Tier-A controls & corrupted drop-ins, and tracks drift in SQLCipher.
- **Strict Privilege Separation:** Read-only Unix IPC (`0660 root:securepc` with concurrency & SSRF guards), single-use console bootstrap nonces, exact-port CSRF protection, and zero-cache Polkit (`auth_admin`) gating for all privileged actions.
- **Direct GitHub SemVer Updater:** Verifies Semantic Versions against `CROWInnovations/SecurePC` over TLS 1.2+ in both the CLI (`securepc update`) and the Console **About** tab while preserving `/etc/securepc/*`, PQC keys, and audit logs.

---

## Install & Update

Requires Linux (or Solaris 11.4), `python3`, `openssl`, and `iproute2` (installer automatically installs `libsqlcipher`, `python3-cryptography`, and GTK3 tray libraries when available):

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

---

## CLI Reference (`securepc`)

| Command | Description |
| :--- | :--- |
| `securepc console [--port N]` | Launch the offline `127.0.0.1` Forensic Web Console |
| `securepc tray` | Start the native GTK3 System Tray Shield |
| `securepc status` / `doctor` | Show active backend/posture or run the 10-point health & PQC vault check |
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
| `sudo securepc allow\|block\|allow-temp <TARGET>` | Update permanent or 15-minute kernel-timeout policy rules |
| `securepc update [--check\|--force]` | Check GitHub SemVer & upgrade in place |
| `sudo securepc reload` / `uninstall` | Atomically reload firewall/daemon or cleanly uninstall |

---

## Configuration (`/etc/securepc/securepc.conf`)

Apply edits with `sudo securepc reload`:

| Setting | Default | Purpose |
| :--- | :--- | :--- |
| `FIREWALL_BACKEND` | `"auto"` | `auto`, `nftables`, `iptables`, or `solaris_ipf` |
| `DEFAULT_DROP_INBOUND` | `"1"` | Default-drop unsolicited public inbound traffic (`policy drop`) |
| `ALLOW_LAN_INBOUND` | `"1"` | Allow audited unicast RFC1918 LAN inbound (container bridges always allowed independently) |
| `INBOUND_LAN_TCP_PORTS` / `UDP` | `"22,80,443"` / `"443"` | Allowed physical LAN ports when `ALLOW_LAN_INBOUND="0"` |
| `BLOCK_DOH_DOT` | `"1"` | Block DoT/DoQ (`853`) & public DoH resolvers (`443`) + SNI bypasses |
| `BLOCK_PUBLIC_QUIC` | `"1"` | Silently reject public `UDP/443` so browsers use inspected TCP/443 TLS 1.3 |
| `ENFORCE_SYSTEM_DNS_ONLY` | `"0"` | Optional strict mode blocking direct external port 53 (exempts LAN/Tailscale/Docker) |
| `BLOCK_PUBLIC_SSH` | `"1"` | Block outbound public `TCP/22` and non-standard port `SSH-` handshakes |
| `ENABLE_NFQUEUE_DPI` | `"1"` | Synchronous verdict-first DNS/SNI/HTTP/SSH inspection (`NFQUEUE_NUM="5353"`) |
| `ENFORCE_BROWSER_POLICIES` | `"1"` | Lock off DoH & ECH in Firefox, Chrome, Chromium, Brave, Edge & Vivaldi |
| `EXTRA_BLOCKED_COUNTRIES` | `""` | Additional 2-letter ISO country codes to block (e.g. `"KP,BY"`) |
| `SANDBOX_LAN_ONLY_USERS` | `""` | Local usernames restricted strictly to RFC1918 LAN communication |

Custom policy files in `/etc/securepc/`: `allowlist-ips.txt` (enforces min `/16` v4 & `/48` v6), `blocklist-ips.txt`, `blocklist-domains.txt`.

---

## License

Copyright (C) 2026 [CROW Innovations](https://CROWinnovations.com). Licensed under the [GNU General Public License v3.0](./LICENSE). Provided "AS IS" without warranty of any kind.
