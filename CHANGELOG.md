# Changelog

All notable changes to **SecurePC** are documented in this file.

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`MAJOR.MINOR.PATCH`).

---

## [1.3.0] - 2026-12-06

### Added
- **Default-Drop Unsolicited Inbound & Unused Port Blocking (`DEFAULT_DROP_INBOUND="1"`)**:
  - Enforces default-drop inbound policy across `nftables` (`chain input` `policy drop;`), `iptables`/`ip6tables` (`SECUREPC_BLK_UNSOL_IN`), and Solaris `pf` (`block drop in log all`).
  - Blocks all unsolicited Public Internet inbound ports by default (`INBOUND_PUBLIC_TCP_PORTS=""`, `INBOUND_PUBLIC_UDP_PORTS=""`) and restricts Private LAN inbound traffic strictly to configured service ports (`INBOUND_LAN_TCP_PORTS="22,80,443"`, `INBOUND_LAN_UDP_PORTS="443"`), dropping all unused ports (`1–65535`) while preserving `ESTABLISHED,RELATED` flows, DHCPv4/v6 client replies, and RFC 4890 ICMP/ICMPv6 control packets.
  - Added rate-limited `[SECUREPC-BLK:UNSOLICITED-IN]` logging for unicast unsolicited port probes (silently dropping broadcast/multicast discovery chatter), health check verification in `securepc doctor`, and non-destructive upgrade backfill in `install.sh`.

---

## [1.2.0] - 2026-12-06

### Added
- **Direct GitHub Version Check & Self-Updater (`securepc update` / `--update` / `-u`)**:
  - Added `bin/securepc-update.py` using Python standard-library verified HTTPS (`TLSv1.2+`) to query the latest version directly from `CROWInnovations/SecurePC` (`VERSION` with GitHub Tags API fallback), compare Semantic Versions against the local installation, and perform a path-traversal-guarded in-place upgrade when GitHub has a newer release while preserving `/etc/securepc/*` policies and `/var/log/securepc/*` logs.
  - Added `--check` (`securepc check-update`) for unprivileged version checks and `--force` for clean reinstallation.

### Changed
- **Dynamic Local Listening-Port Attribution (`bin/securepc-monitor.py`)**: Replaced static port lists for inbound socket direction detection with live local listening-socket discovery (`is_local_listening_port`), accurately attributing inbound traffic across any bound service port on any host.
- **Sanitized Sandbox Chain Naming (`bin/build-firewall-ruleset.py`, `bin/securepc-monitor.py`)**: Standardized per-UID LAN sandbox chain/category labels to `SANDBOX-UID` (`SECUREPC_BLK_SANDBOX`) and standardized default TLS inspection port sets (`bin/securepc_geo_cert.py`).
- **Focused Documentation (`README.md`)**: Streamlined capabilities, installation/update workflows, CLI command table, and configuration reference.

---

## [1.1.0] - 2026-12-06

### Added
- **Default Outbound Public Internet SSH Blocking (`BLOCK_PUBLIC_SSH="1"`)**:
  - Kernel-level outbound `TCP/22` block rules across `nftables` (`blk_pub_ssh`), `iptables`/`ip6tables` (`SECUREPC_BLK_PUB_SSH`), and Solaris `pf` targeting public Internet destinations (`[SECUREPC-BLK:PUBLIC-SSH]`) while exempting Private RFC1918/ULA LAN subnets and `/etc/securepc/allowlist-ips.txt`.
  - Synchronous `NFQUEUE` deep-packet inspection (`bin/securepc-monitor.py`) across outbound TCP initial payload packets to detect and drop covert `SSH-` protocol handshakes over non-standard public ports with active socket termination (`ss --kill`).
  - Installer flag `--no-public-ssh-block` and non-destructive upgrade backfill of `BLOCK_PUBLIC_SSH="1"` in `/etc/securepc/securepc.conf` (`install.sh`).
- **Private / LAN Inbound & Outbound Connection Auditing (`securepc lan` / `securepc private`)**:
  - Dedicated audit logs (`/var/log/securepc/private-lan.log`, `private-lan.jsonl`, and `private-lan-summary.txt`) tracking non-loopback, non-multicast RFC1918, Link-Local, and IPv6 ULA inbound and outbound connections.
  - Local listening-daemon resolution (`find_listening_process`) attributing inbound LAN connections to the exact local server `PID`, `PPID`, user, service, and binary, plus Console/SSH login summary integration (`bin/securepc-login-notify.sh`).
- **Explicit Release Versioning (`VERSION`, `securepc version`)**:
  - Added canonical `VERSION` file installed to `/usr/local/lib/securepc/VERSION`, `securepc version` (`-v` / `--version`), and version headers across CLI status and banners.

### Changed
- **`securepc reload` Readiness Synchronization (`bin/securepc`)**: Waits up to 6 seconds after restarting `securepc-monitor.service` to verify the synchronous `NFQUEUE` listener is bound before returning.
- **Installer & Desktop Alert Parity (`install.sh`, `bin/securepc-gui-notify.sh`)**: Pre-creates `private-lan*` audit logs (`0640` `root:securepc`) and updated desktop notification copy to include Public SSH & DoH blocks.

---

## [1.0.1] - 2026-11-12

### Changed
- Renamed primary CLI utility from `securepc-ctl` to `securepc` across runtime scripts, login hooks, config comments, installer, uninstaller, and documentation (`b9c1c22`).
- Added automatic cleanup of legacy `securepc-ctl` and Python-packaged wrapper scripts during installation and uninstallation.

---

## [1.0.0] - 2026-11-11

### Added
- Initial production release of **SecurePC** (`183c29a`):
  - Multi-backend atomic firewall loader (`nftables` `table inet securepc`, `iptables`/`ip6tables` + `ipset`, and Solaris `pf`).
  - Inbound and outbound IPv4/IPv6 blocking for China (`.cn`, Beijing ASNs, `aliyuncs.com`), Russia (`.ru`, `.su`, `.рф`), Iran (`.ir`, `.ایران`), and 16 Middle East countries.
  - Anti-bypass blocking of DoT/DoQ (`TCP/UDP 853`) and public DoH resolvers (`TCP/UDP 443`), OS-level Firefox/Chromium DoH & ECH lock policies, and fail-safe `NFQUEUE` DNS/SNI/HTTP Host inspection.
  - Worldwide RIR GeoIP lookup engine (~264k IPv4 and ~71k IPv6 ranges), OpenSSL X.509 certificate country/SAN inspection, ftrace/socket `PID`/`PPID` process attribution, and interactive login alerts.
