# Changelog

All notable changes to **SecurePC** are documented in this file.

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`MAJOR.MINOR.PATCH`).

---

## [1.1.0] - 2026-12-06

### Added
- **Default Outbound Public Internet SSH Blocking (`BLOCK_PUBLIC_SSH="1"`)**:
  - Kernel-level outbound `TCP/22` block rules across all supported backends (`nftables` `blk_pub_ssh`, `iptables`/`ip6tables` `SECUREPC_PUB_SSH`, and Solaris `pf`) targeting public Internet destinations (`[SECUREPC-BLK:PUBLIC-SSH]`) while automatically exempting Private RFC1918/ULA LAN subnets and `/etc/securepc/allowlist-ips.txt`.
  - Synchronous `NFQUEUE` deep-packet inspection (`bin/securepc-monitor.py`) across all outbound TCP initial payload packets (`ct original packets <= 6`) to detect and drop covert `SSH-` protocol handshakes over non-standard public ports, paired with active socket termination (`ss --kill`) and `[BLOCKED:PUBLIC-SSH]` alerting.
  - Installer flag `--no-public-ssh-block` and non-destructive upgrade backfill of `BLOCK_PUBLIC_SSH="1"` in `/etc/securepc/securepc.conf` (`install.sh`).
- **Private / LAN Inbound & Outbound Connection Auditing (`securepc lan` / `securepc private`)**:
  - Dedicated audit logs (`/var/log/securepc/private-lan.log`, `private-lan.jsonl`, and rolling `private-lan-summary.txt`) tracking non-loopback, non-multicast RFC1918, Link-Local, and IPv6 ULA inbound and outbound connections.
  - Kernel firewall connection-state logging for allowed Private LAN and custom allowlisted traffic (`[SECUREPC-IN:LAN]`, `[SECUREPC-OUT:LAN]`, `[SECUREPC-IN:ALLOW]`, `[SECUREPC-OUT:ALLOW]`).
  - Local listening-daemon resolution (`find_listening_process` in `bin/securepc-monitor.py`) attributing inbound LAN connections to the exact local server `PID`, `PPID`, user, service, and binary.
  - Interactive Console/SSH login summary section (`bin/securepc-login-notify.sh`) displaying recent Private/LAN accesses alongside blocked Public SSH attempt counters.
- **Explicit Release Versioning (`VERSION`, `securepc version`)**:
  - Added canonical `VERSION` file (`1.1.0`), installed to `/usr/local/lib/securepc/VERSION`.
  - Added `securepc version` (`-v` / `--version`) CLI command and version reporting in `securepc status` and CLI/daemon startup banners (`bin/securepc`, `bin/securepc-lib.sh`, `bin/securepc-banner.sh`, `bin/securepc_geo_cert.py`).

### Changed
- **`securepc reload` Readiness Synchronization (`bin/securepc`)**: Waits up to 6 seconds after restarting `securepc-monitor.service` to verify the synchronous `NFQUEUE` listener is bound in `/proc/net/netfilter/nfnetlink_queue` before returning.
- **Fallback Socket Attribution (`bin/securepc-monitor.py`)**: Retains kernel/ephemeral socket events under `kernel.net` / `netstack` instead of silently dropping unattributed short-lived allowed sockets, and excludes `PUBLIC-SSH` policy blocks from Non-US geolocation alert queues.
- **Installer & Desktop Alert Parity (`install.sh`, `bin/securepc-gui-notify.sh`)**: Pre-creates `private-lan.log`, `private-lan.jsonl`, and `private-lan-summary.txt` with `0640` `root:securepc` permissions and updated desktop notification copy to include Public SSH & DoH blocks.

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
