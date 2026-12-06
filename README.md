![SecurePC Banner](./securepc_banner.jpg)

# SecurePC (`v1.3.0`)

Host-level firewall enforcement, default-drop inbound & unused-port blocking, regional IP/domain blocking, outbound Public SSH blocking, anti-DoH/DoT enforcement, and process-level (`PID`, `PPID`, `User`, `Service`, `Binary`) connection auditing for Linux and Solaris/illumos.

- **Docs:** [`CHANGELOG.md`](./CHANGELOG.md) · [`IP-AND-RANGE-INVENTORY.md`](./IP-AND-RANGE-INVENTORY.md) · [`VERSION`](./VERSION)

## Capabilities & Features

- **Multi-Backend Kernel Firewall:** Automatically selects dual-stack `nftables` (`table inet securepc`) on modern Linux, falls back to `iptables` + `ip6tables` + `ipset` on legacy kernels, and supports Solaris `pf` (`solaris_ipf`) with early-boot `systemd` persistence (`Before=network-pre.target`).
- **Default-Drop Inbound & Unused Port Blocking:** Drops all unsolicited inbound connections from the public Internet by default (`policy drop`) and restricts Private LAN inbound access strictly to configured service ports (`22,80,443` TCP and `443` UDP by default), blocking all unused ports (`1–65535`) while permitting `ESTABLISHED,RELATED` replies, DHCP, and RFC 4890 ICMP/ICMPv6 control traffic.
- **Regional IP & Domain Blocking:** Blocks inbound, outbound, and container-forwarded IPv4/IPv6 traffic for China (`.cn`, `.中国`, Beijing ASNs, `aliyuncs.com`), Russia (`.ru`, `.su`, `.рф`), Iran (`.ir`, `.ایران`), and 16 Middle East country allocations (`AE, BH, CY, EG, IL, IQ, JO, KW, LB, OM, PS, QA, SA, SY, TR, YE`), plus admin-defined custom blocklists.
- **Public Internet SSH Blocking:** Blocks outbound SSH to public Internet destinations on `TCP/22` and drops covert `SSH-` protocol handshakes on non-standard ports via synchronous `NFQUEUE` inspection (while allowing Private LAN SSH and `/etc/securepc/allowlist-ips.txt`).
- **Encrypted DNS & SNI Anti-Bypass:** Blocks DoT/DoQ (`TCP/UDP 853`) and public DoH resolvers (`TCP/UDP 443`), installs OS-level Firefox & Chromium/Chrome/Brave/Edge policies (`DnsOverHttpsMode=off`, `EncryptedClientHelloEnabled=false`), and inspects outbound DNS QNAMEs, TLS `ClientHello` SNI, and HTTP `Host` headers.
- **Worldwide GeoIP, X.509 & Private/LAN Auditing:** Maps connections across ~264k IPv4 and ~71k IPv6 RIR ranges, inspects remote TLS certificates by IP, flags Non-US traffic on login, tracks inbound/outbound Private LAN (`RFC1918` / link-local / ULA) traffic, and attributes both client and listening sockets to exact local processes in tamper-protected `0750` `/var/log/securepc` logs.
- **Direct GitHub Self-Update:** Checks `CROWInnovations/SecurePC` over verified HTTPS and updates the local installation in place when a newer release is available while preserving `/etc/securepc/*` policies and `/var/log/securepc/*` audit logs.

## Install & Update

Requires Linux (or Solaris 11.4), `python3` (standard library only), `openssl`, and `iproute2`.

```bash
git clone https://github.com/CROWInnovations/SecurePC.git
cd SecurePC
sudo ./install.sh
```

Installer flags:
- `--backend <auto|nftables|iptables|solaris_ipf>` — Force a specific firewall backend
- `--no-browser-policy` — Skip Firefox/Chromium DoH & ECH lock policies
- `--no-public-ssh-block` — Allow outbound public Internet SSH (`BLOCK_PUBLIC_SSH="0"`)

Check for updates and upgrade in place directly from GitHub:

```bash
securepc --update --check           # Check GitHub version without modifying the system
sudo securepc --update              # Update local SecurePC installation if GitHub is newer
```

## CLI Options (`securepc`)

| Command | Description |
| :--- | :--- |
| `securepc status` | Show version, active firewall backend, inbound/outbound posture & service status |
| `securepc doctor` | Run 8-point security, default-drop inbound, NFQUEUE, policy & permission check |
| `securepc outbound [N]` | Show recent outbound Internet connections |
| `securepc lan [N]` | Show recent Private / LAN inbound & outbound connections (`private`) |
| `securepc non-us [N]` | Show flagged Non-US connections & unread login summary |
| `securepc blocked [N]` | Show blocked attempts (Unsolicited Inbound, Public SSH, CN, RU, IR, ME, DoH) |
| `securepc connections [N]` | Show recent tracked connections across all protocols |
| `securepc lookup <TARGET>` | Attribute traffic by domain, IP, program name, or `PID` |
| `securepc cert <IP> [PORT] [SNI]` | Inspect RIR GeoIP country & OpenSSL X.509 certificate for an IP |
| `securepc banner` | Preview interactive Console/SSH login traffic summary |
| `securepc version` | Print installed SecurePC version (`--version`, `-v`) |
| `securepc update [--check\|--force]` | Check GitHub & update local installation if newer (`--update`, `-u`) |
| `sudo securepc allow <CIDR>` | Add IP/CIDR to `/etc/securepc/allowlist-ips.txt` & reload |
| `sudo securepc block <TARGET>` | Add IP/CIDR or domain suffix to `/etc/securepc/blocklist-*` & reload |
| `sudo securepc ack` | Clear unread login alert queues (preserves historical logs) |
| `sudo securepc update-lists` | Rebuild RIR GeoIP & ASN CIDR tables from upstream feeds & reload |
| `sudo securepc reload [--backend X]` | Atomically reload firewall rules, browser policies & daemon |
| `sudo securepc uninstall [OPTIONS]` | Cleanly remove services, rules & hooks (`--dry-run`, `--yes`, `--purge`) |

## Configuration (`/etc/securepc/securepc.conf`)

Reload after editing with `sudo securepc reload`:

| Setting | Default | Values / Purpose |
| :--- | :--- | :--- |
| `FIREWALL_BACKEND` | `"auto"` | `auto`, `nftables`, `iptables`, `solaris_ipf` |
| `DEFAULT_DROP_INBOUND` | `"1"` | `1` (drop unsolicited inbound & block unused ports) or `0` |
| `INBOUND_LAN_TCP_PORTS` | `"22,80,443"` | Allowed Private LAN TCP ports/ranges (all other ports dropped) |
| `INBOUND_LAN_UDP_PORTS` | `"443"` | Allowed Private LAN UDP ports/ranges (all other ports dropped) |
| `INBOUND_PUBLIC_TCP_PORTS` | `""` | Allowed Public Internet TCP ports (empty = block all) |
| `INBOUND_PUBLIC_UDP_PORTS` | `""` | Allowed Public Internet UDP ports (empty = block all) |
| `OUTBOUND_BLOCK_ACTION` | `"reject"` | `reject` (fast TCP RST / ICMP reject) or `drop` (silent) |
| `ENABLE_IPV6` | `"1"` | `1` (enforce IPv6 GeoIP/DPI & default-drop) or `0` |
| `BLOCK_DOH_DOT` | `"1"` | `1` (block DoT/DoQ `853` & public DoH resolvers) or `0` |
| `BLOCK_PUBLIC_SSH` | `"1"` | `1` (block public Internet SSH on `TCP/22` + DPI) or `0` |
| `ENFORCE_BROWSER_POLICIES` | `"1"` | `1` (lock browser DoH=off & ECH=false) or `0` |
| `ENABLE_NFQUEUE_DPI` | `"1"` | `1` (synchronous DNS/SNI/HTTP/SSH payload inspection) or `0` |
| `NFQUEUE_NUM` | `"5353"` | Netfilter queue number used by `securepc-monitor.service` |
| `ENABLE_OPENSSL_PROBES` | `"1"` | `1` (inspect X.509 certificates on allowed public IPs) or `0` |
| `SANDBOX_LAN_ONLY_USERS` | `""` | Space-separated local usernames restricted to RFC1918 LAN only |

Custom policy files in `/etc/securepc/`: `allowlist-ips.txt`, `blocklist-ips.txt`, `blocklist-domains.txt`.

## License

Copyright (C) 2026 [CROW Innovations](https://crowinnovations.com). Licensed under the [GNU General Public License v3.0](./LICENSE).
