![SecurePC Banner](./securepc_banner.jpg)

# SecurePC (`v1.1.0`)

Host-level network security, GeoIP traffic blocking, outbound Public SSH blocking, anti-DoH/DoT domain enforcement, and process-level (`PID`, `PPID`, `Port`, `Binary`) Internet & Private LAN connection monitoring for Linux and Solaris/illumos.

- **Current Version:** `1.1.0` ([`VERSION`](./VERSION) · [`CHANGELOG.md`](./CHANGELOG.md) · [`IP-AND-RANGE-INVENTORY.md`](./IP-AND-RANGE-INVENTORY.md))

## Features

- **Multi-Backend Kernel Firewall (`auto` detection)**: Uses native dual-stack `nftables` (`table inet securepc`) on modern Linux (Ubuntu, Linux Mint, Debian, Kali, Fedora, RHEL, Arch, openSUSE), falls back automatically to `iptables` + `ip6tables` + `ipset` on legacy kernels, and supports Solaris `pf` (`solaris_ipf`).
- **Regional & Domain Blocking**: Blocks inbound and outbound IPv4/IPv6 traffic associated with China (`.cn`, Beijing ASNs, `aliyuncs.com`), Russia (`.ru`, `.su`, `.рф`), Iran (`.ir`, `.ایران`), and 16 Middle East country allocations, plus custom admin blocklists.
- **Public Internet SSH Blocking (`BLOCK_PUBLIC_SSH="1"`)**: Blocks outbound SSH connections to public Internet IPs and domains across both `TCP/22` at the kernel firewall layer and non-standard ports via synchronous `NFQUEUE` `SSH-` protocol banner inspection (with active socket termination), while permitting Private RFC1918 LAN SSH and explicit `/etc/securepc/allowlist-ips.txt` entries.
- **Anti-Bypass Enforcement**: Blocks encrypted DNS bypasses (`TCP/UDP 853` DoT/DoQ and `TCP/UDP 443` to public DoH resolvers), applies Firefox & Chromium/Chrome/Brave/Edge policies (`DnsOverHttpsMode=off`, `EncryptedClientHelloEnabled=false`), and inspects outbound DNS QNAMEs, TLS `ClientHello` SNI, HTTP `Host` headers, and SSH handshakes via fail-safe `NFQUEUE`.
- **Worldwide GeoIP, Private/LAN Auditing & OpenSSL X.509 Attribution**: Maps public connections across ~264k IPv4 and ~71k IPv6 RIR intervals, inspects allowed remote TLS certificates by IP, flags Non-US traffic on login, tracks inbound and outbound non-loopback Private/LAN (`RFC1918` / link-local / ULA) connections (`private-lan.log`, `private-lan.jsonl`, `private-lan-summary.txt`), and attributes both client and listening server sockets to exact local `PID`, `PPID`, user, service, and binary.
- **Hardened System Layout**: Installs root-owned binaries to `/usr/local/lib/securepc`, configuration to `/etc/securepc`, RIR lists to `/var/lib/securepc`, and `0750` audit logs to `/var/log/securepc` with early-boot `systemd` persistence (`Before=network-pre.target`).

## Install

Requires Linux (or Solaris 11.4), `python3` (standard library only), `openssl`, and `iproute2`.

```bash
git clone https://github.com/CROWInnovations/SecurePC.git
cd SecurePC
sudo ./install.sh
```

Optional installer flags:

```bash
sudo ./install.sh --backend <auto|nftables|iptables|solaris_ipf>
sudo ./install.sh --no-browser-policy       # Skip Firefox/Chromium DoH & ECH lock policies
sudo ./install.sh --no-public-ssh-block     # Allow outbound public Internet SSH (BLOCK_PUBLIC_SSH="0")
```

## Usage (`securepc`)

```bash
securepc version                    # Print installed SecurePC version
securepc doctor                     # Verify firewall, daemon, NFQUEUE, policies & permissions
securepc status                     # View version, active backend, set counters & service status
securepc outbound [N]               # View recent outbound internet connections
securepc lan [N]                    # View recent Private / LAN inbound & outbound connections (alias: private)
securepc non-us [N]                 # View flagged Non-US connections
securepc blocked [N]                # View blocked attempts (Public SSH, CN, RU, IR, ME, DoH)
securepc connections [N]            # View recent tracked network connections across all protocols
securepc lookup <TARGET>            # Attribute traffic by domain, IP, program, or PID
securepc cert <IP> [PORT] [SNI]     # Inspect RIR GeoIP & OpenSSL X.509 certificate for an IP
securepc banner                     # Preview interactive login summary (alias: login-banner)

sudo securepc allow <CIDR>          # Add IP/CIDR to /etc/securepc/allowlist-ips.txt & reload
sudo securepc block <TARGET>        # Block custom IP/CIDR or domain suffix & reload
sudo securepc ack                   # Clear unread alert queues
sudo securepc update-lists          # Refresh RIR GeoIP & ASN CIDR lists
sudo securepc reload [--backend X]  # Reload firewall rules, policies & daemon
```

## Configuration

Edit `/etc/securepc/securepc.conf` (and `/etc/securepc/{allowlist-ips,blocklist-ips,blocklist-domains}.txt`), then run `sudo securepc reload`:

- `FIREWALL_BACKEND="auto"` (`auto`, `nftables`, `iptables`, `solaris_ipf`)
- `OUTBOUND_BLOCK_ACTION="reject"` (`reject` or `drop`)
- `ENABLE_IPV6="1"`
- `BLOCK_DOH_DOT="1"`
- `BLOCK_PUBLIC_SSH="1"`
- `ENFORCE_BROWSER_POLICIES="1"`
- `ENABLE_NFQUEUE_DPI="1"`
- `NFQUEUE_NUM="5353"`
- `ENABLE_OPENSSL_PROBES="1"`
- `SANDBOX_LAN_ONLY_USERS=""`

## Uninstall

```bash
./uninstall.sh --dry-run            # Preview removal steps
sudo ./uninstall.sh                 # Interactive uninstall
sudo ./uninstall.sh --yes --purge   # Remove services, rules, policies, configs & logs
```

## License

Copyright (C) 2026 [CROW Innovations](https://crowinnovations.com). Licensed under the [GNU General Public License v3.0](./LICENSE).
