# SecurePC (`v3.0.3`) — Deep-Dive Technical & Architecture Guide

This specification details the internal Linux kernel enforcement pipelines, binary offline atlas formats, deterministic ELF and package manifest verifiers, multi-browser SQLite WAL + `UDP/443` QUIC attribution engine, non-root `llama.cpp` + `gguf-recon` containment architecture, and NIST FIPS 203/204/205 (CNSA 2.0) Post-Quantum Cryptographic (PQC) vault powering **SecurePC `v3.0.3`**.

> [!IMPORTANT]
> All IP, MAC, domain, and identity examples in this specification use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 7042 (`00:53:00:...`), and RFC 2606 (`.example`) documentation ranges. Zero live host or personal telemetry is stored in code, tests, or documentation.

---

## Table of Contents
1. [Three-Tier Linux Privilege Separation & IPC Architecture](#1-three-tier-linux-privilege-separation--ipc-architecture)
2. [Kernel `nftables` Perimeter, Verdict-First `NFQUEUE` DPI & Public-Port Tripwire](#2-kernel-nftables-perimeter-verdict-first-nfqueue-dpi--public-port-tripwire)
3. [Kernel `tcp_info` Byte Telemetry, Multi-Profile QUIC Attribution & 3/3 WAN Quorum](#3-kernel-tcp_info-byte-telemetry-multi-profile-quic-attribution--33-wan-quorum)
4. [Deterministic Linux Package Manifest, ELF Header & `/proc/<pid>/maps` Verification](#4-deterministic-linux-package-manifest-elf-header--procpidmaps-verification)
5. [4-Mode Sub-National Forensic Heatmaps & Packed Binary Atlas Formats](#5-4-mode-sub-national-forensic-heatmaps--packed-binary-atlas-formats)
6. [Non-Root `llama.cpp` Sandbox, `gguf-recon` AST Gate, Lossless CDR & Multi-Agent Director](#6-non-root-llamacpp-sandbox-gguf-recon-ast-gate-lossless-cdr--multi-agent-director)
7. [CNSA 2.0 Post-Quantum Cryptography, POSIX `mlock()` & Holistic OS Event DB](#7-cnsa-20-post-quantum-cryptography-posix-mlock--holistic-os-event-db)
8. [Encrypted Alerting, Private Discord Bridge & Zero-Dependency OpenXML Report Engine](#8-encrypted-alerting-private-discord-bridge--zero-dependency-openxml-report-engine)
9. [Input Hardening, Linux PrivEsc/Hardening Engines & 14-Suite Verification Matrix](#9-input-hardening-linux-priveschardening-engines--14-suite-verification-matrix)

---

## 1. Three-Tier Linux Privilege Separation & IPC Architecture

SecurePC splits execution across four privilege-separated domains communicating exclusively over `0660 root:securepc` Unix domain sockets (`AF_UNIX`) and `127.0.0.1` authenticated loopback channels:

```mermaid
flowchart TB
    subgraph DESKTOP["Tier 1: Unprivileged Operator Session (UID >= 1000 · group: securepc)"]
        WEB["securepc-console.py (127.0.0.1 Loopback · Single-Use Nonce · Exact-Port CSRF)"]
        TRAY["securepc-tray.py (Native GTK3 Shield) & securepc CLI"]
    end

    subgraph DAEMONS["Tier 2: Root Enforcement & Zero-Net Access Sidecar (systemd Hardened)"]
        MON["securepc-monitor.py (NFQUEUE Verdict-First DPI + ss tcp_info + Tripwire)"]
        IPC["SecurePCIPCServer (/run/securepc/control.sock · 128 KiB Guard)"]
        ACC["securepc-access-engine.py (Nice=15 · CPUQuota=15% · IPAddressDeny=any)"]
        HELPER["securepc-admin-helper (Zero-Cache Polkit auth_admin Gate)"]
        NFT["Kernel nftables (table inet securepc · Coalesced RIR Sets)"]
    end

    subgraph VAULT["CNSA 2.0 Cryptographic Storage (/var/lib/securepc/keys & /var/lib/securepc)"]
        SQLC["SQLCipher events.db (AES-256-CBC + HMAC-SHA512 + ML-DSA-87 Chain)"]
        TELDB["SecurePCTelemetryDB (AES-256-GCM + mlock() + journald/auditd Segments)"]
    end

    subgraph LLMSBOX["Tier 3: Strictly De-Elevated LLM Sandbox (securepc-llm / nobody · UID != 0)"]
        RECON["securepc_gguf_recon.py (Static GGUF v2/v3 + Jinja2 AST + Lossless CDR)"]
        LLAMA["llama-server (PR_SET_NO_NEW_PRIVS=1 · RLIMIT_CORE=0 · 127.0.0.1 Air-Gap)"]
    end

    WEB <-->|"Read-Only AF_UNIX IPC"| IPC
    WEB -->|"Mutating Actions via pkexec Polkit"| HELPER
    TRAY <--> IPC
    HELPER --> NFT
    MON <--> NFT
    MON --> SQLC
    IPC <--> SQLC
    IPC <--> TELDB
    IPC <-->|"/run/securepc/access.sock"| ACC
    IPC -->|"O_RDONLY Anti-TOCTOU Lock"| RECON
    RECON -->|"Verified CLEAN"| LLAMA
    IPC <-->|"http://127.0.0.1:11435"| LLAMA
```

### Runtime Module Map (`bin/`)

| Module | Subsystem Responsibility |
| :--- | :--- |
| `bin/build-firewall-ruleset.py` | Compiles `239` country RIR allocations, allowlists, emergency lockdown switches, and outbound Public-Port Tripwire sets into atomic `nftables` (`table inet securepc`) or `iptables`/`ipset` transactions. |
| `bin/securepc-monitor.py` | Verdict-first multi-worker `NFQUEUE` packet inspector (DNS QNAME, TLS ClientHello SNI, HTTP Host, 2 KiB split-packet `"SSH-"` prefix reassembly), `/proc` PID mapper, and `0.5s` batched SQLCipher writer. |
| `bin/securepc_ipc.py` | Bounded Unix-socket control server (`128 KiB` payload cap), `3s` write-invalidated status cache (`< 2 ms` latency), and dispatcher for all Forensics, Atlas, LLM, Comms, PrivEsc, and Hardening operations. |
| `bin/securepc-access-engine.py` | Isolated zero-network sidecar (`IPAddressDeny=any`) running 5 micro-engines over `auth.log*`, `secure*`, `wtmp`, `utmp`, and incremental `journalctl --after-cursor` streams. |
| `bin/securepc_world_atlas.py` | Packed binary reader for `world-countries.bin`, `world-admin1.bin.gz`, `world-cities.bin`, and `3,398,343`-range `geoip-city.bin.gz` (`0.44s` cold load, `O(log N)` zero-allocation `struct.unpack_from` binary search). |
| `bin/securepc_transfers.py` | Per-socket Linux `ss -tinp` `tcp_info` (`bytes_received`, `bytes_acked`) delta speed tracker, `/sys/class/net/<nic>/speed` probe, and `/proc/net/arp` + `ip neigh` MAC resolver. |
| `bin/securepc_browser_quic.py` | Multi-profile Chromium/Firefox (`~/.config`, `~/snap`, `~/.var/app`) immutable SQLite WAL snapshotter, signed-in account & `/u/N/` MultiLogin parser, `UDP/443` QUIC (`h3`) endpoint extractor, and 6-tier `__ALL_BROWSERS__` flow graph builder. |
| `bin/securepc_binary_trust.py` | Deterministic `dpkg` `.md5sums`, `rpm -Vf`, and `pacman -Qkk` verifier, ELF64/32 `PT_GNU_STACK`/`PIE`/IMA header parser, `/proc/<pid>/maps` rogue `.so` detector, and `systemd` unit unmasking engine. |
| `bin/securepc_gguf_recon.py` & `bin/securepc_llama_sandbox.py` | Static GGUF v2/v3 malware/SSTI/polyglot gate, Lossless CDR `.clean.gguf` rewriter, SHA-256 verified `llama.cpp` GPU installer, and non-root (`UID != 0`, `NO_NEW_PRIVS`) sandbox supervisor. |
| `bin/securepc_llm_engine.py` | Optional Forensics Director + 4 Sub-Agents (`director`, `sub_web`, `sub_proc`, `sub_binary`, `sub_lan`), `LlmActionSafetyGate` (5 containment verbs only), and operator override ledger. |
| `bin/securepc_pqc_crypto.py`, `bin/securepc_db.py`, `bin/securepc_telemetry_db.py` | CNSA 2.0 Hybrid `ML-KEM-1024 + X448` key encapsulation, dual `ML-DSA-87 + SLH-DSA-SHA2-256f` signatures, POSIX `mlock()` secret buffers, SQLCipher 4K `HMAC-SHA512` engine, and `AES-256-GCM` holistic OS event segments. |
| `bin/securepc_comms_alerts.py` & `bin/securepc_report_gen.py` | Public-Port Tripwire evaluator, mandatory-TLS `587`/`465` SMTP client, Twilio/Telnyx SMS + Automated Voice Call dispatcher, Private Discord Bot Gateway/REST bridge, and OpenXML `.docx`/`.html` report generator. |

---

## 2. Kernel `nftables` Perimeter, Verdict-First `NFQUEUE` DPI & Public-Port Tripwire

### 2.1 Atomic `table inet securepc` Pipeline
`bin/build-firewall-ruleset.py` emits a single atomic `nft -f` transaction that swaps `table inet securepc` without transient packet leaks:

```mermaid
flowchart LR
    PKT["Inbound / Outbound Packet\n(IPv4 & IPv6)"] --> LOOP["Loopback (lo) & Established\nFast-Path Accept"]
    LOOP --> LOCK{"Emergency BLOCK\nLockdown Active?"}
    LOCK -->|"Yes (Non-LAN)"| DROP1["Kernel Drop + Rate-Limited\n[SECUREPC-BLK:LOCKDOWN]"]
    LOCK -->|"No"| ALLOW["@custom_allow_v4 / v6\n& Active SSH/XRDP Anti-Lockout"]
    ALLOW --> TRIP{"Outbound Public-Port\nTripwire {20,21,22,23,3389,666}?"}
    TRIP -->|"Dst in RFC1918/ULA/CGNAT"| LANLOG["Permit Private LAN Admin\n+ Audit to private-lan.log"]
    TRIP -->|"Dst is Public Routable IP"| DROP2["Immediate Kernel Drop +\nTLS Email / SMS / Voice / Discord Alert"]
    TRIP -->|"Other Ports"| GEO{"@geo_block_v4 / v6\nor @custom_block?"}
    GEO -->|"Match"| DROP3["Kernel Drop + Log"]
    GEO -->|"Pass"| NFQ["NFQUEUE Verdict-First DPI\n(DNS · TLS SNI · HTTP · Split-SSH)"]
```

### 2.2 Outbound Public-Port Tripwire (`20, 21, 22, 23, 3389, 666`) with Private LAN Exemption
* **Threat Model:** Adversary implants, malicious ad redirects, and post-exploitation stagers frequently initiate direct outbound `FTP` (`20, 21`), `SSH` (`22`), `Telnet` (`23`), `RDP` (`3389`), or backdoor (`666`) connections to external infrastructure, whereas defenders routinely use `SSH` and `RDP`/`XRDP` across local RFC 1918 / VPN subnets.
* **Kernel + Daemon Dual Enforcement:**
  1. In `table inet securepc`, `@private_lan_v4` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `127.0.0.0/8`) and `@private_lan_v6` (`::1`, `fc00::/7`, `fe80::/10`) are exempted prior to `@tripwire_ports` (`{ 20, 21, 22, 23, 666, 3389 }`).
  2. Any outbound SYN or UDP datagram to a **global public IP** on `@tripwire_ports` (not explicitly allowlisted) is dropped immediately with prefix `[SECUREPC-BLK:TRIPWIRE]` and triggers `EmergencyCommsEngine.evaluate_tripwire_and_alert()` (subject to anti-flood cooldown).
  3. Furthermore, `securepc-monitor.py` reassembles the first `2 KiB` of every TCP payload stream so segmented `"SSH-2.0-"` banners running over non-standard public ports (e.g. `TCP/443` or `TCP/8443`) are detected and dropped even when port numbers are camouflaged.

<p align="center">
  <img src="../assets/console-blocked.png" alt="Public-Port Tripwire & Malvertising SNI Blocks in Console" width="90%">
</p>

---

## 3. Kernel `tcp_info` Byte Telemetry, Multi-Profile QUIC Attribution & 3/3 WAN Quorum

### 3.1 Per-Socket `tcp_info` Accounting (`bin/securepc_transfers.py`)
Linux `/proc/net/tcp*` exposes queue depths (`tx_queue:rx_queue`) rather than cumulative byte counts. `SecurePCTransferTracker` parses `ss -tinp` kernel `tcp_info` structures (`bytes_received`, `bytes_acked`, ` delivery_rate`) mapped by `(pid, inode, local_ep, remote_ep)`, computing exact monotonic RX/TX deltas (`B/s`) per process while joining `/sys/class/net/<iface>/speed` (`eth0 (2.5 Gbps)`) and `/proc/net/arp` / `ip neigh` gateway/peer MAC addresses into the deduplicated **Data Tracker**.

### 3.2 Multi-Browser SQLite WAL Snapshotter & `UDP/443` QUIC (`h3`) Attribution (`bin/securepc_browser_quic.py`)
Modern browsers multiplex multiple signed-in Google/workspace sessions over shared `UDP/443` QUIC sockets while holding exclusive locks on their profile SQLite databases:
1. **Cross-Packaging Profile Discovery:** Enumerates all profile directories (`Default`, `Profile *`, `*.default-release`) across native `~/.config/*`, Snap `~/snap/*/common/...`, and Flatpak `~/.var/app/*/config/...` installations for Google Chrome, Chromium, Brave, Microsoft Edge, Vivaldi, and Mozilla Firefox.
2. **Zero-Lock Hot WAL Copying:** Copies `History` / `places.sqlite` bersama `-wal` and `-shm` journals into a `0700` temporary snapshot directory and opens them via `file:<path>?mode=ro` so active browser transactions are never blocked or corrupted.
3. **Account & MultiLogin Correlation:** Extracts signed-in account emails from Chromium `Preferences` (`account_info`) and Firefox `signedInUser.json`, correlates `/u/0/`, `/u/1/` URL slot indices, reads `Network Persistent State` (`alternative_service` `h3` / `quic` host mappings), flags cross-origin ad/malvertising subframes, and constructs the 6-tier **`__ALL_BROWSERS__`** graph (`OS User Session -> Browser Engine -> Profile & Account -> Visited Host -> Ad Subframe -> QUIC/TLS Endpoint`).

<p align="center">
  <img src="../assets/console-forensics.png" alt="6-Tier Unified All-Browsers & Signed-In Accounts QUIC/HTTPS Graph" width="95%">
</p>

### 3.3 3-Provider TLS 1.3 WAN IP Quorum + Offline City/State Lookup (`bin/securepc_supply_chain.py`)
To defeat single-endpoint spoofing or MITM manipulation, `resolve_wan_identity_quorum()` queries three independent HTTPS endpoints (`https://checkip.amazonaws.com`, `https://api.ipify.org`, `https://icanhazip.com`) over verified TLS 1.3 with **HTTP redirects strictly forbidden** (`_NoRedirectHandler`), requires a `>= 2/3` IP consensus, and resolves `City, State/Region (CC)` offline against `lists/geoip-city.bin.gz` (zero external GeoIP API leak).

---

## 4. Deterministic Linux Package Manifest, ELF Header & `/proc/<pid>/maps` Verification

`bin/securepc_binary_trust.py` answers *"Is this binary authentic OS software, when was it installed, and has anything injected into it?"* deterministically offline—with **zero LLM required**:

1. **Symlink-Resolved Executable & SHA-256 Digest:** Resolves `/proc/<pid>/exe` (detecting ` (deleted)` memfd/unlinked execution immediately) and hashes the on-disk ELF binary.
2. **Cross-Distro Package Manifest Verification:**
   * **Debian / Ubuntu / Mint (`dpkg`):** Maps `/usr` <-> `/` merged-usr paths (`dpkg -S`), reads `/var/lib/dpkg/info/<pkg>.md5sums` (`hashlib.md5(..., usedforsecurity=False)` for FIPS-140-3 kernel compatibility), verifies exact file digest match, and extracts package install timestamp from `.list` `mtime`.
   * **Fedora / RHEL / Rocky / Alma / openSUSE (`rpm`):** Queries `rpm -qf` and `rpm -Vf` (`5` MD5/SHA-256 digest flag, `S` size flag, `L` symlink flag) plus `%{INSTALLTIME}`.
   * **Arch / Manjaro (`pacman`):** Executes `pacman -Qo` and `pacman -Qkk` mtree checksum validation.
3. **ELF64/32 Structural & Memory-Map Integrity:**
   * Parses the ELF header and program headers directly in Python to flag executable stacks (`PT_GNU_STACK` with `PF_X`), non-PIE binaries (`ET_EXEC` vs `ET_DYN`), and Linux IMA/EVM extended attributes (`security.ima`).
   * Audits `/proc/<pid>/maps` and `/proc/<pid>/environ` for `LD_PRELOAD`, `/tmp` / `/dev/shm` / `memfd:` anonymous or world-writable `.so` injections, and `systemd` unit ownership (`/proc/<pid>/cgroup`).

---

## 5. 4-Mode Sub-National Forensic Heatmaps & Packed Binary Atlas Formats

### 5.1 Packed Offline Binary Schemas (`lists/`)
`SecurePCWorldAtlas` and `SecurePCCityGeoIP` (`bin/securepc_world_atlas.py`) load four compact little-endian binary databases in **`0.44s`** total without external GIS libraries:

| File | Magic (`8 B`) | Records | Binary Record Layout |
| :--- | :--- | :--- | :--- |
| `lists/world-countries.bin` | `WSPMAP01` | `241` countries | `u16 count`; per country: `ISO2`, `name`, `label_lon/lat (f32)`, `bbox[4] (f32)`, `u16 rings`, quantized delta-encoded `(lon_q, lat_q)` `int16` vertices (`1e-4` rad / `1/180` deg scale). |
| `lists/world-admin1.bin.gz` | `WSPADM01` | `4,588` states / prefectures | Grouped by parent `ISO2`; per Admin-1 division: `name`, `label_lon/lat (f32)`, `bbox[4]`, polygon rings. |
| `lists/world-cities.bin` | `WSPCTN01` | `1,248` world cities | `ISO2`, `city_name`, `lon (f32)`, `lat (f32)`, `pop_rank (u8)`. |
| `lists/geoip-city.bin.gz` | `WSPCTY01` | `3,398,343` IPv4 city spans | String dictionary table + contiguous sorted `16-byte` records `<IIhhHH` (`start_ipv4`, `end_ipv4`, `lat_e2`, `lon_e2`, `city_idx`, `region_cc_idx`) queried via zero-allocation `struct.unpack_from` binary search in `< 12 µs` per IP. |

<p align="center">
  <img src="../assets/console-heatmap-world.png" alt="241-Country Vector World Heatmap" width="49%">
  <img src="../assets/console-heatmap-us-zoom.png" alt="4,588-Division Admin-1 State Boundaries & Anti-Overlap City Pins" width="49%">
</p>

### 5.2 Blue-Team 8-Vector Exposure Matrix (`bin/securepc_heatmaps.py`)
Cross-tabulates every observed `systemd` unit and user process against 8 defensive risk dimensions: `HTTPS 443`, `Cleartext 80/21`, `DNS 53/853`, `Remote Admin 22/3389`, `SMB/RPC`, `High/Custom Ports`, `Non-FVEY Foreign Geo`, and `Blocked / Tripwire`—allowing right-click single-hop pivoting from any anomalous cell straight into the initiating PID's execution graph.

---

## 6. Non-Root `llama.cpp` Sandbox, `gguf-recon` AST Gate, Lossless CDR & Multi-Agent Director

```mermaid
sequenceDiagram
    participant OP as SOC Operator
    participant UI as Settings / LLM UI
    participant RECON as securepc_gguf_recon.py
    participant SBOX as securepc_llama_sandbox.py
    participant LLAMA as llama-server (UID != 0)
    participant GATE as LlmActionSafetyGate

    OP->>UI: Select model.gguf & Click "Load in Sandbox"
    UI->>RECON: scan_gguf_file(model.gguf)
    RECON->>RECON: Verify GGUF v2/v3 Magic, Tensor Bounds, Duplicate Keys,<br/>Trailing EOF Polyglot Bytes & Jinja2 chat_template SSTI AST
    alt Malicious / Tampered GGUF
        RECON-->>UI: BLOCKED (CRITICAL Finding · Refuses Load)
    else Verified CLEAN (or Lossless CDR .clean.gguf)
        RECON-->>SBOX: Pass O_RDONLY File Descriptor Lock (Anti-TOCTOU)
        SBOX->>LLAMA: Drop root -> setresgid/setresuid(securepc-llm / nobody)<br/>prctl(PR_SET_NO_NEW_PRIVS=1) · RLIMIT_CORE=0 · Bind 127.0.0.1:11435
        UI->>LLAMA: Run Director + 4 Sub-Agents Triage Sweep
        LLAMA-->>GATE: Proposed JSON Verdicts
        GATE->>GATE: Enforce 5 Containment Verbs Only<br/>(Reject any file delete, process start, or protected OS service stop)
        GATE-->>UI: Record Decision + Allow Operator ALLOW / BLOCK / IGNORE
    end
```

### 6.1 Layered Non-Root Containment Invariants (`bin/securepc_llama_sandbox.py`)
1. **Official SHA-256 Verified Auto-Installer:** Resolves `ggml-org/llama.cpp` Linux `x64` Vulkan/CPU release assets over TLS 1.3, validates the archive's SHA-256 digest against GitHub's release metadata prior to extraction, and enforces Zip-Slip path containment.
2. **Pre-Load `gguf-recon` Malware Scanner & Lossless CDR (`bin/securepc_gguf_recon.py`):**
   * Parses GGUF v2/v3 binary headers, metadata KV pairs, and tensor offset tables purely statically (never executing model code), rejecting uint64 overflows, duplicate metadata keys, out-of-bounds tensor slices, trailing EOF polyglot payloads, and Jinja2 `chat_template` Server-Side Template Injection (`__subclasses__`, `__globals__`, `os.popen`, `eval`, `import`).
   * **Lossless Content Disarm & Reconstruction (CDR):** Re-serializes clean tensor weights and sanitized metadata into `<model>.clean.gguf`, physically stripping unreferenced slack/trailing bytes and unsafe template hooks.
3. **Zero-Root Execution (`UID != 0` Hard Invariant):** Drops privileges inside `preexec_fn` to `securepc-llm` (or `nobody`), verifies `os.geteuid() != 0` (aborting immediately rather than ever falling back to `root`), sets Linux `prctl(PR_SET_NO_NEW_PRIVS, 1)` (`38`) so even SUID binaries on disk cannot elevate, sets `RLIMIT_CORE = 0`, holds an `O_RDONLY` file descriptor on the verified `.gguf` file across launch to defeat TOCTOU swaps, and binds exclusively to `127.0.0.1`.
4. **`LlmActionSafetyGate` (`5` Containment Verbs Only):**
   * Permitted verbs: `FLAG_SUSPICIOUS`, `BLOCK_IP` (public routable IPs only—loopback/RFC1918/LAN IPs and active SSH/XRDP peers are rejected), `BLOCK_DOMAIN`, `KILL_PROCESS` (non-protected PIDs only; `PID <= 2`, `systemd`, `sshd`, `dbus-daemon`, `NetworkManager`, and `securepc-*` are immutable), and `STOP_SERVICE` (non-protected units only).
   * **Zero capability** exists in the schema or executor to delete files, write files, install packages, spawn processes, start services, or make outbound network requests (except optional operator-configured SHA-256 hash lookups to `www.virustotal.com`).

---

## 7. CNSA 2.0 Post-Quantum Cryptography, POSIX `mlock()` & Holistic OS Event DB

| Security Function | Algorithm / Construction | Standard & Implementation |
| :--- | :--- | :--- |
| **Asymmetric Key Wrapping** | Hybrid **`ML-KEM-1024 + X448`** -> `HKDF-SHA-512` -> `AES-256-GCM` | NIST FIPS 203 + RFC 7748 (`OpenSSL 3.5+` / `liboqs` / `cryptography`) |
| **Audit & Snapshot Dual Signing** | Composite **`ML-DSA-87 + SLH-DSA-SHA2-256f`** (with `Ed448` classical hybrid) | NIST FIPS 204 (lattice) + FIPS 205 (stateless hash-based) |
| **Primary Network Forensic DB** | **`SQLCipher` 4K Pages (`AES-256-CBC + HMAC-SHA512`)** + `SHA-512` Row Hash Chain | `libsqlcipher` via ABI-verified `ctypes` (`0.5s` / `64`-row batched WAL) |
| **Holistic Linux OS Event DB** | **`AES-256-GCM`** (`96-bit` CSPRNG nonce, `128-bit` tag) + `SHA-512` Chain + Dual-PQC Sig | `bin/securepc_telemetry_db.py` (`journald`, `auth.log`, `secure`, `auditd`, `nft`, `AppArmor`/`SELinux`) |
| **In-Memory Key Pinning** | **`LockedSecretBuffer`** (`libc.mlock()` + deterministic zero-fill + `munlock()`) | Prevents active 256-bit DEKs from paging to unencrypted Linux swap partitions |
| **Self-Healing & Key Recovery** | `.key.bak` shadow redundancy + lossless SQLite -> SQLCipher auto-migration | `securepc heal` & `securepc doctor --fix` |

---

## 8. Encrypted Alerting, Private Discord Bridge & Zero-Dependency OpenXML Report Engine

* **Mandatory-TLS SMTP (`bin/securepc_comms_alerts.py`):** Enforces `ssl.create_default_context()` (`TLSv1.2+` / `TLSv1.3`) over `STARTTLS` (`587`) or implicit `SMTPS` (`465`); unencrypted port `25` is rejected at validation time. Google 16-character App Tokens, Twilio/Telnyx tokens, and Discord Bot tokens seal individually via `SecurePCPQCVault.wrap_secret()` under purpose-bound AAD tags (`comms-smtp-app-token`, `comms-telephony-token`, `comms-discord-token`).
* **Non-Wiping Partial Credential Updates:** Submitting empty or masked (`••••`) secret inputs preserves existing PQC-sealed envelopes on disk, and background UI status refreshes call `applyCommsRuntimeStatusOnly()` so live form inputs are never overwritten while typing.
* **Private Discord SOC Bridge:** Connects outbound over TLS 1.3 to Discord's REST v10 API, ignores all guilds/channels except the configured `discord_channel_id` and `allowed_discord_user_ids` snowflake allowlist, answers deterministic commands (`status`, `connections`, `blocks`, `dashboard`, `worldmap`, `report`, `help`) even when no LLM is active, and forwards natural-language forensic questions to the connected `SecurePCLlmDefenseEngine`.
* **Zero-Dependency OpenXML `.docx` & `.html` Report Engine (`bin/securepc_report_gen.py`):** Builds valid ECMA-376 OpenXML `.docx` archives (`[Content_Types].xml`, `word/document.xml`, `word/media/*.png`) and self-contained dark-obsidian `.html` executive reports directly using Python's `zipfile` + strict XML escaping—requiring zero third-party Office libraries.

---

## 9. Input Hardening, Linux PrivEsc/Hardening Engines & 14-Suite Verification Matrix

### 9.1 Boundary Defense (`bin/securepc_input_guard.py`)
* Caps IPC JSON frames at `128 KiB` (and screenshot PNG saves at `12 MiB` verified against `\x89PNG\r\n\x1a\n` magic).
* Strips NUL bytes, C0/C1 control codes, and Unicode BiDi override characters (`U+202A..U+202E`, `U+2066..U+2069`) used to disguise right-to-left filename extensions.
* Blocks leading-dash (`-`) argument injection across subprocess tools, normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) and octal/hex IP encodings before CIDR range comparisons, enforces `O_NOFOLLOW` + `realpath` containment, and neutralizes `=`, `+`, `-`, `@` spreadsheet formula prefixes on CSV exports.

### 9.2 Automated 14-Suite Verification Runner (`tests/test_securepc_v2.py`)
Run `python3 -m unittest tests/test_securepc_v2.py -v` on any Linux host or CI runner:

| Suite | Verified Invariant |
| :--- | :--- |
| `test_01` – `test_03` | CNSA 2.0 Hybrid `ML-KEM-1024 + X448` key wrap, dual `ML-DSA-87 + SLH-DSA` signing, tamper detection, and SQLCipher `SHA-512` row hash-chain integrity. |
| `test_04` – `test_06` | Atomic `nftables` / `iptables` ruleset compilation, domain/IP allowlists, anti-lockout `SSH`/`XRDP` exemptions, and NFQUEUE TLS SNI / DNS / split-SSH classification. |
| `test_07` – `test_09` | Zero-network `securepc-access-engine` topology/timeline analytics, Linux `PrivEsc & SUID` scanner, and 43-check workload-aware `Hardening & System Twin` with Dual-PQC rollback. |
| `test_10` – `test_11` | Cross-distro SQLCipher auto-migration, `.key.bak` self-healing (`securepc heal`), Settings 90-day gzip log rollover, and OPSEC pre-commit PNG/PII sanitizer. |
| `test_12` – `test_13` | **`v3.0.x` Core Security Engines & Console UI Parity:** Input boundary guard, `241`-country / `4,588`-state / `3.39M`-city binary atlas & GeoIP search, 4-mode Heatmaps, deterministic Linux package/ELF trust, `gguf-recon` SSTI/polyglot detection + Lossless CDR, non-root `llama.cpp` UID guard, `LlmActionSafetyGate`, Public-Port Tripwire (`20,21,22,23,3389,666` public block vs private LAN permit), PQC non-wiping credential saves, `mlock()` OS Telemetry DB, `.docx`/`.html` report generation, and full console UI parity. |
| `test_14` | **Privilege Separation, Anti-Lockout & Sandbox Lockdown:** Root/Polkit `caller_uid == 0` IPC gating, `O_NOFOLLOW` containment on GGUF CDR/reports/screenshots, dual-stack `nftables` `emergency_lockdown`, and fail-closed Discord User ID ACLs. |
| `test_15` | **`v3.0.2` Devil's Advocate, PQC & RCE/BoF Regression Suite:** Page-isolated `mmap` + `mlock` key vault (`borrow_key` zeroization), OpenSSL 3.5+ CLI `ML-KEM-1024` hybrid encapsulation & `kdf_v=2` transcript binding, row-deletion chain-tamper detection, DNS-rebinding/SSRF guards, `ggml-org/llama.cpp` pre-release tag resolution, `gguf-recon` integer-overflow/overlap/vocab-safe CDR checks, `--stdin` secret passing, and `302` token-cookie redirects. |
| `test_16` | **In-App Upgrade Obsolete-File & Bytecode Cleanup:** Manifest-backed removal of retired runtime/web/list files, stale `__pycache__/*.pyc` caches, and legacy hooks across `install.sh` and `securepc-update.py`, plus symlink traversal refusal and unconditional preservation of PQC keys, SQLCipher `events.db`, `.gguf` models, `/etc/securepc`, and logs. |
| `test_17` | **`v3.0.3` Large-Scale PQC Audit-Chain Streaming, Monotonic Retention Floor & Non-Blocking IPC:** Verifies zero `COUNT(*)` full-table scans inside `verify_chain()`, 25-checkpoint range streaming, `<5 ms` incremental System Twin tail checks, PQC-signed `retention_floor` head-deletion detection, jittered-timestamp monotonic pruning, bounded-RAM `repair_audit_chain()`, and non-blocking `get_summary_counts()` / `close()` cancellation. |
