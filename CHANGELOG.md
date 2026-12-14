# Changelog

All notable changes to **SecurePC** are documented in this file.

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`MAJOR.MINOR.PATCH`).

---

## [3.0.3] - 2026-12-14

### Fixed & Optimized — Large-Database PQC Audit-Chain Verification, Non-Blocking IPC & SIGTERM Shutdown
- **Eliminated `O(N_checkpoints * N_events)` SQLCipher Scan in `verify_chain()` (`bin/securepc_db.py`)**:
  - Moved `SELECT MIN(id), MAX(id) FROM events` outside the per-checkpoint verification loop (replacing repeated `COUNT(*)` full-table scans with a single `O(1)` primary-key edge seek) and streamed retained event rows in 25-checkpoint (`~2,500`-row) indexed primary-key range batches with a fast byte-identical ASCII canonical row-hash encoder—reducing cold `ML-DSA-87 + SHA-512` chain verification on `500,000+`-event (`570 MB`) databases from several minutes (which exceeded `install.sh`'s 90-second `securepc doctor` timeout) down to ~2.5 seconds.
- **Non-Blocking Daemon IPC, Incremental 5-Minute Heartbeat & Instant `SIGTERM` Abort (`bin/securepc_db.py`, `bin/securepc_remediate.py`, `bin/securepc_ipc.py`)**:
  - Separated long-running maintenance serialization (`_maint_lock`) from live event/status locking (`_lock`), added `O(1)` incremental `_summary_cache` updates on `insert_event()` / `insert_events_batch()` with non-blocking cached reads in `get_summary_counts()`, added `FallbackSQLiteConnection` `_conn_lock` parity, and added `_closing` cancellation checks so `systemctl stop securepc-monitor` aborts active chain scans in `<50 ms` instead of hitting systemd's 90-second `stop-sigterm` timeout.
  - Added `incremental=True` tail-checkpoint verification (`<5 ms` per 5-minute System Twin heartbeat, with periodic 6-hour cold sweeps) while keeping `incremental=False` (100% full cold verification) as the default for `securepc doctor`, `securepc db-verify`, `db_verify` IPC, and `repair_audit_chain()`, and delayed initial `_system_twin_loop()` startup by 15s so post-install `securepc doctor` runs uncontended.
- **PQC-Signed Monotonic Retention Floor & Bounded-Memory `repair_audit_chain()` (`bin/securepc_db.py`, `tests/test_securepc_v2.py`)**:
  - Upgraded `_prune_old_events()` to prune strictly monotonically by primary key (`DELETE FROM events WHERE id < keep_id`) and record an `ML-DSA-87`-signed `retention_floor` in `db_meta` (auto-seeded on first `v3.0.3` open for existing databases) so unauthorized head-row deletions are detected while out-of-order millisecond timestamps never create false-positive internal checkpoint gaps; streamed `repair_audit_chain()` in 2,500-row batches (`<15 MB` RAM); and added `test_17` (`17/17` test suites passing).

---

## [3.0.2] - 2026-12-14

### Fixed & Hardened — Devil's Advocate, Cross-Distro Compatibility, PQC, In-Memory Protection & RCE/BoF Audit
- **Console Privilege Delegation, `--stdin` Secret Passing & systemd Read/Write Paths (`bin/securepc-console.py`, `bin/securepc-admin-helper`, `install.sh`, `uninstall.sh`)**:
  - Added `"ipc-op"` to `ALLOWED_ADMIN_ACTIONS`, fixed missing `import re` in `/api/v1/save_screenshot`, gated `llm_sweep` behind root Polkit auth, passed all Polkit `ipc-op` and `set-vt-key` payloads via bounded `--stdin` (`<= 128 KiB`) so secrets never appear in `/proc/<pid>/cmdline`, raised subprocess timeouts for `llama_install`/`update`/`harden-heal`, `302`-redirected `/?token=...` to `/` after setting `HttpOnly` cookies, and rejected mutating `GET /api/v1/twin?ui_prefs_op=set` requests (`405`).
  - Added `/etc/securepc` to `ReadWritePaths` in `securepc-monitor.service`, fixed `/var/lib/securepc/llm-sandbox` (`0755`) and `/var/lib/securepc/reports` (`0750 root:securepc`) permissions under `UMask=0027`, added non-root `O_NOFOLLOW` report export mirroring into `~/Documents/SecurePC-Reports`, added manifest-backed obsolete runtime/web/list & stale `__pycache__/*.pyc` cleanup during in-app and CLI upgrades (`bin/securepc-update.py`, `install.sh`), and completed `uninstall.sh` cleanup (`securepc-llm`, `/etc/tmpfiles.d/securepc.conf`, `/run/securepc`, and `--dry-run` safety).
- **CNSA 2.0 PQC Tier-2 OpenSSL 3.5+ Encapsulation, Page-Isolated `mmap` + `mlock` Vault & Tamper-Evident DB Chains (`bin/securepc_pqc_crypto.py`, `bin/securepc_telemetry_db.py`, `bin/securepc_db.py`)**:
  - Implemented OpenSSL 3.5+ CLI `ML-KEM-1024` `pkeyutl -encap` (using `0700` `/dev/shm` ephemeral wiping) so hosts without `python3-cryptography >= 46` perform genuine hybrid `ML-KEM-1024 + X448/X25519` key wrapping, restricted `cnsa_2_0_compliant=True` strictly to active `ML-KEM-1024 + ML-DSA-87`, and bound `eph_pub` + `mlkem1024_ct` into `HKDF-SHA-512` `info` and `AES-256-GCM` AAD (`kdf_v=2` with `v1` backward compatibility).
  - Re-engineered `LockedSecretBuffer` onto page-aligned anonymous `mmap` (`MAP_PRIVATE | MAP_ANONYMOUS`) with cross-distro `glibc`/`musl` `libc` discovery, explicit 64-bit `ctypes` `argtypes`/`restype`, `MADV_DONTDUMP`, pre-`munlock` page zeroization, and a zeroizing `borrow_key()` context manager so wiping one secret never unlocks adjacent keys on the Python heap.
  - Added `_conn_lock` thread safety to `SQLCipherConnection.query()`, closed row-deletion chain-verification bypasses in `SecurePCEventDB.verify_chain()` and `SecurePCTelemetryDB.verify_integrity()`, persisted OS log ingestion cursors across daemon restarts, and neutralized CSV formula prefixes in `export_signed_csv()`.
- **SSRF-Hardened LLM Engine, Official `llama.cpp` Pre-Release Sandbox & Lossless `gguf-recon` Malware/CDR Gate (`bin/securepc_llm_engine.py`, `bin/securepc_llama_sandbox.py`, `bin/securepc_gguf_recon.py`)**:
  - Hardened `LOCAL_URL` against DNS-rebinding and SSRF (validating resolved IPs against cloud metadata, link-local, public Internet, and internal admin ports `18443`/`22`/`2375` and pinning the verified literal IP), expanded `PROTECTED_LINUX_SERVICES` + live PID daemon guards (`sshd`, `xrdp`, `tailscaled`, `wireguard`, `nft`), and validated `ALLOW_TARGET` / `STOP_SERVICE` (`--`) in `_execute_llm_containment`.
  - Updated `securepc_llama_sandbox.py` to query official `ggml-org/llama.cpp` `/releases` pre-release binary tags (`b*`), penalize `snapdragon`/`openvino` assets, drain `llama-server` stdout continuously (preventing 64 KiB pipe deadlocks), verify `0.6s` post-spawn survival, and stage private `/home/<user>` `.gguf` models read-only (`0440`) into `/var/lib/securepc/models` with FD inode/fingerprint TOCTOU verification.
  - Added full GGML quantization types (`IQ*`, `TQ*`, `MXFP4`, types `0..39`), zero-dimension & `> 10**12` integer-overflow rejection, inter-tensor overlap detection, `tokenizer.chat_template.*` / `|attr()` Jinja2 SSTI checks, and exact KV byte-span CDR disarmament that never corrupts `tokenizer.ggml.tokens` vocabulary entries.
- **Dual-Backend Emergency Lockdown, Anti-Lockout SSH/XRDP Rules, WAN Quorum & Honest Telemetry (`bin/build-firewall-ruleset.py`, `bin/securepc-admin-helper`, `bin/securepc_comms_alerts.py`, `bin/securepc_supply_chain.py`, `bin/securepc_transfers.py`, `bin/securepc_world_atlas.py`, `web/app.js`)**:
  - Persisted `emergency_lockdown.state` across firewall reloads across both `nftables` and `iptables` (preserving LAN, Tailscale `100.64.0.0/10`, `@temp_allow`, `@custom_allow`, and established `SSH`/`XRDP` sessions while failing closed if no kernel rule installs), added `iptables` parity for `securepc-llm` loopback air-gap, Tripwire, QUIC, and `temp_allow`, replaced `1.1.1.1/cdn-cgi/trace` with `icanhazip.com` to avoid `@doh_v4` self-blocks, implemented real Telnyx v2 REST API routing, fixed Discord `db_counts` keys, added IPv6 `world-geoip-v6.tsv` lookup fallback, eliminated unmeasured `"US"` / `"eth0 (1 Gbps)"` fallbacks, and added `test_15` & `test_16` (`16/16` test suites passing).

---

## [3.0.1] - 2026-12-14

### Security — Devil's Advocate & Second-Order Hardening Audit
- **Strict Root/Polkit Privilege Separation on All Mutating `v3` IPC Operations (`bin/securepc_ipc.py`, `bin/securepc-admin-helper`, `bin/securepc-console.py`)**:
  - Enforced `caller_uid == 0` across all mutating `v3` Unix-socket IPC operations (`llm_settings_save`, `llm_set_mode`, `llm_decision_override`, `gguf_cdr`, `llama_install`, `llama_start`, `llama_stop`, `comms_save`, `comms_test_*`, `telemetry_ingest`, `report_export`, `emergency_lockdown`) and added Polkit-authenticated `ipc-op` delegation in `securepc-admin-helper`, while preserving non-root read-only telemetry queries for `securepc` group members.
  - Hardened `reconstruct_clean_gguf()`, `report_export`, and `/api/v1/save_screenshot` with `os.path.realpath()` containment, protected system/hidden-directory blocklists, `O_NOFOLLOW` descriptor opens, and automatic PNG ancillary metadata chunk stripping.
- **Atomic Dual-Stack Kernel `BLOCK` Lockdown & Live Tripwire / Containment Wiring (`web/app.js`, `bin/securepc-admin-helper`, `bin/build-firewall-ruleset.py`, `bin/securepc-monitor.py`, `bin/securepc_ipc.py`)**:
  - Updated the dashboard `BLOCK` octagon to program kernel `nftables` `chain emergency_lockdown` directly via Polkit `emergency-lockdown` with both IPv4 (`@lan_v4`) and IPv6 (`@lan_v6`) LAN return rules before `counter drop`.
  - Wired `LlmActionSafetyGate`-enforced `_execute_llm_containment` into `SecurePCLlmDefenseEngine`, placed `blk_tripwire` ahead of `blk_pub_ssh` in `table inet securepc`, added a kernel `nftables` `127.0.0.1` loopback-only air-gap rule for `securepc-llm`, and connected live `[SECUREPC-BLK:TRIPWIRE]` kernel drops to rate-limited emergency notifications.
- **Local LLM SSRF Guard, Fail-Closed Discord User ACL & Embedded `llama.cpp` Cgroup Headroom (`bin/securepc_llm_engine.py`, `bin/securepc_comms_alerts.py`, `bin/securepc_llama_sandbox.py`, `install.sh`, `tests/test_securepc_v2.py`)**:
  - Blocked non-`http(s)://` schemes (`file://`), HTTP redirects, and link-local/cloud metadata (`169.254.169.254`) endpoints on Local LLM URLs; enforced fail-closed `allowed_discord_user_ids` validation when enabling the Private Discord Bridge; preserved non-privileged `render`/`video` GPU device groups for non-root Vulkan offload; raised `securepc-monitor.service` `MemoryMax=8G` so local `.gguf` loading cannot trigger cgroup OOM kills; and added `test_14` (`14/14` suites passing).

---

## [3.0.0] - 2026-12-14

### Added — Generational Linux Parity Upgrade (`WinSecurePC v2.0.5` -> `SecurePC v3.0.0`)
- **4-Deck `Forensics` Workspace & Sub-National Offline World Atlas (`bin/securepc_world_atlas.py`, `bin/securepc_heatmaps.py`, `bin/securepc_transfers.py`, `lists/*.bin*`, `web/*`)**:
  - Reorganized `Forensics` into four left-to-right sub-pages (`Network Traffic Analysis`, `Local System Analysis`, `Data Tracker`, `Forensic Heatmaps`) with `2.5px` theme-matched active underlines and 1-click **`📷 Screenshot`** PNG auto-save (with a clean local Linux folder tree browser) across all standard and full-screen pop-out map views.
  - Integrated packed binary Natural Earth offline vector maps (`241` countries in `WSPMAP01`, `4,588` states/provinces/prefectures in `WSPADM01`, `1,248` cities in `WSPCTN01`) and `3,398,343` offline IPv4 City GeoIP spans (`WSPCTY01`) loading in `0.44s`, enabling smooth click-country and scroll-wheel zooming down to state boundaries and anti-overlap staggered city `IP / Domain` callout pins.
  - Added **Calendar & 24h Hourly Usage**, **Services & Processes** (with `Services` / `Processes` checkboxes and right-click cross-map send-to filters), and the **Blue-Team 8-Vector Exposure Matrix**, with universal right-click pivoting straight into `Network Traffic Analysis` process lineage.
  - Added deduplicated **`Data Tracker`** powered by Linux `ss -tinp` `tcp_info` per-socket RX/TX byte counters, `/sys/class/net/<nic>/speed` link speed inside `INTERFACE`, `/proc/net/arp` + `ip neigh` MAC resolution, draggable column resizers, and double-click column auto-fit.
- **Multi-Browser `UDP/443` QUIC (`h3`) & Signed-In Account Attribution (`bin/securepc_browser_quic.py`)**:
  - Added zero-lock immutable SQLite WAL snapshotting across native, Snap, and Flatpak profiles for Chrome, Chromium, Brave, Edge, Vivaldi, and Firefox, correlating signed-in account identities, `/u/N/` MultiLogin slots, cross-origin ad subframes, and `UDP/443` QUIC endpoints into a unified 6-tier **`All Browsers & Accounts`** flow graph.
- **Deterministic Linux Package Manifest & ELF Integrity Verifier (`bin/securepc_binary_trust.py`)**:
  - Added zero-LLM offline binary verification across `dpkg` `.md5sums` (Debian/Ubuntu/Mint/Kali), `rpm -Vf` (Fedora/RHEL/Rocky/Alma/openSUSE), and `pacman -Qkk` (Arch/Manjaro), combined with ELF64/32 `PT_GNU_STACK`/`PIE`/IMA inspection, `/proc/<pid>/maps` `.so` path auditing, and `systemd` unit unmasking.
- **Optional Multi-Agent Forensics LLM, Non-Root `llama.cpp` GPU Auto-Installer & `gguf-recon` Malware Gate (`bin/securepc_llm_engine.py`, `bin/securepc_llama_sandbox.py`, `bin/securepc_gguf_recon.py`)**:
  - Added optional **Forensics Director + 4 Specialist Sub-Agents** (`Web & External Traffic`, `Services & Processes`, `Binary Hash & Signatures`, `Local IP & Port Traffic`), hidden completely unless **`Activate LLM`** is toggled ON in Settings, with auto-centered top-banner `Start` / `Stop` / `Auto` controls, `Allow` / `Block` / `Ignore` decision overrides, and a `Forensic Discovery Map`.
  - Added official SHA-256 verified `ggml-org/llama.cpp` Linux Vulkan/CPU auto-installer, static `gguf-recon` v2/v3 tensor/EOF-polyglot/Jinja2-SSTI scanner + **Lossless CDR** (`.clean.gguf`), strictly non-root de-elevated execution (`securepc-llm` / `nobody` `UID != 0`, `PR_SET_NO_NEW_PRIVS=1`, `RLIMIT_CORE=0`, `127.0.0.1` loopback air-gap), and `LlmActionSafetyGate` (5 containment verbs only; zero file-delete or process-spawn capability).
- **Outbound Public-Port Tripwire (`20, 21, 22, 23, 3389, 666`), Encrypted Alerts, Private Discord Bridge, Holistic OS PQC DB & Multi-Map Reports (`bin/build-firewall-ruleset.py`, `bin/securepc_comms_alerts.py`, `bin/securepc_telemetry_db.py`, `bin/securepc_report_gen.py`)**:
  - Added immediate kernel `nftables` + daemon blocking on outbound ports `20, 21, 22, 23, 3389, 666` targeting **public Internet IPs and domains** while exempting and auditing private RFC1918/ULA/CGNAT LAN administration.
  - Added mandatory-TLS (`587` / `465`) Gmail App Token alerts, Twilio/Telnyx SMS + Automated Voice Call Preset List (Verified Google Voice Caller ID), Private Discord Channel Bot Bridge (chat, status keywords, PNG screenshots, reports), non-wiping PQC-sealed credential persistence, sanitized inline setup guides, POSIX `mlock(2)` + `AES-256-GCM` holistic Linux OS Event ingestion (`journald`, `auth.log`, `secure`, `auditd`, `nft`, `AppArmor`/`SELinux`), and zero-dependency OpenXML `.docx` + `.html` forensic report generation.
- **Dashboard Ergonomics, Eye-Comfort Palette & Documentation Overhaul (`web/*`, `README.md`, `docs/USER_GUIDE.md`, `docs/TECHNICAL_GUIDE.md`, `UPGRADE_GUIDE.md`)**:
  - Replaced pure `#ffffff` glare with soft `#dae1ea` white-grey typography, added 3-provider TLS 1.3 WAN `City, State (CC)` quorum (`198.51.100.42 · Washington, DC (US)`), removed the top-bar `"SERVICE ON"` pill and obsolete `+` model button, made the SecurePC shield/title open `About`, stacked `Pause Row Updates`, updated the lockdown octagon to `BLOCK`, moved `FW` status + live `↓/↑` transfer speeds to the bottom footer left of `CNSA 2.0`, and added verbose connection/error diagnostics to `securepc-app.log`.

---

## [2.4.3] - 2026-12-10

### Changed & Optimized
- **Dedicated Dashboard `Settings` Page (`web/index.html`, `web/app.js`, `web/styles.css`, `bin/securepc-console.py`)**:
  - Added a dedicated `Settings` tab (`#pane-settings`) on a non-wrapping single-row tab bar and moved the local SecurePC Software Logs & Retention Policy controls, archive/rotation actions, log stream inventory, and full-height live internal log viewer out of `About` (`#pane-about`) into `Settings`.
  - Added an optional **JSONL Mirror Files** toggle (`write_jsonl`, default `off`) so `events.db` (SQLCipher) and `.log` streams operate without 2× `.jsonl` flat-file write amplification unless explicitly enabled.
- **High-Efficiency Log Pipeline, Immediate Gzip Rollover & SQLCipher Batching (`bin/securepc-monitor.py`, `bin/securepc_db.py`, `bin/securepc-admin-helper`, `install.sh`)**:
  - **Loopback Noise Elimination & Socket Deduplication**: Filtered internal `127.0.0.1` / `::1` loopback chatter out of `connections.log` / `.jsonl` (unless `BLOCKED`) and unified open-socket deduplication (`15s` state transitions, `60s` `ss` established heartbeats).
  - **Persistent Line-Buffered Handles & Proactive `maxsize` Gzip Rollover**: Replaced per-line `open()`/`close()` syscalls with persistent line-buffered handles reopened on `SIGHUP` or inode change, added proactive in-daemon `max_size_mb` rotation with background gzip compression, dropped `copytruncate`/`delaycompress` in `/etc/logrotate.d/securepc` so `.1` archives compress immediately by ~97%, throttled summary file flushes to `5s`, replaced `subprocess.run(["logger"])` with in-process `syslog`, and added auto-restart + clean shutdown termination to the kernel block log reader.
  - **SQLCipher Batch Transactions, Prepared Statement Cache & Incremental Vacuum**: Added thread-safe `sqlite3_stmt` caching, `PRAGMA auto_vacuum = INCREMENTAL`, `insert_events_batch()` (`0.5s` / `64`-row WAL batch commits), and `compact()` WAL truncation + freelist reclamation on log rollover.

---

## [2.4.2] - 2026-12-10

### Added & Fixed
- **Cross-Distro Self-Healing PQC Vault & Lossless SQLCipher Auto-Migration (`bin/securepc_pqc_crypto.py`, `bin/securepc_db.py`, `bin/securepc_remediate.py`, `bin/securepc_hardening.py`)**:
  - **Lossless SQLite-to-SQLCipher & SQLCipher v3/v4 Auto-Upgrade**: Automatically detects when an existing `events.db` was created under the plaintext SQLite3 fallback (or legacy SQLCipher 3 1K/HMAC-SHA1 profile) before `libsqlcipher` became available and atomically encrypts/migrates all events, checkpoints, and WAL frames into canonical 4K `HMAC_SHA512` SQLCipher format with zero data loss.
  - **Multiarch-Safe `libsqlcipher` Discovery**: Added `ldconfig -p` discovery plus ELF/ABI `ctypes.CDLL` symbol validation so 32-bit multiarch `.so` libraries on 64-bit hosts or non-FHS distributions never crash initialization.
  - **Keypair `.key.bak` Shadow Redundancy, AEAD DEK Recovery & Crash-Safe Transactional Rekey**: Added atomic `.key.bak` shadow backups and automatic `.pub` regeneration for all KEM and signing keypairs, KEM + AES-256-GCM AEAD DEK recovery across signing-key rotations, OpenSSL 3.5+ `ML-KEM-1024` / `ML-DSA-87` CLI interop on older Python `cryptography` stacks, `.prev`/`.pending` power-loss recovery during `db-rekey`, and forensic quarantine of corrupt WAL/DB files.
- **End-to-End `securepc heal` & `securepc doctor [--fix]` Live Daemon Recovery (`bin/securepc-monitor.py`, `bin/securepc_ipc.py`, `bin/securepc-admin-helper`, `bin/securepc`, `bin/securepc_cli_ui.py`, `install.sh`)**:
  - Wired live `db_recover_callback` hot-reattachment into `securepc-monitor.py` and `SecurePCIPCServer` (plus cross-distro `systemd` / `OpenRC` / `SysVinit` / direct-daemon restart fallback in `securepc-admin-helper` and audit-chain re-anchoring with pre-heal forensic quarantine backups) so `sudo securepc heal` and `sudo securepc doctor --fix` repair any PQC Vault, SQLCipher DB, audit chain, or degraded daemon state on any Linux distribution.
  - Upgraded `install.sh` and `securepc-admin-helper` post-restart readiness checks to verify live Unix-socket responses (with 90s verification headroom for 250k+ event databases) and added automated multi-scenario failure-injection tests (`test_10`) in `tests/test_securepc_v2.py`.

---

## [2.4.1] - 2026-12-10

### Added
- **Automated Pre-Commit & Pre-Push OPSEC Sanitization Hooks (`scripts/opsec-sanitize-hook.py`, `scripts/install-git-hooks.sh`)**:
  - Added a zero-hardcoded-PII dynamic OPSEC guard that discovers local hostnames, human OS usernames (`UID >= 1000`), `/home/<user>` paths, active interface IPv4/IPv6 addresses, local LAN `/24` prefixes, and NIC MAC addresses at runtime, alongside secret/PAT/PEM scanners and commit author email validation.
  - Automatically strips ancillary PNG (`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`) and JPEG EXIF/COM metadata chunks on `pre-commit` and blocks any personal, private network, or runtime state leakage on both `pre-commit` and `pre-push`.
- **Runtime-Verified Host OS, Version, Kernel & Architecture Detection on `About` (`bin/securepc_ipc.py`, `web/index.html`, `web/app.js`)**:
  - Replaced static OS banner badges with live runtime verification of the host distribution, release version, kernel version, CPU architecture, and active firewall backend from `/etc/os-release` (plus cross-distro release fallbacks) and `uname`.
- **Universal Multi-Distro Linux Portability (`install.sh`, `bin/securepc_db.py`, `bin/securepc-access-engine.py`, `bin/securepc_forensics.py`, `bin/securepc-monitor.py`, `bin/securepc-admin-helper`)**:
  - Added `from __future__ import annotations` across all runtime modules for full **Python 3.9–3.14+** compatibility (supporting RHEL 9, Rocky Linux 9, and AlmaLinux 9 out of the box).
  - Expanded `libsqlcipher.so` discovery across `/usr/lib64`, `/usr/lib/*-linux-*`, `/usr/lib`, and `/usr/local/lib*` across all CPU architectures, and expanded `install.sh` dependency installation across `apt-get`, `dnf`, `yum`, `pacman`, `zypper`, and `apk` (Alpine Linux, including non-systemd init fallback).
  - Upgraded `securepc-access-engine.py` to ingest `/var/log/secure*` (RHEL/Fedora/SLES) alongside `/var/log/auth.log*` (Debian/Ubuntu) and added live incremental `journalctl --after-cursor` tailing for `journald`-only distributions (Fedora 38+, Arch, Manjaro, openSUSE, minimal Debian 12+).
  - Added FIPS-140-3 kernel-safe `hashlib.md5(usedforsecurity=False)` for `dpkg` verification, `rpm -Vf` verification on RHEL/Fedora/openSUSE, `pacman -Qkk` verification on Arch/Manjaro, `shutil.which("logrotate")` path discovery, and a `/dev/kmsg` + `journalctl -kf` fallback when BusyBox `dmesg` lacks `--follow`.

### Fixed & Optimized
- **In-App Updater `RuntimeDirectory` IPC Permissions & Console Hot-Swap Sync (`install.sh`, `bin/securepc-access-engine.py`, `bin/securepc-console.py`, `bin/securepc`, `web/app.js`)**:
  - Added `Group=securepc` and `RuntimeDirectoryPreserve=yes` to both `securepc-monitor.service` and `securepc-access-engine.service` (plus `/etc/tmpfiles.d/securepc.conf` and check #11 in `securepc doctor`) so restarting `securepc-access-engine.service` during an upgrade never resets `/run/securepc` back to `0750 root:root`.
  - Persisted `0600` `~/.cache/securepc/console.csrf` across console hot-restarts, added `GET /api/v1/console_ping`, graceful `SIGTERM` shutdown, and 12-attempt primary port `18443` bind retry, and synchronized post-update browser auto-reload to wait for the swapped console PID and healthy IPC socket.
- **SQLCipher Embedded-NUL Readback, 2× Faster Chain Verify & 500× Faster Status Queries (`bin/securepc_db.py`, `bin/securepc-monitor.py`)**:
  - Changed `SQLCipherConnection` `sqlite3_column_text` from NUL-terminated `ctypes.c_char_p` to exact-length `ctypes.c_void_p` + `sqlite3_column_bytes()`, added strict RFC hostname regex validation to TLS SNI & DNS QNAME parsers, projected `verify_chain()` to only the 17 hashed columns (with 45s IPC headroom), fixed `get_active_firewall_backend()` in `status_callback`, and added covering index `idx_events_summary` + a 3s write-invalidated summary cache (`status` latency reduced from `~1,098 ms` to `< 2 ms`).

---

## [2.4.0] - 2026-12-10

### Added
- **3-View Interactive Access Topology & Full-Screen-Height Split Workspace (`web/index.html`, `web/styles.css`, `web/app.js`)**:
  - Added 3 switchable, persisted topology layouts on **Access Logging**: **`⇄ Tiered Flow`** (default 4-tier left-to-right pipeline), **`⇣ Waterfall`** (top-down 4-stage cascade), and **`◎ Host Core Orbit`** (widescreen concentric security rings with collision-relaxed perimeter cards).
  - Restructured **Access Logging** into a full-screen-height split workspace featuring the auto-height Flow Map on the left, a draggable vertical width splitter (`#accSplitResizer`), and a hideable single-column scrollable analytics dock (`#accSideDock`, **`⇥ Graphs`**) on the right with tightened, content-fitted chart heights and explicit color swatch keys across all bar charts and the topology map.
- **Pop-Out Multi-Monitor Resizable Live Map Mode (`⧉ Full Screen`, `/?popout=access|forensics`)**:
  - Added **`⧉ Full Screen`** pop-out mode on both **Access Logging** and **Forensics**, opening a standalone, freely-resizable window (`window.open` with inline viewport fallback) that can move to a secondary monitor and continuously syncs live telemetry every 5 seconds (preserving dragged card positions, collapsed states, and selections via `BroadcastChannel`) until closed via **`×`** or **`✕ Close`**.
- **Single & Multi-Card Group Selection, Group Drag & Collapse-Into-Previous-Card (`−` → `+`)**:
  - Enabled single-card click, `Ctrl`/`Cmd`+Click, **`⬚ Select`** toggle, and `Shift+Drag` rubber-band marquee selection across all Access and Forensics map views (including Full-Screen Pop-Out), with group drag in formation, 8px magnetic alignment snap guides, **`Isolate`** / **`Inspect`**, **`Align Row`**, and **`Align Col`**.
  - Upgraded card collapsing across both maps so clicking **`−`** on any card collapses it (and its downstream sub-branch) directly **into its previous card**, rendering a glowing **`+`** / **`+N`** badge on the previous card's outgoing edge to re-expand it back out (while isolated failed-only Tier 0 probes collapse into a single compact **`Collapsed Probe(s) [+]`** pill).
- **Unified 60fps Smooth SVG Camera (`Fit`, Synced `±10%` Steps & Cursor-Anchored Wheel Zoom)**:
  - Built a unified full-stage `100% × 100%` `viewBox` camera (`createMapCamera`, `overflow: visible`) eliminating card clipping during manual drags and eliminating zoom jumps after **`Fit`** (`+` / `−` smoothly ease by `±10%` from the live `Fit` scale via cubic-eased `requestAnimationFrame`), alongside cursor-anchored mouse-wheel zoom, double-click canvas to **`Fit`**, and keyboard shortcuts (`+`, `-`, `0`, `F`, `Esc`).

### Changed & Optimized
- **UI Rendering Efficiency & Clean Controls**:
  - Updated `ResizeObserver` and vertical splitter drags to adjust `<svg viewBox>` in-place at 60fps without rebuilding SVG DOM, added a `180ms` coalesced SSE live-table scheduler that pauses background table rebuilds when viewing other tabs, auto-fitted **Forensics** process graphs on load, streamlined the date-range button label to **`Apply`**, and aligned default `INBOUND_LAN_TCP_PORTS` (`22,80,443,3389`) in `bin/securepc-lib.sh`.

---

## [2.3.4] - 2026-12-10

### Fixed
- **Automatic Live-Version Console Auto-Reload & Post-Doctor Hot-Swap Ordering (`install.sh`, `web/app.js`, `bin/securepc-console.py`)**:
  - Moved the detached `securepc-console.py` hot-swap in `install.sh` to execute **after** `securepc doctor` completes (with `close_fds=True`, `DEVNULL` stdio, and a `2.5s` post-exit delay) so `POST /api/v1/action` (`update`) never gets interrupted while `securepc doctor` verifies large SQLCipher hash chains (`85,000+` events).
  - Added automatic live-version mismatch detection in `renderStatus()` plus a `1.5s` `/api/v1/status` watcher in `pullUpdateFromGithub()` and `Cache-Control: no-store` static headers so an open Console window automatically reloads onto the newly installed version whether upgraded in-app or from the CLI.

---

## [2.3.3] - 2026-12-10

### Fixed
- **In-App GitHub Updater Completion & Deferred Console Hot-Swap (`web/app.js`, `install.sh`)**:
  - Deferred `securepc-console.py` hot-swap in `install.sh` by `1.2s` in a detached user-UID child process (`os.setuid`, eliminating lingering root `sudo` wrapper processes) so `POST /api/v1/action` (`update`) completes and delivers its `200 OK` JSON response to the browser before the console HTTP process swaps.
  - Hardened `apiAction()` and `pullUpdateFromGithub()` in `web/app.js` with `try/catch` restart recovery and automatic UI reload so the **About** tab never stays frozen on `"PULLING FROM GITHUB…"` after an upgrade finishes.

---

## [2.3.2] - 2026-12-10

### Fixed
- **In-App Shield Icon, XFCE Taskbar `_NET_WM_ICON`, System Tray PNG Icons & Polkit `pkexec` Hot-Restart (`web/index.html`, `web/manifest.webmanifest`, `bin/securepc_x11_icon.py`, `bin/securepc-tray.py`, `bin/securepc-console.py`, `install.sh`)**:
  - Embedded `shield-icon-64.png` as an inline `data:image/png;base64,...` URI in `web/index.html` (`#topShield`, About header, and `<link rel="icon">`) so the in-app shield icon renders instantaneously with zero external HTTP dependency, while adding `/manifest.webmanifest` for standalone app-window mode.
  - Replaced SVG-wrapped tray icons in `securepc-tray.py` with native `64×64` RGBA `.png` files (`Pillow`) so `AyatanaAppIndicator3` / `GdkPixbuf` renders the full-color Banner Shield on XFCE/GNOME/KDE notification panels.
  - Added `bin/securepc_x11_icon.py` (`libX11` `_NET_WM_ICON` `64×64`/`32×32`/`16×16` ARGB32 setter) + `--class=SecurePC` + multi-size `hicolor` theme icons (`/usr/share/icons/hicolor/*/apps/securepc.png`) so open Console windows display the Banner Shield on the XFCE window taskbar immediately.
  - Updated `install.sh` to detect `PKEXEC_UID` and active GUI user sessions during Web Console Polkit upgrades, hot-restarting `securepc-console.py` and `securepc-tray.py` and updating `_NET_WM_ICON` on already-open Console windows automatically.

---

## [2.3.1] - 2026-12-10

### Changed
- **Official Banner Shield Icon Across Console Dashboard, App Window, Tray & Desktop Launcher (`web/shield-icon.png`, `web/shield-icon-64.png`, `web/favicon.ico`, `web/index.html`, `web/styles.css`, `bin/securepc-console.py`, `bin/securepc-tray.py`, `install.sh`)**:
  - Extracted the metallic cyber-shield emblem from `securepc_banner.jpg` with 4× supersampled alpha matting into high-DPI `256×256` & `64×64` transparent RGBA PNGs and a multi-resolution (`16`/`32`/`48`/`64`) `favicon.ico`.
  - Updated the SecurePC Console dashboard topbar (`#topShield` with dynamic emerald/amber/crimson glow states), **About** page brand header, browser tab & Chromium `--app=` window/panel icon (`<link rel="icon">` + pre-auth `/favicon.ico` route), GTK3 system tray shield (`securepc-tray.py`), and desktop application launcher (`/usr/share/applications/securepc-console.desktop` + `/usr/share/pixmaps/securepc.png`).

---

## [2.3.0] - 2026-12-10

### Added
- **Isolated Multi-Engine Access Analytics & Privilege Topology Sidecar (`bin/securepc-access-engine.py`, `securepc-access-engine.service`, `web/*`)**:
  - Added a dedicated, resource-capped, zero-network analytics sidecar (`Nice=15`, `CPUSchedulingPolicy=batch`, `IOSchedulingClass=best-effort`, `CPUQuota=15%`, `MemoryMax=128M`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `IPAddressDeny=any`) communicating over `/run/securepc/access.sock` so historical and live authentication analytics put zero CPU, memory, or network load on `securepc-monitor.py`.
  - Built 5 decoupled micro-engines (**Incremental Ingest**, **Live Session Probe**, **4-Tier Topology Flow Graph**, **Hourly/Daily Timeline Activity**, and **Source IP & Account Attribution Matrix**) parsing OpenSSH (`22`), XRDP (`3389`), Physical/BMC Console (`login`/`lightdm`), `su`, and `sudo` activity with byte-offset delta cursors.
  - Added the **`Access Logging`** console tab (`#access`) featuring an interactive 4-tier **Access Topology & Privilege Flow Graph** (zoom/pan, click-node path isolation, SVG export), `Today`/`24h`/`7d`/`30d`/`90d` presets + custom `From`/`To` Date-Time pickers, click-day-to-zoom-24h **Session Timelines**, **Source IP & Account Privilege** horizontal stacked bars, and toggleable Master IP Summary & Chronological Event Ledger tables.
- **Dedicated `Whitelist` Tab & First-Class Domain / `IP:Port` Allowlisting (`bin/securepc-admin-helper`, `bin/securepc-monitor.py`, `bin/securepc_ipc.py`, `etc/allowlist-domains.txt`, `bin/securepc`)**:
  - Added `/etc/securepc/allowlist-domains.txt` (`Exact + *.domain` NFQUEUE DNS/SNI/HTTP & Non-US GeoIP bypass), 1-click **`Allow`** buttons on blocked/flagged rows, endpoint IP auto-resolution, and the **`Whitelist`** tab (`#whitelist`) with add, search, copy, and 1-click **`Remove`** (`sudo securepc allow` / `sudo securepc unallow`).
- **Smart Alert Suppression (`Ignored` Tab & 1-Click `Ignore` Engine, `etc/ignore-rules.json`)**:
  - Added scoped alert-suppression rules (`Process + Target`, `Domain`, `IP / IP:Port`) via `sudo securepc ignore` / `unignore` and 1-click **`Ignore`** buttons across Live Connections and Blocked tabs—muting repeating unread badges and hiding noisy background update checks by default while keeping **100% of `nftables` enforcement and `ML-DSA-87` SQLCipher `events.db` logging active**.
  - Added kernel/IRQ `<idle>` fallback attribution so asynchronous TCP RST/FIN packets logged under `<idle>` cleanly match `Process + Target` domain ignore rules and auto-default to `Domain` scope in the Ignore modal when no userspace process owns the socket.
- **Universal Sortable & Reboot-Persistent Movable Columns (`web/app.js`, `web/styles.css`, `bin/securepc_ipc.py`)**:
  - Enabled click-to-sort and drag-and-drop (`⠿` handle + `◀`/`▶` keyboard/button controls + `Reset Columns`) across every console table, persisted both in `localStorage` and server-side per-UID `/var/lib/securepc/ui_prefs/layout_uid_<uid>.json` (`0600`) across system reboots.
- **Redesigned `About` Telemetry & 90-Day SecurePC Software Logs Manager (`web/index.html`, `web/styles.css`, `web/app.js`, `etc/log-policy.json`)**:
  - Added a focused, accessible Post-Quantum Cryptography callout, streamlined hairline capability layout, and a 6-column **Installation, Storage & Release Telemetry** ribbon reporting live SQLCipher DB + WAL size, forensic log archive size, filesystem birth/install date (`stat -c %W`), last update timestamp, daemon/kernel uptime, and active policy/vault counts.
  - Added the **SecurePC Software Logs & Retention Policy** manager inside `#about` exclusively for SecurePC's own internal logs (`securepc-app.log`, `blocked-alerts.log`, `non-us-traffic.log`, `private-lan.log`, `outbound-internet.log`, `connections.log`) with configurable max file size (default **`50 MB`**), rollover retention timeframe (default **`90 days`**), archive generations (`14` gzipped), atomic `/etc/logrotate.d/securepc` validation & sync, 1-click **Rotate & Prune Now**, and a path-traversal-guarded live tail viewer.

### Changed & Fixed
- **XRDP Remote Management Safeguard (`etc/securepc.conf`, `install.sh`)**: Added `3389` to default `INBOUND_LAN_TCP_PORTS="22,80,443,3389"` so switching `ALLOW_LAN_INBOUND="0"` preserves LAN XRDP desktop access alongside SSH.
- **Cold-Start Live Connections, `ESTABLISHED` Socket Merge & Auto-Search Scanner (`bin/securepc-monitor.py`, `bin/securepc_ipc.py`, `web/app.js`)**: Fixed an `ev_sw` variable reference in `flush_outbound_summary()`, pre-warmed the IPC ring buffer from SQLCipher on daemon startup, merged live `ss -tunp state established` sockets (2s cache) into `/api/v1/live` and `/api/v1/lan`, made top KPI cards clickable drill-downs, added indexed `ALERTS` queries + `last_ack_epoch` watermark (`Show Ack'd History`) so `Ack Alerts` reliably zeroes active counters, and added `240ms` debounced search-as-you-type across all `Logging & Scanner` inputs.

---

## [2.2.1] - 2026-12-09

### Added
- **WinSecurePC-Style About Page & Searchable CLI Help Modal (`web/index.html`, `web/styles.css`, `web/app.js`, `bin/securepc-console.py`)**:
  - Added framed offline hero banner (`/banner.jpg`), CROW Innovations branding & tactical pills, focused **Post-Quantum Cryptography (NIST FIPS 203/204/205 & NSA CNSA 2.0)** security explainer card, live **GitHub Repository Updater** showing real-time pull status from `github.com/CROWInnovations/SecurePC`, 6-pillar capability grid, and CROW Innovations GPL-3.0 stability & license footer.
  - Added global **`? Help`** button in the console topbar and About hero opening a searchable, categorized **CLI Command Reference** modal with one-click Copy for every `securepc` command.

---

## [2.2.0] - 2026-12-09

### Security (Bulletproofing & Anti-Bypass Audit Remediations)
- **AUD-01 — Verdict-First NFQUEUE & Bounded Worker Pool (`bin/securepc-monitor.py`)**: Sends kernel `NF_ACCEPT`/`NF_DROP` verdicts immediately before `/proc` correlation, replaces unbounded thread spawning with a bounded 2-worker post-verdict pool + per-IP cooldown, eliminating non-root queue saturation / `FAIL_OPEN` bypass and thread-exhaustion DoS.
- **AUD-02 & AUD-03 — Anti-QUIC (`UDP/443`) & Expanded Anti-DoH Enforcement (`bin/build-firewall-ruleset.py`, `bin/securepc_geo_cert.py`, `bin/securepc-browser-policy.py`, `etc/securepc.conf`)**: Added `BLOCK_PUBLIC_QUIC="1"` (silent instant ICMP reject forcing browsers onto inspected TCP/443 TLS 1.3 in `<1ms`), expanded DoH IP & SNI blocklists (`dns.sb`, `wikimedia-dns.org`, `switch.ch`, `ffmuc.net`, `libredns.gr`, `rethinkdns`, `mullvad`, `odoh`/Apple Private Relay), added opt-in `ENFORCE_SYSTEM_DNS_ONLY="0"`, and added Vivaldi/Brave managed policy drop-in paths.
- **AUD-04 & AUD-07 — Closed Probe Blind Spot & Split-Packet DPI Evasion (`bin/securepc-monitor.py`, `bin/build-firewall-ruleset.py`)**: Restricted `is_active_probe()` NFQUEUE exemption strictly to `uid == 0`, added a bounded 2 KiB per-flow TCP prefix reassembly buffer catching split `"SSH-"` banners and segmented TLS ClientHello SNIs, and expanded NFQUEUE TCP inspection window to `ct original packets <= 10`.
- **AUD-05 — IPC Concurrency Caps & Root `cert` SSRF Guard (`bin/securepc_ipc.py`)**: Added bounded client concurrency (`16`), SSE subscriber cap (`12`), single-flight scan locks with cooldowns, and locked non-root `op: "cert"` probes strictly to public unicast IPs and standard TLS ports (`12/min` rate limit).
- **AUD-06 — Zero-Cache Polkit, Single-Use Console Bootstrap Nonce & Exact-Port CSRF (`etc/com.crowinnovations.securepc.policy`, `bin/securepc-console.py`, `bin/securepc-tray.py`, `web/app.js`)**: Hardened Polkit `<allow_active>` to `auth_admin` (eliminates 5-minute silent reuse window), replaced CLI `?token=` with a single-use 20-second bootstrap nonce (`/?boot=`) so `/proc/<pid>/cmdline` never holds a reusable token, enforced exact-port `Host`/`Origin` checks, and required `X-SecurePC-CSRF` / `X-SecurePC-Token` on all `POST /api/v1/action` calls.
- **AUD-08, AUD-09, AUD-10 & AUD-13 — Allowlist CIDR Guard, Daemon Protection, Resource Limits & Bridge Isolation**: Blocked overly broad allowlist CIDRs (`0.0.0.0/0`, `::/0`, `< /16` v4, `< /48` v6), protected kernel threads & critical system daemons in `_protect_pid()`, added systemd `MemoryHigh=512M` / `MemoryMax=768M` / `TasksMax=256` / `OOMScoreAdjust=-500` + `/etc/logrotate.d/securepc`, and isolated container bridges (`docker0`, `br-*`, `podman*`, `virbr*`) from physical LAN inbound policy.

### Changed
- **Official CROW Innovations CLI Banner (`bin/securepc-banner.sh`)**: Upgraded to the full 32×9 CROW emblem paired with 5-line ASCII `SecurePC` wordmark, responsive `100`/`80`/`<80`-column layouts, and CROW Innovations copyright & GPL-3.0 attribution footer.
- **Executive CLI Formatting (`bin/securepc_cli_ui.py`)**: Replaced raw JSON terminal output across `harden`, `heal`, `twin`, `db-verify`, `db-rekey`, and `allow-temp` with clean, color-coded human reports (`--json` remains available for scripting).

---

## [2.1.0] - 2026-12-09

### Added
- **Self-Aware Linux Hardening, Persistence Hunter & Continuous System Twin (`bin/securepc_platform.py`, `bin/securepc_hardening.py`, `bin/securepc_remediate.py`)**:
  - Cross-distro OS/kernel (`5.4`–`7.x+`)/LSM (`AppArmor`/`SELinux`/`Landlock`/`Yama`)/init (`systemd`/`OpenRC`/`runit`/`SysV`)/hardware (`x86_64`/`aarch64`/`riscv64`, hybrid Intel+NVIDIA GPUs, UEFI Secure Boot, TPM 2.0) and active workload (`Docker`/`Podman`/`KVM`/`WireGuard`/`Tailscale`/`Chromium`/`Flatpak`/`SSH`) self-awareness engine.
  - 43 isolated, fault-tolerant checks across 6 domains (**Kernel & Memory**, **Network Stack**, **Persistence Hunter**, **Identity & SSH**, **MAC & Boot**, **Crypto & Integrity**) with strict 4-Tier Blast-Radius Safety Gating (Tier A Safe Auto-Remediate, Tier B Workload-Guarded, Tier C Audit/Advisory Only).
  - Automatic workload guardrails protecting Docker, WireGuard/Tailscale, Chromium/Electron/Flatpak sandboxes, and proprietary NVIDIA/DKMS drivers from destabilizing mutations.
  - **Transactional Remediation & Self-Healing Engine**: Dual-PQC signed pre-change rollback snapshots, atomic isolated `99-securepc-hardening.conf` drop-ins, post-apply health verification with automatic error-correcting rollback on failure, managed-config corruption quarantine/restore, Tier-A drift auto-healing, and PQC `.bak` shadow envelope auto-recovery.
  - Full Console (`Hardening & Twin` tab + Drift/Self-Heal/Rollback history modal), Tray shortcut, and CLI (`securepc harden`, `securepc heal`, `securepc twin`) integration.
- **NIST FIPS 203 / 204 / 205 & NSA CNSA 2.0 Dual-Family Post-Quantum Cryptography (`bin/securepc_pqc_crypto.py`)**:
  - Upgraded hybrid KEM to **`X448 + ML-KEM-1024 → HKDF-SHA512 → AES-256-GCM`** (with seamless backward-compatible unwrapping of `X25519 + ML-KEM-1024`).
  - Added **Dual-Family Category 5 Signatures** pairing **`ML-DSA-87`** (FIPS 204, lattice) with stateless hash-based **`SLH-DSA-SHA2-256f`** (FIPS 205, zero lattice assumptions) on hardening baselines, rollback manifests, and compliance exports, backed by a 4-tier cross-distro provider fallback stack.

---

## [2.0.0] - 2026-12-09

### Added
- **Post-Quantum Cryptography (PQC) Secured Forensic Database (`bin/securepc_pqc_crypto.py`, `bin/securepc_db.py`)**:
  - Encrypted SQLCipher WAL database (`/var/log/securepc/events.db`, AES-256-CBC + HMAC-SHA512 per 4 KiB page) whose 256-bit Database Encryption Key (DEK) is envelope-wrapped using **NIST FIPS 203 Hybrid `ML-KEM-1024 + X25519` → `HKDF-SHA512` → `AES-256-GCM`**.
  - Tamper-evident **SHA-512 hash chain** sealed with **NIST FIPS 204 `ML-DSA-87`** digital signatures across audit checkpoints and detached signed CSV forensic exports (`securepc db-verify`, `securepc db-rekey`).
- **Deep Linux Endpoint Process Forensics & Interactive Flow Graph (`bin/securepc_forensics.py`, `web/app.js`)**:
  - Full `/proc` parent ancestry & child tree, ELF SHA-256 hashing, `dpkg`/`rpm` manifest integrity verification, fileless (`memfd:` / `(deleted)`) & reverse-shell stdio socket FD detection, `LD_PRELOAD` / `/tmp` shared library checks, Linux capability decoding, Docker container attribution, Firefox/Chromium originating tab correlation, and strictly on-demand VirusTotal v3 hash lookup.
  - Full-range interactive SVG Flow Graph matching WinSecurePC: free-range drag-to-reposition cards anywhere on the canvas with 8px magnetic alignment snap guides and live-updating Bezier edges, background pan, per-node/per-branch `[−]` / `[+N]` collapse & right-click expand, plus `Collapse Branches`, `Expand All`, and `Reset Layout` controls.
- **SUID Bit & Privilege Escalation / Userspace-Root Scanner (`bin/securepc_privesc_scanner.py`, `securepc privesc`)**:
  - Audits SUID/SGID binaries (with batched `dpkg` verification and GTFOBins shell/exec escape detection), Linux file capabilities (`getcap`), root-owned or writable executables in user space (`/home/*`, `/tmp`, `/var/tmp`, `/dev/shm`, `/usr/local`, `/opt`), root `systemd` services targeting user-space or writable binaries, `/etc/ld.so.preload`, and `/etc/sudoers` + `/etc/sudoers.d/*` (`NOPASSWD`, GTFOBins escapes, `SETENV`, `LD_PRELOAD`, wildcards) with `ML-DSA-87` signed report export.
- **Tray-First System Shield & Offline Localhost Forensic Web Console (`bin/securepc-tray.py`, `bin/securepc-console.py`, `web/*`)**:
  - Native GTK3 / `AyatanaAppIndicator3` system tray shield (out of window space, color-coded Emerald / Amber / Crimson / Red) with live LAN peer & RX/TX readout and one-click console launcher.
  - 100% offline localhost console (`127.0.0.1` + 256-bit bearer token + strict Host/Origin/CSRF checks) styled in WinSecurePC's Obsidian & Cyber-Emerald theme with full-viewport layout, dedicated **Local Network (LAN & Containers)** view, Live Connections deck, interactive Process Flow Graph, **PrivEsc & SUID** audit tab, Blue Team SQLCipher Log Scanner, 239-country FVEY Policy Matrix, 15-minute `nftables` timeout allowlists (`securepc allow-temp`), and **About** tab with live GitHub Semantic Version update checker.
- **Polkit Privilege Separation (`bin/securepc-admin-helper`, `etc/com.crowinnovations.securepc.policy`)**:
  - Read-only live telemetry via `/run/securepc/control.sock` (`0660 root:securepc`); all mutating firewall, policy, PQC rekey, and process freeze (`SIGSTOP`) / kill actions require OS-level Polkit authentication.

### Fixed
- **False-Positive LAN Threat Alerts (`bin/build-firewall-ruleset.py`, `bin/securepc-monitor.py`, `etc/securepc.conf`)**:
  - Added `meta pkttype { broadcast, multicast }` and `fib daddr type { broadcast, multicast }` silent drops (plus `iptables` `addrtype BROADCAST/MULTICAST`) so directed subnet broadcasts (e.g. `192.168.50.255`) never trigger `[SECUREPC-BLK:UNSOLICITED-IN]` alerts.
  - Added `ALLOW_LAN_INBOUND="1"` default so legitimate unicast Private LAN and local Docker bridge connections are allowed and audited in `private-lan.log` while Public Internet remains strictly `policy drop;`.
  - Stopped inbound blocked events from polluting `outbound-internet.log` / `outbound-summary.txt` and fixed inbound GeoIP attribution to evaluate remote `src_ip`.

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
