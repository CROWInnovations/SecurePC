#!/usr/bin/env python3
"""
SecurePC v2.0 — Comprehensive Automated Test Suite
Verifies PQC Vault (ML-KEM-1024 + X25519 + ML-DSA-87), SQLCipher AES-256 DB,
Deep Forensics Engine, Firewall Ruleset Compiler, Unix IPC & Localhost Console Security.
"""

import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(REPO_ROOT, "bin")
sys.path.insert(0, BIN_DIR)

from securepc_pqc_crypto import SecurePCPQCVault, verify_signed_bundle_offline
from securepc_db import SecurePCForensicDB
from securepc_forensics import investigate_process
from securepc_ipc import SecurePCIPCServer, load_country_catalog
import importlib.util


def _load_mod(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSecurePCv2(unittest.TestCase):
    def test_01_pqc_vault_hybrid_kem_and_mldsa(self):
        with tempfile.TemporaryDirectory() as td:
            vault = SecurePCPQCVault(keys_dir=os.path.join(td, "keys"))
            st = vault.ensure_initialized()
            if st["pqc_native"]:
                self.assertIn("ML-KEM-1024", st["kem_algorithm"])
                self.assertEqual(st["sig_algorithm"], "ML-DSA-87")
            else:
                self.assertIn("AES-256-GCM", st["kem_algorithm"])
                self.assertIn(st["sig_algorithm"], ("ML-DSA-87", "Ed448", "Ed25519"))

            secret = b"super-secret-32-byte-key-material"
            env = vault.wrap_secret(secret, purpose="unit-test")
            self.assertEqual(vault.unwrap_secret(env, expected_purpose="unit-test"), secret)

            # Tampered ciphertext must fail verification/decryption
            bad_env = dict(env)
            bad_env["ciphertext"] = "AAAA" + env["ciphertext"][4:]
            with self.assertRaises(Exception):
                vault.unwrap_secret(bad_env, expected_purpose="unit-test")

            # Encrypted VT API key storage roundtrip
            vault.store_vt_api_key("vt-test-key-123456")
            self.assertEqual(vault.get_vt_api_key(), "vt-test-key-123456")
            vault.store_vt_api_key("")
            self.assertEqual(vault.get_vt_api_key(), "")

    def test_02_sqlcipher_db_encryption_chain_rekey_and_export(self):
        with tempfile.TemporaryDirectory() as td:
            vault = SecurePCPQCVault(keys_dir=os.path.join(td, "keys"))
            db_path = os.path.join(td, "events.db")
            db = SecurePCForensicDB(db_path=db_path, vault=vault, checkpoint_batch_size=10)
            self.assertEqual(db.backend, "sqlcipher-aes256-hmac-sha512")

            for i in range(25):
                db.insert_event({
                    "direction": "INBOUND" if i % 5 == 0 else "OUTBOUND",
                    "scope": "LAN" if i % 2 == 0 else "PUBLIC",
                    "verdict": "BLOCKED" if i in (3, 17) else ("FLAGGED" if i == 9 else "ALLOWED"),
                    "category": "PUBLIC-SSH" if i == 3 else ("CN-IP" if i == 17 else ""),
                    "country_cc": "LAN" if i % 2 == 0 else ("CN" if i == 17 else ("DE" if i == 9 else "US")),
                    "country_label": "LAN (Local)" if i % 2 == 0 else "US (United States)",
                    "proto": "TCP",
                    "src_ip": "192.168.50.10",
                    "src_port": 45000 + i,
                    "dst_ip": "192.168.50.20" if i % 2 == 0 else f"198.51.100.{i+1}",
                    "dst_port": 22 if i == 3 else 443,
                    "domain": "srv.corp.example" if i % 2 == 0 else "github.com",
                    "pid": 2000 + i,
                    "service": "unit.service",
                    "software": "python3",
                    "binary": "/usr/bin/python3",
                })

            ver = db.verify_chain()
            self.assertTrue(ver["valid"], ver["errors"])
            self.assertEqual(ver["events_verified"], 25)
            self.assertGreaterEqual(ver["checkpoints_verified"], 3)

            # Query filters
            q_blk = db.query_events(verdict="BLOCKED")
            self.assertEqual(q_blk["total"], 2)
            q_lan = db.query_events(scope="LAN")
            self.assertEqual(q_lan["total"], 13)

            # Signed CSV export + offline ML-DSA-87 verification
            csv_bytes, sig_doc = db.export_signed_csv(q_blk["events"])
            csv_p = os.path.join(td, "export.csv")
            sig_p = os.path.join(td, "export.sig.json")
            pub_p = os.path.join(td, "pub.pem")
            with open(csv_p, "wb") as f:
                f.write(csv_bytes)
            with open(sig_p, "w", encoding="utf-8") as f:
                json.dump(sig_doc, f)
            with open(pub_p, "w", encoding="utf-8") as f:
                f.write(vault.get_public_signing_key_pem())
            ok, msg = verify_signed_bundle_offline(csv_p, sig_p, pub_p)
            self.assertTrue(ok, msg)

            # Rekey DEK in place
            rk = db.rekey()
            self.assertTrue(rk["rekeyed"])
            self.assertTrue(db.verify_chain()["valid"])

            # Verify raw DB file has NO plaintext SQLite header
            db.close()
            with open(db_path, "rb") as f:
                self.assertNotEqual(f.read(16), b"SQLite format 3\x00")

            # Tamper detection on reopened encrypted DB
            db2 = SecurePCForensicDB(db_path=db_path, vault=vault)
            db2._conn.execute("UPDATE events SET dst_ip = '1.2.3.4' WHERE id = 2")
            tver = db2.verify_chain()
            self.assertFalse(tver["valid"])
            db2.close()

    def test_03_deep_process_forensics_and_flow_graph(self):
        rep = investigate_process(os.getpid())
        self.assertTrue(rep["alive"])
        self.assertEqual(len(rep["target"]["sha256"]), 64)
        self.assertGreaterEqual(len(rep["ancestry"]), 1)
        self.assertGreaterEqual(len(rep["flow_graph"]["nodes"]), 2)
        self.assertGreaterEqual(len(rep["flow_graph"]["edges"]), 1)

    def test_04_firewall_compiler_lan_and_temp_allow_and_countries(self):
        with tempfile.TemporaryDirectory() as td:
            conf_dir = os.path.join(td, "etc")
            out_dir = os.path.join(td, "out")
            os.makedirs(conf_dir)
            with open(os.path.join(conf_dir, "securepc.conf"), "w", encoding="utf-8") as f:
                f.write(
                    'DEFAULT_DROP_INBOUND="1"\n'
                    'ALLOW_LAN_INBOUND="1"\n'
                    'EXTRA_BLOCKED_COUNTRIES="KP,BY"\n'
                )
            for backend in ("nftables", "iptables", "solaris_ipf"):
                res = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(BIN_DIR, "build-firewall-ruleset.py"),
                        "--backend", backend,
                        "--lists-dir", os.path.join(REPO_ROOT, "lists"),
                        "--conf-dir", conf_dir,
                        "--out-dir", out_dir,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)

            with open(os.path.join(out_dir, "securepc.nft"), encoding="utf-8") as fh:
                nft_txt = fh.read()
            self.assertIn("meta pkttype { broadcast, multicast } counter drop", nft_txt)
            self.assertIn("fib daddr type { broadcast, multicast } counter drop", nft_txt)
            self.assertIn("set temp_allow_v4 {", nft_txt)
            self.assertIn("set extra_geo_v4 {", nft_txt)
            self.assertIn("ip saddr @lan_v4 accept", nft_txt)

            with open(os.path.join(out_dir, "securepc-iptables.restore"), encoding="utf-8") as fh:
                ipt_txt = fh.read()
            self.assertIn("-m addrtype --dst-type BROADCAST -j DROP", ipt_txt)
            self.assertIn("-m addrtype --dst-type MULTICAST -j DROP", ipt_txt)

            # Verify 239-country catalog
            ccs = load_country_catalog(os.path.join(REPO_ROOT, "lists"), os.path.join(conf_dir, "securepc.conf"))
            self.assertGreater(len(ccs), 200)
            by_cc = {c["cc"]: c for c in ccs}
            self.assertTrue(by_cc["US"]["fvey"])
            self.assertTrue(by_cc["CN"]["core_blocked"])
            self.assertTrue(by_cc["KP"]["custom_blocked"])

    def test_05_ipc_and_localhost_console_security_boundary(self):
        console_mod = _load_mod("securepc_console", os.path.join(BIN_DIR, "securepc-console.py"))
        with tempfile.TemporaryDirectory() as td:
            sock_path = os.path.join(td, "control.sock")
            vault = SecurePCPQCVault(keys_dir=os.path.join(td, "keys"))
            db = SecurePCForensicDB(db_path=os.path.join(td, "events.db"), vault=vault)
            db.insert_event({
                "direction": "OUTBOUND", "scope": "LAN", "verdict": "ALLOWED",
                "country_cc": "LAN", "country_label": "LAN (Local)", "proto": "TCP",
                "src_ip": "192.168.50.10", "src_port": 51000, "dst_ip": "192.168.50.20", "dst_port": 22,
                "domain": "srv.corp.example", "pid": os.getpid(), "service": "ssh", "software": "ssh", "binary": "/usr/bin/ssh",
            })

            ipc = SecurePCIPCServer(
                sock_path=sock_path,
                db=db,
                vault=vault,
                lists_dir=os.path.join(REPO_ROOT, "lists"),
                conf_dir=os.path.join(REPO_ROOT, "etc"),
                version="2.2.0",
            )
            ipc._enable_twin_loop = False
            ipc.start()
            console_mod.SOCK_PATH = sock_path
            console_mod.WEB_DIR = os.path.join(REPO_ROOT, "web")

            token = "test-pqc-session-token-987654321"
            srv = console_mod.ConsoleServer(("127.0.0.1", 0), console_mod.ConsoleHandler, token=token)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Missing token -> 401
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/api/v1/status")
                self.assertEqual(c.getresponse().status, 401)
                c.close()

                # 2. DNS rebinding Host -> 403
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/api/v1/status", headers={"Host": "evil.attacker.com", "X-SecurePC-Token": token})
                self.assertEqual(c.getresponse().status, 403)
                c.close()

                # 3. Cross-site Origin -> 403
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/api/v1/status", headers={"Origin": "https://evil.example", "X-SecurePC-Token": token})
                self.assertEqual(c.getresponse().status, 403)
                c.close()

                # 4. Valid authenticated API endpoints & brand shield icon assets -> 200
                hdrs = {"X-SecurePC-Token": token}
                for icon_path in ("/favicon.ico", "/shield-icon.png", "/shield-icon-64.png"):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    c.request("GET", icon_path)
                    r_ic = c.getresponse()
                    b_ic = r_ic.read()
                    self.assertEqual(r_ic.status, 200, f"{icon_path} failed")
                    self.assertGreater(len(b_ic), 500)
                    c.close()
                for path in ("/", "/styles.css", "/app.js", "/api/v1/status", "/api/v1/live", "/api/v1/lan", "/api/v1/events", "/api/v1/countries", "/api/v1/db_verify", "/api/v1/privesc", "/api/v1/privesc?signed=1", "/api/v1/hardening", "/api/v1/hardening?signed=1", "/api/v1/twin", f"/api/v1/forensics?pid={os.getpid()}"):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    c.request("GET", path, headers=hdrs)
                    resp = c.getresponse()
                    body = resp.read()
                    self.assertEqual(resp.status, 200, f"{path} failed: {body[:200]}")
                    if path == "/":
                        html_txt = body.decode("utf-8", errors="replace")
                        self.assertIn('data-tab="settings"', html_txt)
                        self.assertIn('id="pane-settings"', html_txt)
                        settings_chunk = html_txt.split('id="pane-settings"', 1)[1].split('id="pane-about"', 1)[0]
                        about_chunk = html_txt.split('id="pane-about"', 1)[1]
                        for log_id in ("abtPolMaxMb", "abtPolJsonl", "btnSaveLogPolicy", "btnRotateLogsNow", "abtSoftLogsList", "abtLogViewerPre"):
                            self.assertIn(f'id="{log_id}"', settings_chunk)
                            self.assertNotIn(f'id="{log_id}"', about_chunk)
                    if path.startswith("/api/"):
                        parsed = json.loads(body)
                        self.assertTrue(parsed.get("ok"), f"{path} returned not ok: {parsed}")
                    c.close()
            finally:
                srv.shutdown()
                srv.server_close()
                ipc.stop()
                db.close()

    def test_06_cnsa2_dual_pqc_self_healing_and_hardening_chaos(self):
        import securepc_hardening as sh
        import securepc_platform as sp
        import securepc_remediate as sr

        with tempfile.TemporaryDirectory() as td:
            # 1. Dual-Family CNSA 2.0 PQC (ML-KEM-1024 + X448, ML-DSA-87 + SLH-DSA-SHA2-256f) & .bak self-healing
            vault = SecurePCPQCVault(os.path.join(td, "keys"))
            st = vault.ensure_initialized()
            if st["pqc_native"]:
                self.assertTrue(st["cnsa_2_0_compliant"])
                self.assertIn("ML-KEM-1024", st["kem_algorithm"])
            else:
                self.assertIn(
                    st["pqc_tier"],
                    ("CNSA-2.0-OPENSSL", "CNSA-2.0-OQS", "CLASSICAL-CNSA-1.0-FALLBACK"),
                )
            self.assertTrue(st["dek_backup_present"])
            dek_before = vault.get_db_dek()
            with open(vault.dek_envelope_path, "w", encoding="utf-8") as fh:
                fh.write("{TRUNCATED_POWER_LOSS")
            dek_after = vault.get_db_dek()
            self.assertEqual(dek_before, dek_after)
            self.assertGreaterEqual(len(vault.self_heal_events), 1)

            doc = {"check": "cnsa2-dual-family", "score": 94}
            dual_sig = vault.sign_dual_pqc(doc)
            ok, msg = vault.verify_dual_pqc(doc, dual_sig)
            self.assertTrue(ok, msg)
            if st["dual_family_signatures"]:
                self.assertEqual(dual_sig.get("secondary_algorithm"), "SLH-DSA-SHA2-256f")

            # 2. Cross-distro & Workload Conflict Guard verification
            mock_twin_docker_vpn = {
                "recommended_profile": "workstation",
                "active_tags": ["Docker", "WireGuard", "NVIDIA"],
                "topology_fingerprint": "fp-test-1",
                "workloads": {
                    "docker": True,
                    "wireguard": True,
                    "vpn_present": True,
                    "containers_present": True,
                    "browsers_sandbox": True,
                    "nvidia_proprietary": True,
                    "multi_nic": True,
                },
            }
            ctrl_ipfwd = sh.get_sysctl_control_by_id("NET-11")
            _, _, conflict_ipfwd = sh.resolve_target_for_control(ctrl_ipfwd, "workstation", mock_twin_docker_vpn)
            self.assertTrue(bool(conflict_ipfwd), "ip_forward=0 must be blocked when Docker is active")

            ctrl_rpf = sh.get_sysctl_control_by_id("NET-02")
            rpf_target, _, _ = sh.resolve_target_for_control(ctrl_rpf, "workstation", mock_twin_docker_vpn)
            self.assertEqual(rpf_target, "2", "rp_filter must adapt to loose mode (2) when VPN/Docker active")

            # 3. Transactional apply + Chaos Auto-Rollback + Corrupt Drop-In Quarantine + Tier-A Drift Self-Heal + Manual Rollback
            proc_sys = os.path.join(td, "proc_sys")
            os.makedirs(os.path.join(proc_sys, "kernel", "yama"), exist_ok=True)
            kptr = os.path.join(proc_sys, "kernel", "kptr_restrict")
            ptrace = os.path.join(proc_sys, "kernel", "yama", "ptrace_scope")
            with open(kptr, "w", encoding="utf-8") as fh:
                fh.write("0\n")
            with open(ptrace, "w", encoding="utf-8") as fh:
                fh.write("0\n")

            mgr = sr.HardeningRemediationManager(
                vault=vault,
                state_dir=os.path.join(td, "hstate"),
                sysctl_dropin=os.path.join(td, "99-securepc-hardening.conf"),
                sshd_dropin=os.path.join(td, "99-sshd.conf"),
                proc_sys_root=proc_sys,
            )

            # Tier C check must always be refused
            refused = mgr.apply_remediations(["KRN-13"], profile="workstation", twin=mock_twin_docker_vpn)
            self.assertFalse(refused["ok"])

            # Chaos failure -> automatic error-correcting rollback
            chaos = mgr.apply_remediations(["KRN-01", "KRN-02"], profile="workstation", twin=mock_twin_docker_vpn, inject_health_failure=True)
            self.assertFalse(chaos["ok"])
            self.assertTrue(chaos.get("auto_rolled_back"))
            with open(kptr, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "0")
            self.assertFalse(os.path.exists(mgr.sysctl_dropin))

            # Clean apply
            ok_apply = mgr.apply_remediations(["KRN-01", "KRN-02"], profile="workstation", twin=mock_twin_docker_vpn)
            self.assertTrue(ok_apply["ok"], ok_apply)
            with open(kptr, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "1")

            # Corrupt managed drop-in & drift Tier-A sysctl back to 0 -> self-healer fixes both
            with open(mgr.sysctl_dropin, "w", encoding="utf-8") as fh:
                fh.write("CORRUPT_CONTENT\n")
            with open(kptr, "w", encoding="utf-8") as fh:
                fh.write("0\n")
            heal_res = mgr.run_self_heal(twin=mock_twin_docker_vpn, check_firewall=False)
            self.assertTrue(heal_res["ok"], heal_res)
            self.assertGreaterEqual(heal_res["healed_count"], 2)
            with open(kptr, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "1")
            with open(mgr.sysctl_dropin, "r", encoding="utf-8") as fh:
                self.assertIn("kernel.kptr_restrict = 1", fh.read())

            # System Twin drift detection (baseline -> regression alert)
            rep_base = {"platform_twin": mock_twin_docker_vpn, "posture_fingerprint": "fp1", "score": 90, "checks": [{"id": "PRS-03", "status": "PASS", "current": "clean", "title": "Cron"}]}
            d1 = mgr.evaluate_twin_drift(rep_base)
            self.assertTrue(d1["baseline_initialized"])
            rep_reg = {"platform_twin": mock_twin_docker_vpn, "posture_fingerprint": "fp2", "score": 70, "checks": [{"id": "PRS-03", "status": "FAIL", "current": "1 suspicious", "title": "Cron"}]}
            d2 = mgr.evaluate_twin_drift(rep_reg)
            self.assertTrue(d2["drift_detected"])
            self.assertEqual(d2["regressions"], 1)

            # Manual rollback restores prior runtime value 0 and removes drop-in
            rb = mgr.rollback_transaction("last")
            self.assertTrue(rb["ok"], rb)
            with open(kptr, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "0")
            self.assertFalse(os.path.exists(mgr.sysctl_dropin))

            # Live read-only platform probe sanity check
            live_twin = sp.probe_platform_twin()
            self.assertIn(live_twin["recommended_profile"], ("workstation", "server"))

    def test_07_security_audit_bulletproofing_v22(self):
        import importlib.util
        import ipaddress
        from securepc_geo_cert import match_blocked_domain_policy

        # 1. AUD-02: Expanded DoH SNI/domain coverage
        for doh_host in ("dns.sb", "wikimedia-dns.org", "doh.mullvad.net", "odoh.cloudflare-dns.com", "mask.icloud.com"):
            blk, cat = match_blocked_domain_policy(doh_host, block_doh_hosts=True)
            self.assertTrue(blk and cat == "DOH-BYPASS", f"Expected DOH-BYPASS for {doh_host}")

        # 2. AUD-03, AUD-07, AUD-08, AUD-13: Firewall compiler hardening
        with tempfile.TemporaryDirectory() as td:
            conf_dir = os.path.join(td, "etc")
            out_dir = os.path.join(td, "out")
            os.makedirs(conf_dir)
            os.makedirs(out_dir)
            with open(os.path.join(conf_dir, "securepc.conf"), "w", encoding="utf-8") as fh:
                fh.write('ALLOW_LAN_INBOUND="0"\nBLOCK_PUBLIC_QUIC="1"\nENABLE_IPV6="1"\nENABLE_NFQUEUE_DPI="1"\n')
            with open(os.path.join(conf_dir, "allowlist-ips.txt"), "w", encoding="utf-8") as fh:
                fh.write("0.0.0.0/0\n::/0\n1.0.0.0/8\n203.0.113.5/32\n")
            res = subprocess.run(
                [sys.executable, os.path.join(BIN_DIR, "build-firewall-ruleset.py"), "--backend", "nftables", "--lists-dir", os.path.join(REPO_ROOT, "lists"), "--conf-dir", conf_dir, "--out-dir", out_dir],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            with open(os.path.join(out_dir, "securepc.nft"), encoding="utf-8") as fh:
                nft_txt = fh.read()
            self.assertNotIn("0.0.0.0/0", nft_txt)
            self.assertNotIn("1.0.0.0/8", nft_txt)
            self.assertIn("203.0.113.5", nft_txt)
            self.assertIn("udp dport 443 jump blk_quic", nft_txt)
            self.assertIn("ct original packets <= 10", nft_txt)
            self.assertIn('iifname { "docker0", "br-*", "podman*", "virbr*" }', nft_txt)

        # 3. AUD-08 & AUD-09: Admin helper validation & daemon PID protection
        import importlib.machinery
        loader_adm = importlib.machinery.SourceFileLoader("spc_adm_mod", os.path.join(BIN_DIR, "securepc-admin-helper"))
        spec_adm = importlib.util.spec_from_loader("spc_adm_mod", loader_adm)
        adm_mod = importlib.util.module_from_spec(spec_adm)
        loader_adm.exec_module(adm_mod)
        for bad_cidr in ("0.0.0.0/0", "::/0", "1.0.0.0/8", "2001:db8::/32"):
            ok_n, _ = adm_mod._validate_safe_allow_net(ipaddress.ip_network(bad_cidr, strict=False))
            self.assertFalse(ok_n, f"Must reject overbroad CIDR {bad_cidr}")
        for good_cidr in ("203.0.113.5/32", "198.51.100.0/24", "2001:db8:1234::/48"):
            ok_n, _ = adm_mod._validate_safe_allow_net(ipaddress.ip_network(good_cidr, strict=False))
            self.assertTrue(ok_n, f"Must accept valid CIDR {good_cidr}")
        self.assertFalse(adm_mod._protect_pid(1))
        self.assertFalse(adm_mod._protect_pid(2))

        # 4. AUD-05 & AUD-06: IPC non-root cert SSRF guard + Console single-use nonce + exact-port Origin + CSRF
        spec_c = importlib.util.spec_from_file_location("spc_console_mod2", os.path.join(BIN_DIR, "securepc-console.py"))
        console_mod = importlib.util.module_from_spec(spec_c)
        spec_c.loader.exec_module(console_mod)
        with tempfile.TemporaryDirectory() as td:
            vault = SecurePCPQCVault(os.path.join(td, "keys"))
            vault.ensure_initialized()
            db = SecurePCForensicDB(os.path.join(td, "events.db"), vault=vault)
            sock_path = os.path.join(td, "control.sock")
            ipc = SecurePCIPCServer(sock_path=sock_path, db=db, vault=vault, lists_dir=os.path.join(REPO_ROOT, "lists"), conf_dir=os.path.join(REPO_ROOT, "etc"), version="2.2.0")
            ipc._enable_twin_loop = False
            ipc.start()
            # Direct dispatch test simulating non-root caller_uid=1000 SSRF attempts
            for bad_ip, bad_port in (("127.0.0.1", "443"), ("192.168.50.1", "443"), ("169.254.169.254", "443"), ("1.1.1.1", "22")):
                r_ssrf = ipc._dispatch("cert", {"ip": bad_ip, "port": bad_port}, caller_uid=1000)
                self.assertFalse(r_ssrf.get("ok"), f"Non-root cert SSRF must be blocked for {bad_ip}:{bad_port}")

            console_mod.SOCK_PATH = sock_path
            console_mod.WEB_DIR = os.path.join(REPO_ROOT, "web")
            token = "test-v22-token-xyz"
            srv = console_mod.ConsoleServer(("127.0.0.1", 0), console_mod.ConsoleHandler, token=token)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                # Mint single-use bootstrap nonce via X-SecurePC-Token
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("POST", "/api/v1/bootstrap", body="{}", headers={"X-SecurePC-Token": token, "Content-Type": "application/json"})
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                nonce = json.loads(r.read())["nonce"]
                c.close()

                # First use of nonce -> 302 '/' with HttpOnly spc_token + spc_csrf cookies
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", f"/?boot={nonce}")
                r = c.getresponse()
                r.read()
                self.assertEqual(r.status, 302)
                cookies = r.getheaders()
                ck_str = "; ".join(v.split(";", 1)[0] for k, v in cookies if k.lower() == "set-cookie")
                self.assertIn("spc_token=", ck_str)
                self.assertIn("spc_csrf=", ck_str)
                c.close()

                # Replay of consumed nonce -> 401
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", f"/?boot={nonce}")
                self.assertEqual(c.getresponse().status, 401)
                c.close()

                # Cross-port local Origin -> 403
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/api/v1/status", headers={"Origin": "http://127.0.0.1:9999", "X-SecurePC-Token": token})
                self.assertEqual(c.getresponse().status, 403)
                c.close()

                # Cookie-only POST /api/v1/action WITHOUT X-SecurePC-CSRF -> 403
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("POST", "/api/v1/action", body='{"action":"ack","args":[]}', headers={"Cookie": ck_str, "Content-Type": "application/json"})
                self.assertEqual(c.getresponse().status, 403)
                c.close()
            finally:
                srv.shutdown()
                srv.server_close()
                ipc.stop()
                db.close()

    def test_08_v230_whitelist_ignored_idle_applogs_and_access_engine(self):
        import importlib.util

        with tempfile.TemporaryDirectory() as td:
            conf_dir = os.path.join(td, "etc")
            log_dir = os.path.join(td, "logs")
            lib_dir = os.path.join(td, "varlib")
            os.makedirs(conf_dir, exist_ok=True)
            os.makedirs(log_dir, exist_ok=True)
            os.makedirs(lib_dir, exist_ok=True)

            # Seed whitelist, ignore rules (including <idle> fallback test), and log policy
            with open(os.path.join(conf_dir, "allowlist-ips.txt"), "w", encoding="utf-8") as fh:
                fh.write("198.51.100.44/32  # added=2026-12-10 11:45:00 | port=80 | note=apt-mirror\n")
            with open(os.path.join(conf_dir, "allowlist-domains.txt"), "w", encoding="utf-8") as fh:
                fh.write("debian.pool.ntp.org  # added=2026-12-10 11:45:00 | note=ntp-pool\n")
            with open(os.path.join(conf_dir, "ignore-rules.json"), "w", encoding="utf-8") as fh:
                json.dump([
                    {
                        "id": "ign-test00001",
                        "scope": "PROC_TARGET",
                        "process": "obsidian",
                        "target": "releases.obsidian.md",
                        "target_kind": "DOMAIN",
                        "port": "",
                        "added": "2026-12-10 12:15:00",
                        "note": "Muted repeating update check",
                    }
                ], fh)
            with open(os.path.join(conf_dir, "log-policy.json"), "w", encoding="utf-8") as fh:
                json.dump({"max_size_mb": 50, "retention_days": 90, "max_rotations": 14, "compress": True}, fh)
            with open(os.path.join(log_dir, "securepc-app.log"), "w", encoding="utf-8") as fh:
                fh.write("2026-12-10T12:00:00Z [INFO] [monitor] SecurePC v2.3.0 daemon started\n")

            # 1. Verify <idle> kernel ftrace fallback in securepc-monitor.py match_ignore_rule
            spec_m = importlib.util.spec_from_file_location("spc_mon_mod", os.path.join(BIN_DIR, "securepc-monitor.py"))
            mon_mod = importlib.util.module_from_spec(spec_m)
            spec_m.loader.exec_module(mon_mod)
            self.assertTrue(mon_mod.is_kernel_or_irq_comm("<idle>"))
            self.assertTrue(mon_mod.is_kernel_or_irq_comm("[kworker/0:1]"))
            self.assertFalse(mon_mod.is_kernel_or_irq_comm("obsidian"))

            # 2. Verify IPC Whitelist, Ignore inventory, UI Prefs persistence & Software Logs path-traversal protection
            vault = SecurePCPQCVault(os.path.join(td, "keys"))
            vault.ensure_initialized()
            db = SecurePCForensicDB(os.path.join(td, "events.db"), vault=vault)
            db.insert_event({
                "direction": "OUTBOUND",
                "scope": "PUBLIC",
                "verdict": "FLAGGED",
                "category": "FVEY-ALLY-CA",
                "country_cc": "CA",
                "country_label": "CA (Canada)",
                "proto": "TCP",
                "src_ip": "192.168.1.42",
                "src_port": 51234,
                "dst_ip": "203.0.113.55",
                "dst_port": 443,
                "domain": "releases.obsidian.md",
                "pid": 0,
                "service": "kernel",
                "software": "<idle>",
                "binary": "",
            })
            ipc = SecurePCIPCServer(
                sock_path=os.path.join(td, "control.sock"),
                db=db,
                vault=vault,
                lists_dir=os.path.join(REPO_ROOT, "lists"),
                conf_dir=conf_dir,
                unread_log_path=os.path.join(log_dir, "unread-alerts.log"),
                unread_non_us_path=os.path.join(log_dir, "unread-non-us.log"),
                version="2.3.0",
            )
            ipc._ui_prefs_dir = os.path.join(lib_dir, "ui_prefs")
            ipc._ack_state_path = os.path.join(lib_dir, "last_ack_state.json")
            pol_res = ipc._dispatch("policy_files", {}, caller_uid=1000)
            self.assertTrue(pol_res["ok"])
            self.assertEqual(len(pol_res["data"]["whitelist_entries"]), 2)
            self.assertEqual(len(pol_res["data"]["ignore_rules"]), 1)
            ig_ev = ipc._dispatch("events", {"ignored_mode": "ONLY"}, caller_uid=1000)
            self.assertTrue(ig_ev["ok"])
            self.assertGreaterEqual(len(ig_ev["data"]["events"]), 1)

            # UI column order persistence
            save_pref = ipc._dispatch("system_twin", {"ui_prefs_op": "set", "payload": json.dumps({"columns": {"whitelistTable": ["kind", "entry", "notes", "added"]}})}, caller_uid=1000)
            self.assertTrue(save_pref["ok"])
            load_pref = ipc._dispatch("system_twin", {"ui_prefs_op": "get"}, caller_uid=1000)
            self.assertEqual(load_pref["data"]["columns"]["whitelistTable"][0], "kind")

            # Software Logs inventory & path-traversal block
            inv_logs = ipc._dispatch("system_twin", {"app_logs_op": "inventory"}, caller_uid=1000)
            self.assertTrue(inv_logs["ok"])
            self.assertEqual(inv_logs["data"]["policy"]["retention_days"], 90)
            bad_tail = ipc._dispatch("system_twin", {"app_logs_op": "tail", "file": "../../etc/passwd"}, caller_uid=1000)
            self.assertFalse(bad_tail["ok"])

            # 3. Verify Multi-Engine Access Analytics Sidecar (4-Tier Topology + Timeline + Summary)
            import time
            spec_ae = importlib.util.spec_from_file_location("spc_ae_mod", os.path.join(BIN_DIR, "securepc-access-engine.py"))
            ae_mod = importlib.util.module_from_spec(spec_ae)
            spec_ae.loader.exec_module(ae_mod)
            ae_mod.AUTH_LOG_GLOB = os.path.join(log_dir, "auth.log*")
            ae_mod.XRDP_LOG_GLOB = ""
            ts_recent = time.strftime("%Y-%m-%dT%H:%M:%S.000000+00:00", time.gmtime(time.time() - 120))
            with open(os.path.join(log_dir, "auth.log"), "w", encoding="utf-8") as fh:
                fh.write(
                    f"{ts_recent} host sshd[1200]: Accepted publickey for operator from 198.51.100.24 port 54321 ssh2\n"
                    f"{ts_recent} host sudo: operator : TTY=pts/0 ; PWD=/home/operator ; USER=root ; COMMAND=/usr/local/bin/securepc status\n"
                    f"{ts_recent} host sshd[1209]: Failed password for invalid user admin from 203.0.113.99 port 44112 ssh2\n"
                )
            coord = ae_mod.AccessAnalyticsCoordinator(db_path=os.path.join(lib_dir, "access_analytics.db"), sock_path=os.path.join(td, "access.sock"))
            coord.ingest.enable_journal_backfill = False
            coord.ingest.run_incremental_sync()
            q_data = coord.query_analytics({"preset": "30d", "vector": "ALL", "limit": 50})
            self.assertGreaterEqual(q_data["kpis"]["total_logins"], 1)
            self.assertGreaterEqual(q_data["kpis"]["escalations"], 1)
            self.assertGreaterEqual(q_data["kpis"]["failed_events"], 1)
            self.assertGreaterEqual(len(q_data["topology"]["nodes"]), 4)
            db.close()

    def test_09_v241_sqlcipher_nul_summary_cache_pep604_and_opsec_hook(self) -> None:
        import ast
        import struct
        import zlib
        from securepc_db import SecurePCForensicDB, SQLCipherConnection, _find_sqlcipher_library
        from securepc_pqc_crypto import SecurePCPQCVault

        with tempfile.TemporaryDirectory(prefix="spc_test_v241_") as td:
            # 1. Exact 31-byte embedded-NUL round-trip in SQLCipherConnection (historical chain safety)
            lib_sc = _find_sqlcipher_library()
            if lib_sc:
                raw_sc = SQLCipherConnection(lib_sc, os.path.join(td, "raw_nul.db"), "22" * 32)
                raw_sc.exec_script("CREATE TABLE t (id INTEGER PRIMARY KEY, dom TEXT);")
                s_nul = "api.svc.example\x14\x03\x03\x00"
                raw_sc.execute("INSERT INTO t (dom) VALUES (?)", (s_nul,))
                got_nul = raw_sc.query("SELECT dom FROM t")[0]["dom"]
                raw_sc.close()
                self.assertEqual(got_nul, s_nul)
                self.assertEqual(len(got_nul), len(s_nul))

            # 2. Pre-hash NUL strip on new inserts + idx_events_summary cache invalidation
            vault = SecurePCPQCVault(keys_dir=os.path.join(td, "keys"))
            vault.ensure_initialized()
            fdb = SecurePCForensicDB(db_path=os.path.join(td, "ev.db"), vault=vault, checkpoint_batch_size=5)
            fdb.insert_event({
                "direction": "OUTBOUND",
                "scope": "PUBLIC",
                "verdict": "ALLOWED",
                "country_cc": "US",
                "proto": "TCP",
                "src_ip": "192.168.50.12",
                "src_port": 51234,
                "dst_ip": "198.51.100.20",
                "dst_port": 443,
                "domain": "clean.corp.example\x00",
                "pid": 100,
                "binary": "/usr/bin/curl",
            })
            c1 = fdb.get_summary_counts()
            self.assertEqual(c1["total_events"], 1)
            fdb.insert_event({
                "direction": "OUTBOUND",
                "scope": "LAN",
                "verdict": "ALLOWED",
                "country_cc": "LAN",
                "proto": "TCP",
                "src_ip": "192.168.50.12",
                "src_port": 51235,
                "dst_ip": "192.168.50.1",
                "dst_port": 22,
                "domain": "gw.corp.example",
                "pid": 101,
                "binary": "/usr/bin/ssh",
            })
            c2 = fdb.get_summary_counts()
            self.assertEqual(c2["total_events"], 2)
            self.assertTrue(fdb.verify_chain()["valid"])
            fdb.close()

            # 3. Verify Python 3.9 PEP 604 `from __future__ import annotations` compliance across all bin modules
            for fn in os.listdir(BIN_DIR):
                if fn.endswith(".py") or fn == "securepc-admin-helper":
                    with open(os.path.join(BIN_DIR, fn), "r", encoding="utf-8") as _fh:
                        src_txt = _fh.read()
                    if "from __future__ import annotations" not in src_txt:
                        tree = ast.parse(src_txt, filename=fn)
                        for n in ast.walk(tree):
                            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                                anns = [a.annotation for a in (list(n.args.args) + list(n.args.kwonlyargs)) if a.annotation]
                                if n.returns:
                                    anns.append(n.returns)
                                has_bitor = any(isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitOr) for a in anns for sub in ast.walk(a))
                                self.assertFalse(has_bitor, f"{fn}:{n.lineno} missing __future__ annotations for X | Y")

            # 4. Verify OPSEC sanitization hook strips PNG ancillary tEXt chunks cleanly
            hook_path = os.path.join(os.path.dirname(BIN_DIR), "scripts", "opsec-sanitize-hook.py")
            spec_hk = importlib.util.spec_from_file_location("spc_opsec_hk", hook_path)
            hk_mod = importlib.util.module_from_spec(spec_hk)
            spec_hk.loader.exec_module(hk_mod)

            def _mk_chunk(ctype: bytes, body: bytes) -> bytes:
                return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)

            ihdr = _mk_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            txt_c = _mk_chunk(b"tEXt", b"Comment\x00SensitiveHostMetadata")
            idat = _mk_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
            iend = _mk_chunk(b"IEND", b"")
            dirty_png = b"\x89PNG\r\n\x1a\n" + ihdr + txt_c + idat + iend
            clean_png, stripped = hk_mod.strip_png_ancillary_chunks(dirty_png)
            self.assertTrue(stripped)
            self.assertNotIn(b"SensitiveHostMetadata", clean_png)

    def test_10_cross_distro_pqc_vault_and_sqlcipher_self_healing(self) -> None:
        import shutil
        import sqlite3
        import securepc_db as sdb
        import securepc_remediate as sr

        with tempfile.TemporaryDirectory(prefix="spc_test_heal_") as td:
            keys_dir = os.path.join(td, "keys")
            vault = SecurePCPQCVault(keys_dir=keys_dir)
            vault.ensure_initialized()

            # Scenario A: Plaintext SQLite3 events.db (with WAL frames & signed checkpoints) -> automatic SQLCipher encryption
            plain_db_path = os.path.join(td, "events_plain.db")
            orig_probe = sdb._SQLCIPHER_PROBED
            orig_cache = sdb._SQLCIPHER_LIB_CACHE
            try:
                sdb._SQLCIPHER_PROBED = True
                sdb._SQLCIPHER_LIB_CACHE = None
                fb_db = SecurePCForensicDB(db_path=plain_db_path, vault=vault, checkpoint_batch_size=5)
                self.assertEqual(fb_db.backend, "sqlite3-fallback-mldsa-chained")
                for i in range(12):
                    fb_db.insert_event({
                        "direction": "OUTBOUND",
                        "scope": "PUBLIC",
                        "verdict": "ALLOWED",
                        "country_cc": "US",
                        "proto": "TCP",
                        "src_ip": "192.168.50.10",
                        "src_port": 52000 + i,
                        "dst_ip": "198.51.100.42",
                        "dst_port": 443,
                        "domain": f"node{i}.corp.example",
                        "pid": 300 + i,
                        "binary": "/usr/bin/python3",
                    })
                fb_db.seal_checkpoint(force=True)
                fb_db.close()
            finally:
                sdb._SQLCIPHER_PROBED = orig_probe
                sdb._SQLCIPHER_LIB_CACHE = orig_cache

            with open(plain_db_path, "rb") as fh:
                self.assertEqual(fh.read(16), b"SQLite format 3\x00")

            lib_sc = sdb._find_sqlcipher_library(refresh=True)
            if lib_sc:
                mig_db = SecurePCForensicDB(db_path=plain_db_path, vault=vault, checkpoint_batch_size=5)
                self.assertEqual(mig_db.backend, "sqlcipher-aes256-hmac-sha512")
                ver_mig = mig_db.verify_chain()
                self.assertTrue(ver_mig["valid"], ver_mig)
                self.assertEqual(ver_mig["events_verified"], 12)
                mig_db.close()
                with open(plain_db_path, "rb") as fh:
                    self.assertNotEqual(fh.read(16), b"SQLite format 3\x00")

                # Scenario B: Legacy SQLCipher v3 (1K page + HMAC_SHA1) -> auto-upgraded to canonical 4K HMAC_SHA512
                v3_db_path = os.path.join(td, "events_v3.db")
                v3_pragmas = (
                    "PRAGMA cipher_page_size = 1024;\n"
                    "PRAGMA cipher_hmac_algorithm = HMAC_SHA1;\n"
                    "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1;\n"
                )
                dek_hex = vault.get_db_dek().hex()
                v3_conn = sdb.SQLCipherConnection(lib_sc, v3_db_path, dek_hex, cipher_pragmas=v3_pragmas, enable_wal=False)
                v3_conn.exec_script(sdb.SCHEMA_SQL)
                v3_conn.close()
                upg_db = SecurePCForensicDB(db_path=v3_db_path, vault=vault)
                self.assertEqual(upg_db.backend, "sqlcipher-aes256-hmac-sha512")
                self.assertTrue(any(e["action"] == "upgraded_legacy_sqlcipher_profile" for e in upg_db.self_heal_events))
                upg_db.close()

                # Scenario C: Keypair corruption (.key truncated + .pub deleted) -> recovered from .key.bak & .pub regenerated
                target_priv = vault.kem_x448_priv_path if os.path.isfile(vault.kem_x448_priv_path) else vault.kem_cl_priv_path
                target_pub = vault.kem_x448_pub_path if os.path.isfile(vault.kem_x448_pub_path) else vault.kem_cl_pub_path
                with open(target_priv, "wb") as fh:
                    fh.write(b"TRUNCATED_CORRUPT_PEM")
                os.unlink(target_pub)
                v_actions = vault.heal_vault()
                self.assertTrue(os.path.isfile(target_pub))
                self.assertGreaterEqual(len(v_actions), 2)
                self.assertEqual(len(vault.get_db_dek()), 32)

                # Scenario D: Signing key rotation -> AEAD DEK preservation + broken chain detection + explicit heal re-anchor
                for p_rm in (vault.sig_priv_path, vault.sig_priv_path + ".bak", vault.sig_pub_path):
                    if os.path.exists(p_rm):
                        os.unlink(p_rm)
                vault._sig_priv = None
                vault.heal_vault()
                # DEK was preserved via KEM+AES-256-GCM AEAD, so encrypted DB still opens!
                rot_db = SecurePCForensicDB(db_path=plain_db_path, vault=vault, checkpoint_batch_size=5)
                # Tamper/key-mismatch detector MUST flag old checkpoints before explicit heal
                self.assertFalse(rot_db.verify_chain()["valid"])
                rot_db.close()

                mgr = sr.HardeningRemediationManager(
                    vault=vault,
                    state_dir=os.path.join(td, "hstate"),
                    sysctl_dropin=os.path.join(td, "99-sysctl.conf"),
                    sshd_dropin=os.path.join(td, "99-sshd.conf"),
                    db_path=plain_db_path,
                    run_dir=os.path.join(td, "run"),
                )
                heal_rep = mgr.run_self_heal(check_firewall=False, heal_audit_chain=True, standalone_db_heal=True)
                self.assertTrue(heal_rep["ok"], heal_rep)
                reopened = SecurePCForensicDB(db_path=plain_db_path, vault=vault, checkpoint_batch_size=5)
                ver_healed = reopened.verify_chain()
                self.assertTrue(ver_healed["valid"], ver_healed)
                self.assertEqual(ver_healed["events_verified"], 12)
                reopened.close()

                # Scenario E: Interrupted rekey (.prev holds actual DB DEK while primary envelope has uncommitted key)
                shutil.copy2(vault.dek_envelope_path, vault.dek_envelope_path + ".prev")
                vault.generate_and_store_new_dek()  # Mismatched primary + .bak!
                rec_dek_db = SecurePCForensicDB(db_path=plain_db_path, vault=vault, checkpoint_batch_size=5)
                self.assertTrue(rec_dek_db.verify_chain()["valid"])
                self.assertEqual(rec_dek_db.get_summary_counts()["total_events"], 12)
                rec_dek_db.close()

                # Scenario F: Completely corrupted garbage DB file -> quarantined & fresh encrypted DB initialized
                corrupt_db_path = os.path.join(td, "events_corrupt.db")
                with open(corrupt_db_path, "wb") as fh:
                    fh.write(os.urandom(8192))
                fresh_db = SecurePCForensicDB(db_path=corrupt_db_path, vault=vault)
                self.assertTrue(fresh_db.verify_chain()["valid"])
                self.assertTrue(os.path.isdir(os.path.join(td, "quarantine")))
                fresh_db.close()

                # Scenario G: Degraded live IPC server (started with db=None) -> hot-recovered via hardening_heal IPC
                live_holder = {"db": None}

                def _recover_cb():
                    if live_holder["db"] is None:
                        live_holder["db"] = SecurePCForensicDB(db_path=plain_db_path, vault=vault, checkpoint_batch_size=5)
                    return live_holder["db"]

                ipc = SecurePCIPCServer(
                    sock_path=os.path.join(td, "heal_control.sock"),
                    db=None,
                    vault=vault,
                    lists_dir=os.path.join(REPO_ROOT, "lists"),
                    conf_dir=os.path.join(REPO_ROOT, "etc"),
                    db_recover_callback=_recover_cb,
                )
                ipc._remediate_mgr = mgr
                r_heal = ipc._dispatch("hardening_heal", {}, caller_uid=0)
                self.assertTrue(r_heal["ok"], r_heal)
                r_ver = ipc._dispatch("db_verify", {}, caller_uid=1000)
                self.assertTrue(r_ver["ok"] and r_ver["data"]["valid"], r_ver)
                if live_holder["db"] is not None:
                    live_holder["db"].close()

    def test_11_v243_log_efficiency_batch_sqlcipher_and_proactive_rotation(self) -> None:
        from securepc_db import SecurePCForensicDB
        from securepc_pqc_crypto import SecurePCPQCVault

        spec_m = importlib.util.spec_from_file_location("spc_mon_v243", os.path.join(BIN_DIR, "securepc-monitor.py"))
        mon = importlib.util.module_from_spec(spec_m)
        spec_m.loader.exec_module(mon)

        with tempfile.TemporaryDirectory(prefix="spc_test_v243_") as td:
            # 1. Loopback detection & non-blocked loopback suppression + open-socket deduplication
            self.assertTrue(mon.is_loopback_addr("127.0.0.1"))
            self.assertTrue(mon.is_loopback_addr("::1"))
            self.assertFalse(mon.is_loopback_addr("198.51.100.10"))

            while not mon.enrichment_queue.empty():
                mon.enrichment_queue.get_nowait()
            mon.enqueue_connection(
                ts="2026-12-10 21:00:00 EST", status="ALLOWED", proto="TCP",
                src_ip="127.0.0.1", src_port="45000", dst_ip="127.0.0.1", dst_port="8080",
                proc_info={"pid": 999999, "comm": "curl"}, note="state=TCP_SYN_SENT->TCP_ESTABLISHED",
            )
            self.assertTrue(mon.enrichment_queue.empty(), "Loopback non-blocked event must be skipped")

            mon.enqueue_connection(
                ts="2026-12-10 21:00:01 EST", status="OUTBOUND", proto="TCP",
                src_ip="198.51.100.10", src_port="51200", dst_ip="203.0.113.25", dst_port="443",
                proc_info={"pid": 999999, "comm": "python3"}, note="netfilter-outbound",
            )
            mon.enqueue_connection(
                ts="2026-12-10 21:00:01 EST", status="ALLOWED", proto="TCP",
                src_ip="198.51.100.10", src_port="51200", dst_ip="203.0.113.25", dst_port="443",
                proc_info={"pid": 999999, "comm": "python3"}, note="state=TCP_SYN_SENT->TCP_ESTABLISHED",
            )
            self.assertEqual(mon.enrichment_queue.qsize(), 1, "Duplicate OUTBOUND+ALLOWED transition must coalesce")

            # 2. Persistent buffered write_audit_log + proactive size rotation + background gzip
            mon.LOG_DIR_VAR = td
            test_log = os.path.join(td, "connections.log")
            with mon.policy_lock:
                mon.log_policy_cfg.update({"max_size_mb": 1, "max_rotations": 5, "compress": True, "retention_days": 30})
            big_line = "X" * 16384
            for _ in range(70):
                mon.write_audit_log(test_log, big_line)
            mon.close_all_log_handles()
            for _ in range(30):
                if os.path.isfile(test_log + ".1.gz"):
                    break
                time.sleep(0.05)
            self.assertTrue(os.path.isfile(test_log + ".1.gz"), "Rotated log should be gzipped automatically")
            self.assertLess(os.path.getsize(test_log), 1048576)

            # 3. SQLCipher batch insert + prepared statement cache + compact() + PQC chain verification
            vault = SecurePCPQCVault(keys_dir=os.path.join(td, "keys"))
            db = SecurePCForensicDB(db_path=os.path.join(td, "batch.db"), vault=vault, checkpoint_batch_size=10)
            batch_evs = [
                {
                    "direction": "OUTBOUND", "scope": "PUBLIC", "verdict": "ALLOWED",
                    "country_cc": "US", "country_label": "US (United States)", "proto": "TCP",
                    "src_ip": "198.51.100.10", "src_port": 40000 + i, "dst_ip": "203.0.113.40", "dst_port": 443,
                    "domain": f"api{i}.example.com", "pid": 1234, "service": "app.service", "software": "python3",
                }
                for i in range(25)
            ]
            ids = db.insert_events_batch(batch_evs)
            self.assertEqual(len(ids), 25)
            self.assertEqual(ids[-1] - ids[0], 24)
            comp = db.compact()
            self.assertTrue(comp["compacted"])
            ver = db.verify_chain()
            self.assertTrue(ver["valid"], ver)
            self.assertEqual(ver["events_verified"], 25)
            db.close()

    def test_12_v300_world_atlas_city_geoip_transfers_heatmaps_and_browsers(self) -> None:
        import securepc_binary_trust as bt
        import securepc_browser_quic as bq
        import securepc_heatmaps as hm
        import securepc_input_guard as ig
        import securepc_showcase as sc
        import securepc_supply_chain as sup
        import securepc_world_atlas as wa

        # 1. Input guard anti-injection, IPv4-mapped IPv6 / octal IP normalization & anti-lockout
        self.assertEqual(str(ig.normalize_ip_literal("::ffff:192.0.2.9")), "192.0.2.9")
        self.assertEqual(str(ig.normalize_ip_literal("0xC0000201")), "192.0.2.1")
        self.assertTrue(ig.is_private_or_lan_ip("192.168.50.10"))
        self.assertTrue(ig.is_private_or_lan_ip("100.64.10.5"))
        self.assertFalse(ig.is_private_or_lan_ip("203.0.113.44"))
        self.assertEqual(ig.neutralize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        with self.assertRaises(ValueError):
            ig.reject_cli_option_injection("--config=/etc/shadow")
        ok_lock, _, _ = ig.validate_block_target_anti_lockout("0.0.0.0/0")
        self.assertFalse(ok_lock)
        ok_adm, _, _ = ig.validate_block_target_anti_lockout("192.168.50.0/24", active_admin_ips={"192.168.50.20"})
        self.assertFalse(ok_adm)

        # 2. Sub-National World Atlas (241 countries, 4,588 states/prefectures, 1,248 cities, 3.39M city GeoIP ranges)
        lists_dir = os.path.join(REPO_ROOT, "lists")
        atlas = wa.get_world_atlas(lists_dir)
        self.assertEqual(len(atlas.countries), 241)
        self.assertEqual(atlas.admin1_count, 4588)
        self.assertEqual(atlas.city_count, 1248)
        us_det = atlas.to_country_detail_payload("US")
        self.assertGreaterEqual(len(us_det["admin1"]), 50)
        can = sup.verify_geoip_canaries(lists_dir)
        self.assertTrue(can["ok"], can)
        self.assertGreaterEqual(can["ranges"], 3300000)

        # 3. 4-Mode Heatmaps, actor cross-map pivot filter, All-Browsers 6-tier map & deterministic ELF binary trust
        bundle = sc.get_showcase_bundle()
        hmap = hm.compute_forensic_heatmaps(lists_dir=lists_dir, showcase_rows=bundle["tracker_rows"])
        self.assertGreaterEqual(len(hmap["world"]["countries"]), 5)
        self.assertGreaterEqual(len(hmap["world"]["city_pins"]), 5)
        self.assertEqual(len(hmap["calendar"]["hourly"]), 24)
        self.assertEqual(len(hmap["exposure"]["vectors"]), 8)

        hmap_filtered = hm.compute_forensic_heatmaps(lists_dir=lists_dir, actor_filter="firefox", showcase_rows=bundle["tracker_rows"])
        self.assertEqual(len(hmap_filtered["actors"]), 1)
        self.assertEqual(hmap_filtered["actors"][0]["process"], "firefox")

        ub = bq.build_unified_all_browsers_forensic_report(
            lists_dir=lists_dir,
            showcase_profiles=bundle["browser_profiles"],
            showcase_flows=bundle["live_events"],
        )
        self.assertTrue(ub["unified_browsers"])
        self.assertGreaterEqual(len(ub["flow_graph"]["nodes"]), 10)

        btrust = bt.verify_binary_trust_comprehensive(pid=os.getpid())
        self.assertEqual(len(btrust["sha256"]), 64)
        self.assertTrue(btrust["elf"]["is_elf"])

    def test_13_v300_gguf_recon_non_root_llama_tripwire_comms_telemetry_and_reports(self) -> None:
        import struct
        import zipfile
        import securepc_comms_alerts as ca
        import securepc_gguf_recon as gr
        import securepc_llama_sandbox as ls
        import securepc_llm_engine as le
        import securepc_report_gen as rg
        import securepc_showcase as sc
        import securepc_telemetry_db as tdb

        with tempfile.TemporaryDirectory(prefix="spc_v300_") as td:
            vault = SecurePCPQCVault(keys_dir=os.path.join(td, "keys"))
            vault.ensure_initialized()

            # 1. GGUF Recon SSTI + EOF ELF polyglot detection & Lossless CDR disarmament
            bad_gguf = os.path.join(td, "malicious.gguf")
            k_b = b"tokenizer.chat_template"
            v_b = b"{{ ''.__class__.__mro__[1].__subclasses__() }}"
            t_b = b"blk.0.weight"
            buf = bytearray()
            buf += b"GGUF" + struct.pack("<IQQ", 3, 1, 1)
            buf += struct.pack("<Q", len(k_b)) + k_b + struct.pack("<IQ", 8, len(v_b)) + v_b
            buf += struct.pack("<Q", len(t_b)) + t_b + struct.pack("<IQIQ", 1, 4, 0, 0)
            while len(buf) % 32 != 0:
                buf += b"\x00"
            buf += b"\x00" * 16 + b"\x00" * 64 + b"\x7fELF_POLYGLOT_STAGE"
            with open(bad_gguf, "wb") as wf:
                wf.write(buf)

            scan_bad = gr.scan_gguf_file(bad_gguf)
            self.assertFalse(scan_bad["safe_to_load"])
            self.assertEqual(scan_bad["verdict"], "REJECT_MALICIOUS")

            # Sandbox MUST refuse to spawn on a malicious GGUF before touching llama-server
            sb_mgr = ls.EmbeddedLlamaSandboxManager(base_dir=td)
            refused = sb_mgr.start_model(bad_gguf)
            self.assertFalse(refused["ok"])

            # Verify strictly non-root UID resolution & explicit refusal of UID 0 preexec
            sb_uid, sb_gid, _ = ls.resolve_unprivileged_sandbox_identity()
            self.assertNotEqual(sb_uid, 0, "llama.cpp sandbox UID must NEVER be root (0)")
            with self.assertRaises(RuntimeError):
                ls.build_non_root_preexec(0, 0)

            cdr = gr.reconstruct_clean_gguf(bad_gguf)
            self.assertTrue(cdr["ok"])
            self.assertEqual(cdr["scan"]["verdict"], "CLEAN")

            # 2. LLM Safety Gate hard denial of file deletion, shell exec, and service start
            for forbidden in ("DELETE_FILE", "RM", "EXEC_SHELL", "START_SERVICE", "SPAWN_PROCESS"):
                ok_g, _, _ = le.LlmActionSafetyGate.validate_recommendation({"verb": forbidden, "target": "/etc/passwd"})
                self.assertFalse(ok_g, f"Safety Gate must deny {forbidden}")
            # LAN IP must be exempted by Safety Gate auto-block
            ok_lan_g, _, _ = le.LlmActionSafetyGate.validate_recommendation({"verb": "BLOCK_IP", "target": "192.168.50.20"})
            self.assertFalse(ok_lan_g)
            ok_dom_g, _, act_dom = le.LlmActionSafetyGate.validate_recommendation({"verb": "BLOCK_DOMAIN", "target": "mal-ads.bad.example"})
            self.assertTrue(ok_dom_g and act_dom["verb"] == "BLOCK_DOMAIN")

            # 3. Public-Port Tripwire (20,21,22,23,3389,666): LAN exempted vs Public blocked + Non-Wiping Sealed Comms
            for p_tw in (20, 21, 22, 23, 3389, 666):
                lan_tw = ca.evaluate_public_port_tripwire("OUTBOUND", "192.168.50.25", p_tw)
                self.assertFalse(lan_tw["block"])
                self.assertEqual(lan_tw["action"], "LOG_ONLY_LAN")
                pub_tw = ca.evaluate_public_port_tripwire("OUTBOUND", "198.51.100.77", p_tw, "exfil.bad.example")
                self.assertTrue(pub_tw["block"] and pub_tw["triggered"])

            comms = ca.SecurePCCommsAndDiscordEngine(os.path.join(td, "comms"), vault)
            r_s1 = comms.save_settings({
                "smtp_sender": "soc@corp.example",
                "smtp_app_token": "abcd efgh ijkl mnop",
                "discord_channel_id": "123456789012345678",
                "discord_bot_token": "DISCORD_TEST_SECRET",
            })
            self.assertTrue(r_s1["ok"])
            # Reject bot token pasted into Channel ID
            r_bad_cid = comms.save_settings({"discord_enabled": True, "discord_channel_id": "MTU4MT.bad.token"})
            self.assertFalse(r_bad_cid["ok"])
            # Partial save with masked placeholder must NEVER wipe sealed tokens!
            comms.save_settings({"discord_enabled": False, "smtp_app_token": "••••••••", "discord_bot_token": ""})
            self.assertTrue(comms.has_secret("smtp_app_token"))
            self.assertTrue(comms.has_secret("discord_bot_token"))

            # 4. Holistic AES-256-GCM + mlock() + Dual-PQC Linux Telemetry DB & Tamper Detection + OpenXML .docx Report
            tel = tdb.HolisticLinuxTelemetryDB(os.path.join(td, "tel"), vault)
            tel.seal_records([
                {"channel": "PRIV_AUTH", "source": "auth.log", "message": "sudo: analyst : COMMAND=/usr/local/bin/securepc status"},
                {"channel": "FIREWALL", "source": "nftables", "message": "[SECUREPC-BLK:TRIPWIRE] DST=198.51.100.77 DPT=22"},
            ])
            ver_ok = tel.verify_integrity()
            self.assertTrue(ver_ok["valid"] and ver_ok["records_verified"] == 2)
            tel.close()

            rep = rg.write_forensic_report_bundle(
                os.path.join(td, "reports"),
                {"title": "SecurePC v3.0.1 Test Report", "kpis": {"PQC": "CNSA-2.0"}, "top_flows": sc.get_showcase_bundle()["tracker_rows"][:3]},
            )
            self.assertTrue(rep["ok"] and zipfile.is_zipfile(rep["docx_path"]))

    def test_14_v301_devils_advocate_lpe_ssrf_lockdown_and_sandbox_audit(self) -> None:
        import struct
        import securepc_comms_alerts as ca
        import securepc_gguf_recon as gr
        import securepc_llm_engine as le
        from securepc_ipc import SecurePCIPCServer

        with tempfile.TemporaryDirectory(prefix="spc_da_") as td:
            vault = SecurePCPQCVault(keys_dir=os.path.join(td, "keys"))
            vault.ensure_initialized()
            db = SecurePCForensicDB(os.path.join(td, "events.db"), vault=vault)
            conf_dir = os.path.join(td, "etc")
            os.makedirs(conf_dir, mode=0o755, exist_ok=True)
            ipc = SecurePCIPCServer(
                sock_path=os.path.join(td, "control.sock"),
                db=db,
                vault=vault,
                lists_dir=os.path.join(REPO_ROOT, "lists"),
                conf_dir=conf_dir,
                unread_log_path=os.path.join(td, "unread.log"),
                unread_non_us_path=os.path.join(td, "unread-non-us.log"),
                state_root_dir=os.path.join(td, "state"),
                showcase_mode=False,
            )

            # 1. CRITICAL LPE Guard: Non-root caller_uid (e.g. 1000) MUST be denied on all mutating v3 IPC ops,
            # while read-only ops remain permitted for securepc group members!
            for mut_op in (
                "llm_settings_save", "llm_set_mode", "llm_decision_override",
                "gguf_cdr", "llama_install", "llama_start", "llama_stop",
                "comms_save", "comms_test_email", "comms_test_sms", "comms_test_discord",
                "telemetry_ingest", "report_export", "emergency_lockdown",
            ):
                denied = ipc._dispatch_v3_ops(mut_op, {"dst_path": "/etc/cron.d/evil"}, caller_uid=1000)
                self.assertFalse(denied["ok"], f"Non-root caller must be denied {mut_op}")
                self.assertIn("Root privilege required", denied["error"])

            ro_ok = ipc._dispatch_v3_ops("llm_workspace", {}, caller_uid=1000)
            self.assertTrue(ro_ok["ok"])

            # 2. GGUF CDR arbitrary path & symlink overwrite block even under root (caller_uid=0)
            src_gguf = os.path.join(td, "model.gguf")
            k_b = b"general.name"
            v_b = b"demo"
            t_b = b"blk.0.weight"
            buf = bytearray(b"GGUF" + struct.pack("<IQQ", 3, 1, 1))
            buf += struct.pack("<Q", len(k_b)) + k_b + struct.pack("<IQ", 8, len(v_b)) + v_b
            buf += struct.pack("<Q", len(t_b)) + t_b + struct.pack("<IQIQ", 1, 4, 0, 0)
            while len(buf) % 32 != 0:
                buf += b"\x00"
            buf += b"\x00" * 32
            with open(src_gguf, "wb") as wf:
                wf.write(buf)

            evil_cdr = gr.reconstruct_clean_gguf(src_gguf, "/etc/cron.d/pwn.clean.gguf")
            self.assertFalse(evil_cdr["ok"])
            other_dir = os.path.join(td, "other")
            os.makedirs(other_dir, exist_ok=True)
            cross_cdr = gr.reconstruct_clean_gguf(src_gguf, os.path.join(other_dir, "out.clean.gguf"))
            self.assertFalse(cross_cdr["ok"])

            # Report export into /etc or hidden /.ssh directory must be denied even for caller_uid=0
            bad_rep = ipc._dispatch_v3_ops("report_export", {"out_dir": "/etc/securepc_bad"}, caller_uid=0)
            self.assertFalse(bad_rep["ok"])
            bad_dot = ipc._dispatch_v3_ops("report_export", {"out_dir": os.path.join(td, ".ssh")}, caller_uid=0)
            self.assertFalse(bad_dot["ok"])

            # 3. Local LLM URL file:// and Cloud Metadata (169.254.169.254) SSRF guard
            llm_eng = le.SecurePCLlmDefenseEngine(os.path.join(td, "llm_ssrf"), vault)
            llm_eng.save_settings({"activate_llm": True, "connection_type": "LOCAL_URL", "local_url": "file:///etc/passwd"})
            ok_file, err_file = llm_eng.query_llm_chat("sys", "usr")
            self.assertFalse(ok_file)
            self.assertIn("Disallowed URL scheme", err_file)

            llm_eng.save_settings({"local_url": "http://169.254.169.254/latest/meta-data"})
            ok_imds, err_imds = llm_eng.query_llm_chat("sys", "usr")
            self.assertFalse(ok_imds)
            self.assertIn("Blocked link-local / cloud metadata", err_imds)

            # 4. Fail-closed Discord Private Channel User ID ACL
            comms = ca.SecurePCCommsAndDiscordEngine(os.path.join(td, "comms_acl"), vault)
            fail_open_try = comms.save_settings({
                "discord_enabled": True,
                "discord_channel_id": "123456789012345678",
                "allowed_discord_user_ids": "",
            })
            self.assertFalse(fail_open_try["ok"], "Discord bridge must refuse enabling with empty allowed_discord_user_ids")

            # 5. Live LLM containment executor wired & Safety-Gate enforced
            res_lan_blk = ipc._execute_llm_containment("BLOCK_IP", "192.168.1.1", "Never block LAN gateway")
            self.assertFalse(res_lan_blk["ok"])
            res_sshd = ipc._execute_llm_containment("STOP_SERVICE", "sshd.service", "Never stop SSH")
            self.assertFalse(res_sshd["ok"])
            res_pub_dom = ipc._execute_llm_containment("BLOCK_DOMAIN", "c2-beacon.bad.example", "Confirmed C2")
            self.assertTrue(res_pub_dom["ok"])
            with open(os.path.join(conf_dir, "blocklist-domains.txt"), encoding="utf-8") as bf:
                self.assertIn("c2-beacon.bad.example", bf.read())

            # 6. Firewall compiler ordering: blk_tripwire precedes blk_pub_ssh so TCP/22 public hits fire tripwire alerts
            import importlib.util
            fw_spec = importlib.util.spec_from_file_location("bfr", os.path.join(REPO_ROOT, "bin", "build-firewall-ruleset.py"))
            bfr = importlib.util.module_from_spec(fw_spec)
            fw_spec.loader.exec_module(bfr)
            sample_sets = {k: ["198.51.100.0/24"] for k in ("lan_v4", "doh_v4", "custom_allow_v4", "custom_blk_v4", "beijing_v4", "aliyuncs_v4", "cn_v4", "ru_v4", "ir_v4", "me_v4", "extra_geo_v4")}
            sample_sets.update({k: ["2001:db8::/32"] for k in ("lan_v6", "doh_v6", "custom_allow_v6", "custom_blk_v6", "cn_v6", "ru_v6", "ir_v6", "me_v6", "extra_geo_v6")})
            nft_txt = bfr.generate_nftables({"ENABLE_IPV6": "1", "BLOCK_PUBLIC_SSH": "1", "ENABLE_PUBLIC_PORT_TRIPWIRE": "1"}, sample_sets, [])
            self.assertLess(nft_txt.index("jump blk_tripwire"), nft_txt.index("jump blk_pub_ssh"))
            db.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
