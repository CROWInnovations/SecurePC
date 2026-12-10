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
            self.assertTrue(st["pqc_native"])
            self.assertIn("ML-KEM-1024", st["kem_algorithm"])
            self.assertEqual(st["sig_algorithm"], "ML-DSA-87")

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
                    "src_ip": "192.168.0.195",
                    "src_port": 45000 + i,
                    "dst_ip": "192.168.0.27" if i % 2 == 0 else f"140.82.113.{i+1}",
                    "dst_port": 22 if i == 3 else 443,
                    "domain": "wopr.lan" if i % 2 == 0 else "github.com",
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
                "src_ip": "192.168.0.195", "src_port": 51000, "dst_ip": "192.168.0.27", "dst_port": 22,
                "domain": "wopr.lan", "pid": os.getpid(), "service": "ssh", "software": "ssh", "binary": "/usr/bin/ssh",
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

                # 4. Valid authenticated API endpoints -> 200
                hdrs = {"X-SecurePC-Token": token}
                for path in ("/", "/styles.css", "/app.js", "/api/v1/status", "/api/v1/live", "/api/v1/lan", "/api/v1/events", "/api/v1/countries", "/api/v1/db_verify", "/api/v1/privesc", "/api/v1/privesc?signed=1", "/api/v1/hardening", "/api/v1/hardening?signed=1", "/api/v1/twin", f"/api/v1/forensics?pid={os.getpid()}"):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    c.request("GET", path, headers=hdrs)
                    resp = c.getresponse()
                    body = resp.read()
                    self.assertEqual(resp.status, 200, f"{path} failed: {body[:200]}")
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
            self.assertTrue(st["cnsa_2_0_compliant"])
            self.assertIn("ML-KEM-1024", st["kem_algorithm"])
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
            for bad_ip, bad_port in (("127.0.0.1", "443"), ("192.168.0.1", "443"), ("169.254.169.254", "443"), ("1.1.1.1", "22")):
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
