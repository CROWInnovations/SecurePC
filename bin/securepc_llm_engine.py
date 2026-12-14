#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Optional Multi-Agent Defensive Forensics LLM Director & Safety Gate
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Architecture (1:1 Parity with WinSecurePC v2.0.5):
  - Optional activation (`activate_llm=False` by default — hides top-banner `Start | Stop | Auto`
    and `LLM` navigation tab until explicitly toggled ON in Settings).
  - 5 Coordinated Agents:
      1. `director`   — Forensics Director (correlates all 4 sub-agents + issues triage briefing)
      2. `sub_web`    — Web & External Traffic Analyst
      3. `sub_proc`   — Services & Processes Analyst
      4. `sub_binary` — Binary Hash, Package Manifest & ELF Signature Verifier
      5. `sub_lan`    — Local IP, Port & Container Listener Analyst
  - Hard Deterministic Containment Boundary (`LlmActionSafetyGate` & `LlmOutboundEgressGuard`):
      * ONLY 5 containment verbs exist: `BLOCK_IP`, `BLOCK_DOMAIN`, `STOP_SERVICE`, `KILL_PID`,
        `VT_HASH_CHECK` (plus advisory `FLAG_SUSPICIOUS`).
      * NEVER deletes files/folders, NEVER installs software, NEVER runs shell commands, NEVER
        starts a service or process, and NEVER connects outbound except to the configured LLM
        endpoint or VirusTotal (`www.virustotal.com`) for SHA-256 verification.
  - Operator Override Ledger (`Allow`, `Block`, `Ignore` / `Unignore`, and `Map ↗` Discovery Map).
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional

from securepc_binary_trust import verify_binary_trust_comprehensive
from securepc_input_guard import (
    is_private_or_lan_ip,
    sanitize_text,
    validate_block_target_anti_lockout,
    validate_safe_domain,
)

ALLOWED_CONTAINMENT_VERBS = {
    "BLOCK_IP",
    "BLOCK_DOMAIN",
    "STOP_SERVICE",
    "KILL_PID",
    "VT_HASH_CHECK",
    "FLAG_SUSPICIOUS",
}

FORBIDDEN_VERBS = {
    "DELETE_FILE",
    "REMOVE_DIR",
    "RM",
    "UNLINK",
    "INSTALL_PACKAGE",
    "EXEC_SHELL",
    "START_SERVICE",
    "SPAWN_PROCESS",
    "OPEN_URL",
}

CLOUD_PROVIDER_ENDPOINTS: dict[str, str] = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "anthropic": "https://api.anthropic.com/v1/messages",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
    "grok": "https://api.x.ai/v1/chat/completions",
    "mistral": "https://api.mistral.ai/v1/chat/completions",
    "groq": "https://api.groq.com/openai/v1/chat/completions",
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
}

PROTECTED_LINUX_SERVICES = {
    "systemd", "systemd-journald.service", "systemd-logind.service", "systemd-udevd.service",
    "systemd-networkd.service", "systemd-resolved.service",
    "dbus.service", "dbus-broker.service", "polkit.service",
    "NetworkManager.service", "networking.service",
    "ssh.service", "sshd.service", "xrdp.service", "xrdp-sesman.service",
    "tailscaled.service", "nftables.service", "ufw.service", "firewalld.service",
    "rsyslog.service", "docker.service", "containerd.service",
    "gdm.service", "lightdm.service", "sddm.service",
    "securepc.service", "securepc-monitor.service", "securepc-access-engine.service", "securepc-firewall.service",
}

_PROTECTED_PROC_PREFIXES = (
    "systemd", "dbus", "polkitd", "networkmanager", "wpa_supplicant", "udevd",
    "sshd", "xrdp", "tailscaled", "wireguard", "nft", "rsyslogd",
    "lightdm", "gdm", "sddm", "xorg", "xwayland", "init", "securepc",
)


def _is_protected_live_pid(pid: int) -> bool:
    if pid <= 2 or pid == os.getpid():
        return True
    if not os.path.isdir(f"/proc/{pid}"):
        return False
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read(1024)
        if not raw or not raw.strip(b"\x00"):
            return True  # Never signal kernel threads
        cmd = raw.decode("utf-8", errors="replace").lower()
        argv0 = os.path.basename(cmd.split("\x00")[0])
        if any(argv0.startswith(p) for p in _PROTECTED_PROC_PREFIXES):
            return True
        if any(s in cmd for s in ("securepc-monitor.py", "securepc-console.py", "securepc-tray.py", "securepc-access-engine.py")):
            return True
    except Exception:
        return True
    return False


class LlmActionSafetyGate:
    """Deterministic firewall between LLM JSON recommendations and Linux OS mutations."""

    @staticmethod
    def validate_recommendation(action: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        verb = sanitize_text(action.get("verb") or "", max_len=40).upper()
        target = sanitize_text(action.get("target") or "", max_len=256)
        reason = sanitize_text(action.get("reason") or "Flagged by Defensive LLM sweep", max_len=400)

        if verb in FORBIDDEN_VERBS or verb not in ALLOWED_CONTAINMENT_VERBS:
            return False, f"Safety Gate blocked disallowed LLM verb '{verb}'.", {}

        if verb in ("BLOCK_IP", "BLOCK_DOMAIN"):
            ok_b, kind_or_err, canon = validate_block_target_anti_lockout(target)
            if not ok_b:
                return False, f"Safety Gate rejected block target '{target}': {kind_or_err}", {}
            if verb == "BLOCK_IP" and is_private_or_lan_ip(canon.split("/")[0]):
                return False, f"Safety Gate exempted private LAN address {canon} from auto-block.", {}
            actual_verb = "BLOCK_DOMAIN" if kind_or_err == "DOMAIN" else "BLOCK_IP"
            return True, "", {"verb": actual_verb, "target": canon, "reason": reason}

        if verb == "STOP_SERVICE":
            if not target or target.startswith("-"):
                return False, "Safety Gate rejected leading-dash or empty service unit.", {}
            unit = target if target.endswith(".service") else f"{target}.service"
            if unit in PROTECTED_LINUX_SERVICES or unit.startswith(("systemd-", "securepc", "xrdp", "dbus", "ssh", "wg-quick@")):
                return False, f"Safety Gate protected critical OS daemon '{unit}'.", {}
            return True, "", {"verb": "STOP_SERVICE", "target": unit, "reason": reason}

        if verb == "KILL_PID":
            if not target.isdigit() or _is_protected_live_pid(int(target)):
                return False, f"Safety Gate protected system/daemon PID '{target}'.", {}
            return True, "", {"verb": "KILL_PID", "target": str(int(target)), "reason": reason}

        if verb == "VT_HASH_CHECK":
            h = target.lower()
            if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
                return False, "Invalid SHA-256 digest for VirusTotal lookup.", {}
            return True, "", {"verb": "VT_HASH_CHECK", "target": h, "reason": reason}

        return True, "", {"verb": "FLAG_SUSPICIOUS", "target": target or "system", "reason": reason}


class SecurePCLlmDefenseEngine:
    """Coordinates the Forensics Director + 4 Sub-Agents, Auto-Sweep loop, and Decision Ledger."""

    def __init__(
        self,
        state_dir: str,
        vault: Any = None,
        app_logger: Optional[Callable[[bool, str, str], None]] = None,
        containment_executor: Optional[Callable[[str, str, str], dict[str, Any]]] = None,
    ):
        self.state_dir = state_dir
        self.vault = vault
        self._log = app_logger or (lambda ok, tag, msg: None)
        self._exec_cb = containment_executor
        self._lock = threading.RLock()

        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        self.config_path = os.path.join(self.state_dir, "llm-settings.json")
        self.ledger_path = os.path.join(self.state_dir, "llm-decisions.json")
        self.key_env_path = os.path.join(self.state_dir, "llm-cloud-key.pqc.json")

        self.config: dict[str, Any] = self._load_config()
        self.decisions: list[dict[str, Any]] = self._load_ledger()
        self.mode: str = "STOPPED"  # STOPPED | RUNNING | AUTO
        self.last_sweep_ts: float = 0.0
        self.last_error: str = ""
        self.director_briefing: str = "LLM Defensive Engine idle. Toggle 'Activate LLM' in Settings and click Start or Auto."
        self.binary_verifications: list[dict[str, Any]] = []
        self.discovery_map: dict[str, Any] = {"nodes": [], "edges": [], "title": "No Discovery Map generated yet"}
        self.agents: dict[str, dict[str, Any]] = {
            "director": {"name": "Forensics Director", "status": "IDLE", "summary": "Awaiting sweep"},
            "sub_web": {"name": "Web & External Traffic", "status": "IDLE", "summary": "Monitors SNI, HTTP, DNS & GeoIP"},
            "sub_proc": {"name": "Services & Processes", "status": "IDLE", "summary": "Audits PIDs, PPIDs & systemd units"},
            "sub_binary": {"name": "Binary Hash & Signatures", "status": "IDLE", "summary": "Verifies dpkg/rpm digests, ELF & .so"},
            "sub_lan": {"name": "Local IP & Port Traffic", "status": "IDLE", "summary": "Inspects LAN peers, Docker & listeners"},
        }
        self._stop_evt = threading.Event()
        self._auto_thread: Optional[threading.Thread] = None

    def _load_config(self) -> dict[str, Any]:
        defaults = {
            "activate_llm": False,
            "connection_type": "LOCAL_URL",  # LOCAL_URL | EMBEDDED_GGUF | CLOUD_API
            "local_url": "http://127.0.0.1:11434",
            "local_model": "llama3.2:3b",
            "gguf_path": "",
            "gguf_port": 11435,
            "gguf_gpu_layers": 99,
            "gguf_ctx_size": 4096,
            "cloud_provider": "openai",
            "cloud_model": "gpt-4o-mini",
            "auto_interval_minutes": 5,
            "auto_contain_high_confidence": True,
            "auto_vt_check": False,
            "saved_mode": "STOPPED",
        }
        if os.path.isfile(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    defaults.update({k: v for k, v in loaded.items() if k in defaults})
            except Exception:
                pass
        return defaults

    def _load_ledger(self) -> list[dict[str, Any]]:
        if os.path.isfile(self.ledger_path):
            try:
                with open(self.ledger_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    return data[:300]
            except Exception:
                pass
        return []

    def _save_ledger_unlocked(self) -> None:
        tmp = self.ledger_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.decisions[:300], f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.ledger_path)

    def has_sealed_cloud_key(self) -> bool:
        return os.path.isfile(self.key_env_path)

    def save_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            for k in (
                "activate_llm", "connection_type", "local_url", "local_model",
                "gguf_path", "gguf_port", "gguf_gpu_layers", "gguf_ctx_size",
                "cloud_provider", "cloud_model", "auto_interval_minutes",
                "auto_contain_high_confidence", "auto_vt_check",
            ):
                if k in payload:
                    val = payload[k]
                    if isinstance(self.config[k], bool):
                        self.config[k] = bool(val)
                    elif isinstance(self.config[k], int):
                        try:
                            self.config[k] = int(val)
                        except Exception:
                            pass
                    else:
                        self.config[k] = sanitize_text(val, max_len=512)

            self.config["auto_interval_minutes"] = max(1, min(120, int(self.config["auto_interval_minutes"])))

            raw_key = str(payload.get("cloud_api_key") or "").strip()
            if raw_key and not set(raw_key) <= {"•", "*"}:
                if self.vault is not None:
                    env = self.vault.wrap_secret(raw_key.encode("utf-8"), purpose="llm-cloud-api-key")
                    tmp_k = self.key_env_path + ".tmp"
                    with open(tmp_k, "w", encoding="utf-8") as kf:
                        json.dump(env, kf, indent=2)
                    os.chmod(tmp_k, 0o600)
                    os.replace(tmp_k, self.key_env_path)

            tmp = self.config_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.config, f, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.config_path)

            if not self.config["activate_llm"]:
                self.set_mode("STOPPED")

        self._log(True, "llm:settings", f"Saved LLM configuration (active={self.config['activate_llm']}, conn={self.config['connection_type']})")
        return {"ok": True, "settings": self.get_public_settings()}

    def _get_cloud_key(self) -> str:
        if not os.path.isfile(self.key_env_path) or self.vault is None:
            return ""
        try:
            with open(self.key_env_path, "r", encoding="utf-8") as f:
                env = json.load(f)
            return self.vault.unwrap_secret(env, expected_purpose="llm-cloud-api-key").decode("utf-8", errors="replace")
        except Exception:
            return ""

    def get_public_settings(self) -> dict[str, Any]:
        with self._lock:
            out = dict(self.config)
            out["cloud_key_sealed"] = self.has_sealed_cloud_key()
            out["mode"] = self.mode
            out["last_error"] = self.last_error
            out["last_sweep_ts"] = self.last_sweep_ts
            return out

    def query_llm_chat(self, system_prompt: str, user_prompt: str, timeout: float = 18.0) -> tuple[bool, str]:
        """Send bounded defensive prompt to Local URL, Embedded Non-Root GGUF, or Cloud API with verbose error logging."""
        cfg = self.get_public_settings()
        conn_type = cfg["connection_type"]

        if conn_type == "EMBEDDED_GGUF":
            base_url = f"http://127.0.0.1:{cfg['gguf_port']}"
            url = f"{base_url}/v1/chat/completions"
            headers = {"Content-Type": "application/json"}
            body = {
                "model": "local-gguf",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.1,
                "max_tokens": 900,
            }
        elif conn_type == "CLOUD_API":
            prov = cfg["cloud_provider"].lower()
            api_key = self._get_cloud_key()
            if not api_key:
                msg = f"Cloud LLM ({prov}) selected, but no sealed API key is configured."
                self._log(False, "llm:connect", msg)
                return False, msg
            url = CLOUD_PROVIDER_ENDPOINTS.get(prov, CLOUD_PROVIDER_ENDPOINTS["openai"])
            if prov == "anthropic":
                headers = {
                    "Content-Type": "application/json",
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                }
                body = {
                    "model": cfg["cloud_model"] or "claude-3-5-haiku-latest",
                    "max_tokens": 900,
                    "system": system_prompt,
                    "messages": [{"role": "user", "content": user_prompt}],
                }
            else:
                headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
                body = {
                    "model": cfg["cloud_model"] or "gpt-4o-mini",
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": 0.1,
                    "max_tokens": 900,
                }
        else:
            from securepc_input_guard import normalize_ip_literal
            raw_base = (cfg["local_url"] or "http://127.0.0.1:11434").strip().rstrip("/")
            if "://" in raw_base and not raw_base.lower().startswith(("http://", "https://")):
                msg = f"Disallowed URL scheme in Local LLM URL '{raw_base}' (only http:// or https:// allowed)."
                self._log(False, "llm:connect", msg)
                return False, msg
            if not raw_base.lower().startswith(("http://", "https://")):
                raw_base = "http://" + raw_base
            parsed = urllib.parse.urlparse(raw_base)
            host_low = (parsed.hostname or "").strip().lower()
            try:
                eff_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except ValueError:
                eff_port = 0
            if not host_low or parsed.scheme not in ("http", "https") or not (1 <= eff_port <= 65535):
                msg = f"Invalid Local LLM URL '{raw_base}' (expected http://host:port)."
                self._log(False, "llm:connect", msg)
                return False, msg
            # Block cloud metadata hostnames & alternate hex/decimal/octal/IPv4-mapped IPv6 encodings
            if host_low in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "metadata.google.internal", "fd00:ec2::254") or host_low.startswith("169.254."):
                msg = f"Blocked link-local / cloud metadata endpoint '{host_low}' in Local LLM URL."
                self._log(False, "llm:connect", msg)
                return False, msg
            norm_lit = normalize_ip_literal(host_low)
            cand_ips = [norm_lit] if norm_lit is not None else []
            if not cand_ips:
                try:
                    for _fam, _, _, _, saddr in socket.getaddrinfo(host_low, eff_port, type=socket.SOCK_STREAM):
                        ip_r = normalize_ip_literal(saddr[0])
                        if ip_r is not None and ip_r not in cand_ips:
                            cand_ips.append(ip_r)
                except Exception as dns_exc:
                    msg = f"Unable to resolve Local LLM host '{host_low}': {dns_exc}"
                    self._log(False, "llm:connect", msg)
                    return False, msg
            if not cand_ips:
                msg = f"Local LLM host '{host_low}' resolved to zero addresses."
                self._log(False, "llm:connect", msg)
                return False, msg
            for ip_chk in cand_ips:
                ip_str = str(ip_chk)
                if (
                    ip_chk.is_link_local
                    or ip_str.startswith("169.254.")
                    or ip_str in ("100.100.100.200", "fd00:ec2::254")
                    or ip_chk.is_multicast
                    or ip_chk.is_unspecified
                ):
                    msg = f"Blocked link-local / cloud metadata / unsafe address '{ip_str}' in Local LLM URL."
                    self._log(False, "llm:connect", msg)
                    return False, msg
                if not (ip_chk.is_loopback or is_private_or_lan_ip(ip_str)):
                    msg = f"Local LLM URL must target loopback or private LAN/VPN (got public IP '{ip_str}'; use Cloud LLM API for external providers)."
                    self._log(False, "llm:connect", msg)
                    return False, msg
            # Prevent SSRF against SecurePC's own console or sensitive system/daemon ports
            forbidden_local_ports = {21, 22, 23, 25, 53, 111, 139, 445, 631, 2375, 2376, 3306, 3389, 5432, 6379, 18443}
            if eff_port in forbidden_local_ports:
                msg = f"Blocked disallowed service port {eff_port} in Local LLM URL."
                self._log(False, "llm:connect", msg)
                return False, msg
            pinned_ip = str(cand_ips[0])
            ip_host_fmt = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
            path_q = parsed.path.rstrip("/") if parsed.path else ""
            if path_q not in ("/v1/chat/completions", "/api/chat"):
                path_q = f"{path_q}/v1/chat/completions"
            if parsed.scheme == "http":
                url = f"http://{ip_host_fmt}:{eff_port}{path_q}"
                headers = {"Content-Type": "application/json", "Host": f"{host_low}:{eff_port}"}
            else:
                url = f"https://{host_low}:{eff_port}{path_q}"
                headers = {"Content-Type": "application/json"}
            body = {
                "model": cfg["local_model"] or "llama3.2:3b",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.1,
                "max_tokens": 900,
                "stream": False,
            }

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                raise urllib.error.HTTPError(req.full_url, code, "HTTP redirects disabled for LLM endpoint security", hdrs, fp)

        ctx = ssl.create_default_context() if url.startswith("https://") else None
        https_handler = urllib.request.HTTPSHandler(context=ctx) if ctx else urllib.request.HTTPHandler()
        opener = urllib.request.build_opener(https_handler, _NoRedirectHandler())
        try:
            req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
            with opener.open(req, timeout=timeout) as resp:
                raw_resp = resp.read(524288).decode("utf-8", errors="replace")
            doc = json.loads(raw_resp)
            if "choices" in doc and doc["choices"]:
                txt = ((doc["choices"][0].get("message") or {}).get("content") or "").strip()
                return True, txt
            if "content" in doc and isinstance(doc["content"], list) and doc["content"]:
                return True, str(doc["content"][0].get("text") or "").strip()
            if "message" in doc and isinstance(doc["message"], dict):
                return True, str(doc["message"].get("content") or "").strip()
            return True, raw_resp[:1200]
        except urllib.error.HTTPError as he:
            err_body = ""
            try:
                err_body = he.read(512).decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            # Fallback to Ollama native /api/chat if /v1/chat/completions returned 404 on port 11434
            if conn_type == "LOCAL_URL" and he.code == 404 and url.endswith("/v1/chat/completions"):
                alt_url = url[: -len("/v1/chat/completions")] + "/api/chat"
                try:
                    alt_req = urllib.request.Request(
                        alt_url,
                        data=json.dumps({
                            "model": cfg["local_model"] or "llama3.2:3b",
                            "messages": body["messages"],
                            "stream": False,
                        }).encode("utf-8"),
                        headers=headers,
                        method="POST",
                    )
                    with opener.open(alt_req, timeout=timeout) as r2:
                        d2 = json.loads(r2.read(524288).decode("utf-8", errors="replace"))
                    return True, str((d2.get("message") or {}).get("content") or "").strip()
                except Exception as exc2:
                    msg2 = f"Local LLM HTTP 404 on /v1/chat/completions and fallback {alt_url} failed: {exc2}"
                    self._log(False, "llm:connect", msg2)
                    return False, msg2
            msg = f"LLM endpoint {url} returned HTTP {he.code} ({he.reason}): {err_body or 'No response body'}"
            self._log(False, "llm:connect", msg)
            return False, msg
        except urllib.error.URLError as ue:
            msg = f"LLM connection error to {url}: {ue.reason} (verify tunnel/daemon is listening and reachable)"
            self._log(False, "llm:connect", msg)
            return False, msg
        except Exception as exc:
            msg = f"LLM request failure ({url}): {type(exc).__name__}: {exc}"
            self._log(False, "llm:connect", msg)
            return False, msg

    def run_defensive_sweep(
        self,
        telemetry_snapshot: dict[str, Any],
        target_focus: str = "",
        question: str = "",
    ) -> dict[str, Any]:
        """Run deterministic binary/package checks + 4 Sub-Agent analyses + Forensics Director synthesis."""
        now = time.time()
        ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))

        # 1. Deterministic OS Binary & Package Integrity Sweep (works even if LLM server is offline)
        live_evs = telemetry_snapshot.get("live_events") or []
        lan_evs = telemetry_snapshot.get("lan_events") or []
        listeners = telemetry_snapshot.get("listeners") or []

        checked_pids: set[int] = set()
        bin_checks: list[dict[str, Any]] = []
        for ev in (live_evs + lan_evs)[:24]:
            pid = int(ev.get("pid") or 0)
            bpath = str(ev.get("binary") or "")
            if pid > 0 and pid not in checked_pids and len(bin_checks) < 10:
                checked_pids.add(pid)
                bin_checks.append(verify_binary_trust_comprehensive(pid=pid, binary_path=bpath))

        non_fvey = [e for e in live_evs if e.get("verdict") in ("BLOCKED", "FLAGGED")]
        tampered_bins = [b for b in bin_checks if b["trust_tone"] == "crimson"]

        with self._lock:
            self.agents["sub_web"] = {
                "name": "Web & External Traffic",
                "status": "ALERT" if non_fvey else "ACTIVE",
                "summary": f"Inspected {len(live_evs)} external flow(s); {len(non_fvey)} blocked/flagged endpoint(s).",
            }
            self.agents["sub_proc"] = {
                "name": "Services & Processes",
                "status": "ACTIVE",
                "summary": f"Audited {len(checked_pids)} active network-speaking PID(s) & systemd units.",
            }
            self.agents["sub_binary"] = {
                "name": "Binary Hash & Signatures",
                "status": "ALERT" if tampered_bins else "VERIFIED",
                "summary": f"Verified {len(bin_checks)} ELF binary manifest(s); {len(tampered_bins)} integrity alert(s).",
            }
            self.agents["sub_lan"] = {
                "name": "Local IP & Port Traffic",
                "status": "ACTIVE",
                "summary": f"Tracked {len(lan_evs)} LAN flow(s) and {len(listeners)} local listening socket(s).",
            }
            self.binary_verifications = bin_checks

        sys_prompt = (
            "You are SecurePC's Defensive Blue-Team Forensics Director on Linux. "
            "Analyze the telemetry JSON from your 4 sub-agents. Return concise JSON with keys "
            "\"briefing\" (2-4 plain-English sentences) and \"recommendations\" (list of objects with "
            "\"verb\" in [BLOCK_IP, BLOCK_DOMAIN, STOP_SERVICE, KILL_PID, VT_HASH_CHECK, FLAG_SUSPICIOUS], "
            "\"target\", \"severity\" in [CRITICAL, HIGH, MEDIUM, LOW], and \"reason\"). "
            "Never suggest deleting files, starting processes, or outbound connections."
        )
        compact_ctx = {
            "target_focus": target_focus,
            "operator_question": question,
            "external_flows": [
                {
                    "proc": e.get("software"),
                    "pid": e.get("pid"),
                    "dst": f"{e.get('dst_ip')}:{e.get('dst_port')}",
                    "domain": e.get("domain"),
                    "cc": e.get("country_cc"),
                    "verdict": e.get("verdict"),
                }
                for e in live_evs[:20]
            ],
            "binary_checks": [
                {
                    "pid": b["pid"],
                    "binary": b["binary"],
                    "verdict": b["trust_verdict"],
                    "pkg": b["package_name"],
                    "bad_so": b["suspicious_module_count"],
                }
                for b in bin_checks
            ],
            "lan_listeners": [
                {"proto": l.get("proto"), "port": l.get("port"), "proc": l.get("process"), "scope": l.get("scope")}
                for l in listeners[:15]
            ],
        }

        ok_llm, raw_reply = self.query_llm_chat(sys_prompt, json.dumps(compact_ctx))
        recs: list[dict[str, Any]] = []
        briefing = ""

        if ok_llm:
            # Parse JSON block if present, else use plain-text reply directly as briefing
            cleaned = raw_reply.strip()
            if "```" in cleaned:
                for part in cleaned.split("```"):
                    p = part.strip()
                    if p.startswith("json"):
                        p = p[4:].strip()
                    if p.startswith("{") and p.endswith("}"):
                        cleaned = p
                        break
            try:
                parsed = json.loads(cleaned)
                briefing = sanitize_text(parsed.get("briefing") or raw_reply, max_len=1600, allow_newlines=True)
                if isinstance(parsed.get("recommendations"), list):
                    recs = parsed["recommendations"][:12]
            except Exception:
                briefing = sanitize_text(raw_reply, max_len=1600, allow_newlines=True)
        else:
            briefing = (
                f"Deterministic Sub-Agent Sweep completed ({len(live_evs)} flows, {len(bin_checks)} ELF binaries verified), "
                f"but LLM endpoint was unreachable: {raw_reply}"
            )

        # Always add deterministic alerts for tampered binaries even if LLM is offline
        for tb in tampered_bins:
            recs.append({
                "verb": "FLAG_SUSPICIOUS",
                "target": tb["binary"] or str(tb["pid"]),
                "severity": "CRITICAL",
                "reason": "; ".join(tb["reasons"]),
            })

        recorded_new = 0
        with self._lock:
            self.last_sweep_ts = now
            self.last_error = "" if ok_llm else raw_reply
            self.director_briefing = briefing
            self.agents["director"] = {
                "name": "Forensics Director",
                "status": "ONLINE" if ok_llm else "ERROR",
                "summary": ("Completed correlated sweep at " + ts_iso) if ok_llm else raw_reply[:140],
            }

            for r in recs:
                ok_g, _, clean_act = LlmActionSafetyGate.validate_recommendation(r)
                if not ok_g:
                    continue
                dec_id = f"llm-{int(now * 1000)}-{recorded_new}"
                enforced_state = "FLAGGED"
                if (
                    self.config.get("auto_contain_high_confidence")
                    and str(r.get("severity", "")).upper() == "CRITICAL"
                    and clean_act["verb"] in ("BLOCK_IP", "BLOCK_DOMAIN")
                    and self._exec_cb is not None
                ):
                    try:
                        ex_res = self._exec_cb(clean_act["verb"], clean_act["target"], clean_act["reason"])
                        if ex_res.get("ok"):
                            enforced_state = "BLOCKED"
                    except Exception as ex_err:
                        self._log(False, "llm:auto_contain", str(ex_err))
                self.decisions.insert(0, {
                    "id": dec_id,
                    "ts_iso": ts_iso,
                    "ts_epoch": now,
                    "verb": clean_act["verb"],
                    "target": clean_act["target"],
                    "severity": sanitize_text(r.get("severity") or "MEDIUM", max_len=16).upper(),
                    "status": enforced_state,
                    "ignored": False,
                    "reason": clean_act["reason"],
                })
                recorded_new += 1

            if recorded_new:
                self._save_ledger_unlocked()
            self.discovery_map = self._build_discovery_map(live_evs, bin_checks, target_focus)

        return {
            "ok": ok_llm,
            "briefing": briefing,
            "error": "" if ok_llm else raw_reply,
            "new_decisions": recorded_new,
            "workspace": self.get_workspace_snapshot(),
        }

    def _build_discovery_map(
        self,
        live_evs: list[dict[str, Any]],
        bin_checks: list[dict[str, Any]],
        target_focus: str,
    ) -> dict[str, Any]:
        nodes: list[dict[str, Any]] = [
            {
                "id": "dir:core",
                "tier": 0,
                "label": "Forensics Director",
                "sub": f"Focus: {target_focus or 'Holistic Host & Network Triage'}",
                "tone": "cyan",
            }
        ]
        edges: list[dict[str, Any]] = []
        seen: set[str] = {"dir:core"}

        tf_low = (target_focus or "").strip().lower()
        for b in bin_checks[:6]:
            if tf_low and tf_low not in str(b["binary"]).lower() and tf_low != str(b["pid"]):
                continue
            nid = f"bin:{b['pid']}"
            seen.add(nid)
            nodes.append({
                "id": nid,
                "tier": 1,
                "label": f"{os.path.basename(b['binary']) or 'proc'} (PID {b['pid']})",
                "sub": f"{b['trust_verdict']} · Installed: {b['installed_at']}",
                "tone": b["trust_tone"],
            })
            edges.append({"from": "dir:core", "to": nid, "label": "BinaryAudit"})

        for idx, e in enumerate(live_evs[:10]):
            dom = (e.get("domain") or "").split(" [cert:")[0].strip()
            dst = f"{e.get('dst_ip')}:{e.get('dst_port')}"
            if tf_low and tf_low not in dst.lower() and tf_low not in dom.lower() and tf_low not in str(e.get("software", "")).lower():
                continue
            pid_nid = f"bin:{e.get('pid')}"
            parent = pid_nid if pid_nid in seen else "dir:core"
            enid = f"flow:{idx}:{dst}"
            tone = "crimson" if e.get("verdict") == "BLOCKED" else ("amber" if e.get("verdict") == "FLAGGED" else "emerald")
            nodes.append({
                "id": enid,
                "tier": 2,
                "label": f"{dom or e.get('dst_ip')} ({e.get('dst_port')}/{e.get('proto', 'TCP')})",
                "sub": f"{e.get('verdict')} · {e.get('country_label') or e.get('country_cc')}",
                "tone": tone,
            })
            edges.append({"from": parent, "to": enid, "label": e.get("verdict") or "FLOW"})

        return {
            "title": f"LLM Forensic Discovery Map — {target_focus or 'System Sweep'}",
            "nodes": nodes,
            "edges": edges,
        }

    def apply_operator_override(self, decision_id: str, action: str) -> dict[str, Any]:
        """Allow operator to `ALLOW`, `BLOCK`, `IGNORE`, or `UNIGNORE` any LLM decision."""
        act = (action or "").strip().upper()
        with self._lock:
            for d in self.decisions:
                if d.get("id") == decision_id:
                    if act == "IGNORE":
                        d["ignored"] = True
                    elif act == "UNIGNORE":
                        d["ignored"] = False
                    elif act in ("ALLOW", "BLOCK"):
                        if self._exec_cb is not None:
                            verb = "ALLOW_TARGET" if act == "ALLOW" else (
                                "BLOCK_DOMAIN" if d.get("verb") == "BLOCK_DOMAIN" else "BLOCK_IP"
                            )
                            ex_r = self._exec_cb(verb, d.get("target", ""), f"Operator override ({act}) on {decision_id}")
                            if not ex_r.get("ok"):
                                return {"ok": False, "error": ex_r.get("error") or f"Failed to apply {act} override"}
                        d["status"] = "ALLOWED" if act == "ALLOW" else "BLOCKED"
                    self._save_ledger_unlocked()
                    return {"ok": True, "decision": dict(d)}
        return {"ok": False, "error": f"Decision '{decision_id}' not found."}

    def set_mode(self, new_mode: str, sweep_trigger: Optional[Callable[[], None]] = None) -> dict[str, Any]:
        m = (new_mode or "STOPPED").strip().upper()
        if m not in ("STOPPED", "RUNNING", "AUTO"):
            return {"ok": False, "error": f"Invalid LLM mode '{m}'"}
        with self._lock:
            self.mode = m
            self.config["saved_mode"] = "AUTO" if m == "AUTO" else "STOPPED"
            try:
                tmp_c = self.config_path + ".tmp"
                with open(tmp_c, "w", encoding="utf-8") as cf:
                    json.dump(self.config, cf, indent=2)
                os.chmod(tmp_c, 0o600)
                os.replace(tmp_c, self.config_path)
            except Exception:
                pass
            if m == "STOPPED":
                self._stop_evt.set()
            elif m == "AUTO":
                self._stop_evt.clear()
                if (self._auto_thread is None or not self._auto_thread.is_alive()) and sweep_trigger is not None:
                    def _loop() -> None:
                        while not self._stop_evt.is_set():
                            try:
                                sweep_trigger()
                            except Exception:
                                pass
                            wait_s = max(60, int(self.config.get("auto_interval_minutes", 5)) * 60)
                            self._stop_evt.wait(wait_s)
                    self._auto_thread = threading.Thread(target=_loop, daemon=True, name="spc-llm-auto")
                    self._auto_thread.start()
        self._log(True, "llm:mode", f"LLM engine mode changed to {m}")
        return {"ok": True, "mode": self.mode}

    def get_workspace_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "settings": self.get_public_settings(),
                "mode": self.mode,
                "last_sweep_ts": self.last_sweep_ts,
                "last_error": self.last_error,
                "director_briefing": self.director_briefing,
                "agents": dict(self.agents),
                "binary_verifications": list(self.binary_verifications),
                "decisions": list(self.decisions),
                "discovery_map": dict(self.discovery_map),
            }
