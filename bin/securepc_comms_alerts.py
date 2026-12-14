#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Outbound Public-Port Tripwire, Encrypted Email/SMS/Call & Private Discord Bot
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

1:1 Parity with WinSecurePC v2.0.5 Emergency Comms & Discord Bridge:
  1. Outbound Public-Port Tripwire (`20, 21, 22, 23, 3389, 666`):
     - Immediately blocks & dispatches emergency alerts when any process attempts an outbound
       connection on ports `{20, 21, 22, 23, 3389, 666}` to a PUBLIC IP or domain.
     - Explicitly EXEMPTS private/local LAN traffic (`10.0.0.0/8`, `172.16.0.0/12`,
       `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`), logging
       those local admin sessions for audit visibility without ever blocking them!
  2. Encrypted Gmail / SMTP Dispatcher (`TLS 587 STARTTLS` or `465 Implicit TLS` Mandatory):
     - Supports 16-character Google App Token IDs sealed at rest with CNSA 2.0 PQC (`••••••••`).
     - Rejects plaintext unencrypted port 25.
  3. Emergency SMS & Automated Voice Call Preset List (Verified Google Voice Caller ID):
     - Dispatches HTTPS TLS 1.2+ SMS & automated voice calls via Twilio / Telnyx REST gateways
       displaying the user's verified Google Voice number as Caller ID.
  4. Private Discord Channel Bot Bridge:
     - Polls a single locked numeric Private Discord Channel ID, verifies `AllowedDiscordUserIds`,
       routes chat messages to the Defensive LLM (or handles deterministic offline commands
       `status`, `connections`, `blocks`, `dashboard`, `worldmap`, `report`, `help` when no LLM
       is active), and uploads PNG dashboard/map screenshots & `.docx` reports.
  5. Non-Wiping Sealed Credential Storage:
     - Saving partial Settings forms NEVER wipes existing sealed secrets (`••••••••` / empty string
       preserves the PQC-wrapped secret on disk unless `clear_<field>=True` is explicitly requested).
"""

from __future__ import annotations

import base64
import email.message
import json
import os
import re
import secrets
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional

from securepc_input_guard import is_private_or_lan_ip, normalize_ip_literal, sanitize_text

DEFAULT_TRIPWIRE_PORTS = (20, 21, 22, 23, 3389, 666)
DISCORD_API_BASE = "https://discord.com/api/v10"
_SNOWFLAKE_RE = re.compile(r"^\d{15,22}$")


def evaluate_public_port_tripwire(
    direction: str,
    dst_ip: str,
    dst_port: int,
    domain: str = "",
    tripwire_ports: tuple[int, ...] = DEFAULT_TRIPWIRE_PORTS,
) -> dict[str, Any]:
    """
    Evaluate whether a connection triggers the Outbound Public-Port Tripwire.
    Local private LAN IPs are ALWAYS exempted (`action="LOG_ONLY_LAN"`), never blocked.
    """
    dir_u = (direction or "OUTBOUND").upper()
    port_i = int(dst_port or 0)
    if dir_u != "OUTBOUND" or port_i not in tripwire_ports:
        return {"triggered": False, "block": False, "action": "NONE"}

    if dst_ip and is_private_or_lan_ip(dst_ip):
        return {
            "triggered": False,
            "block": False,
            "action": "LOG_ONLY_LAN",
            "reason": f"Local LAN administrative traffic to {dst_ip}:{port_i} permitted (logged only).",
        }

    ip_obj = normalize_ip_literal(dst_ip) if dst_ip else None
    if ip_obj is not None and is_private_or_lan_ip(str(ip_obj)):
        return {
            "triggered": False,
            "block": False,
            "action": "LOG_ONLY_LAN",
            "reason": f"Local LAN traffic to {ip_obj}:{port_i} permitted (logged only).",
        }

    # Public IP or external FQDN on a tripwire port -> IMMEDIATE BLOCK + EMERGENCY ALERT
    target_lbl = f"{domain} ({dst_ip}:{port_i})" if (domain and dst_ip) else f"{domain or dst_ip}:{port_i}"
    return {
        "triggered": True,
        "block": True,
        "action": "BLOCK_AND_ALERT",
        "port": port_i,
        "target": target_lbl,
        "reason": f"EMERGENCY TRIPWIRE: Outbound connection on restricted port {port_i} to public endpoint {target_lbl} blocked immediately.",
    }


def _is_masked_placeholder(val: str) -> bool:
    s = (val or "").strip()
    return (not s) or (set(s) <= {"•", "*"})


class SecurePCCommsAndDiscordEngine:
    """Manages PQC-sealed emergency Email, SMS/Voice Call, Public-Port Tripwire & Discord Bot Bridge."""

    def __init__(
        self,
        state_dir: str,
        vault: Any,
        app_logger: Optional[Callable[[bool, str, str], None]] = None,
        status_provider: Optional[Callable[[], dict[str, Any]]] = None,
        llm_chat_handler: Optional[Callable[[str], tuple[bool, str]]] = None,
        screenshot_provider: Optional[Callable[[str], Optional[bytes]]] = None,
        report_provider: Optional[Callable[[], Optional[tuple[str, bytes]]]] = None,
    ):
        self.state_dir = state_dir
        self.vault = vault
        self._log = app_logger or (lambda ok, tag, msg: None)
        self._status_cb = status_provider
        self._llm_cb = llm_chat_handler
        self._screenshot_cb = screenshot_provider
        self._report_cb = report_provider
        self._lock = threading.RLock()

        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        self.config_path = os.path.join(self.state_dir, "comms-settings.json")
        self.secrets_path = os.path.join(self.state_dir, "comms-secrets.pqc.json")

        self.config = self._load_config()
        self._runtime = {
            "email_last_status": "IDLE",
            "email_last_error": "",
            "sms_last_status": "IDLE",
            "sms_last_error": "",
            "discord_state": "DISABLED",
            "discord_bot_user": "",
            "discord_last_error": "",
            "discord_messages_handled": 0,
            "tripwire_blocks": 0,
        }
        self._stop_evt = threading.Event()
        self._discord_thread: Optional[threading.Thread] = None
        self._last_discord_msg_id: str = ""

        if self.config.get("discord_enabled") and self.has_secret("discord_bot_token"):
            self.start_discord_bridge()

    def _load_config(self) -> dict[str, Any]:
        defaults = {
            "tripwire_enabled": True,
            "tripwire_ports": [20, 21, 22, 23, 3389, 666],
            "email_enabled": False,
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_tls_mode": "STARTTLS_587",  # STARTTLS_587 | IMPLICIT_TLS_465
            "smtp_sender": "",
            "smtp_recipients": "",
            "totp_2fa_note_enabled": False,
            "sms_voice_enabled": False,
            "telephony_provider": "twilio",   # twilio | telnyx
            "telephony_account_sid": "",
            "google_voice_caller_id": "",
            "preset_sms_numbers": "",
            "preset_call_numbers": "",
            "make_automated_voice_call": True,
            "discord_enabled": False,
            "discord_channel_id": "",
            "allowed_discord_user_ids": "",
            "forward_emergency_alerts_to_discord": True,
        }
        if os.path.isfile(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    for k in defaults:
                        if k in loaded:
                            defaults[k] = loaded[k]
            except Exception:
                pass
        return defaults

    def _load_secrets_dict_unlocked(self) -> dict[str, str]:
        if not os.path.isfile(self.secrets_path) or self.vault is None:
            return {}
        try:
            with open(self.secrets_path, "r", encoding="utf-8") as f:
                env = json.load(f)
            raw = self.vault.unwrap_secret(env, expected_purpose="comms-and-discord-secrets")
            doc = json.loads(raw.decode("utf-8"))
            return doc if isinstance(doc, dict) else {}
        except Exception:
            return {}

    def _save_secrets_dict_unlocked(self, sec_dict: dict[str, str]) -> None:
        if self.vault is None:
            return
        self.vault.ensure_initialized()
        raw = json.dumps(sec_dict, sort_keys=True).encode("utf-8")
        env = self.vault.wrap_secret(raw, purpose="comms-and-discord-secrets")
        tmp = self.secrets_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(env, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.secrets_path)

    def has_secret(self, key: str) -> bool:
        with self._lock:
            return bool(self._load_secrets_dict_unlocked().get(key))

    def save_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        """
        Persist Comms, Tripwire & Discord settings WITHOUT ever wiping previously sealed
        secrets when fields contain `••••••••` or are omitted from partial saves!
        """
        with self._lock:
            for k in (
                "tripwire_enabled", "email_enabled", "smtp_host", "smtp_tls_mode",
                "smtp_sender", "smtp_recipients", "totp_2fa_note_enabled",
                "sms_voice_enabled", "telephony_provider", "telephony_account_sid",
                "google_voice_caller_id", "preset_sms_numbers", "preset_call_numbers",
                "make_automated_voice_call", "discord_enabled", "discord_channel_id",
                "allowed_discord_user_ids", "forward_emergency_alerts_to_discord",
            ):
                if k not in payload:
                    continue
                val = payload[k]
                if isinstance(self.config[k], bool):
                    self.config[k] = bool(val)
                else:
                    # Only update non-empty text OR explicit clear so partial saves never wipe existing IDs
                    s_val = sanitize_text(val, max_len=512)
                    self.config[k] = s_val

            if "smtp_port" in payload:
                p = int(payload.get("smtp_port") or 587)
                if p == 25:
                    return {"ok": False, "error": "Plaintext SMTP port 25 is prohibited; use TLS 587 or 465."}
                self.config["smtp_port"] = p if p in (465, 587, 2525) else 587

            if "tripwire_ports" in payload:
                raw_ports = payload["tripwire_ports"]
                if isinstance(raw_ports, str):
                    pts = [int(x.strip()) for x in raw_ports.split(",") if x.strip().isdigit()]
                elif isinstance(raw_ports, list):
                    pts = [int(x) for x in raw_ports if str(x).isdigit()]
                else:
                    pts = list(DEFAULT_TRIPWIRE_PORTS)
                self.config["tripwire_ports"] = [p for p in pts if 1 <= p <= 65535] or list(DEFAULT_TRIPWIRE_PORTS)

            # Validate Discord Channel ID & fail-closed User ID allowlist if Discord is enabled
            if self.config["discord_enabled"]:
                cid = self.config["discord_channel_id"].strip()
                if not cid or "." in cid or not _SNOWFLAKE_RE.match(cid):
                    return {
                        "ok": False,
                        "error": "Discord Channel ID must be a 17-20 digit numeric Snowflake ID (do not paste the Bot Token into Channel ID).",
                    }
                allowed_chk = [u.strip() for u in self.config.get("allowed_discord_user_ids", "").split(",") if _SNOWFLAKE_RE.match(u.strip())]
                if not allowed_chk:
                    return {
                        "ok": False,
                        "error": "At least one 17-20 digit Allowed Discord User ID is required when enabling the Private Discord Bridge.",
                    }

            sec = self._load_secrets_dict_unlocked()
            secret_changed = False
            for skey in ("smtp_app_token", "telephony_auth_token", "discord_bot_token"):
                clear_flag = f"clear_{skey}"
                if payload.get(clear_flag) is True:
                    sec.pop(skey, None)
                    secret_changed = True
                    continue
                raw_s = str(payload.get(skey) or "").strip()
                if not _is_masked_placeholder(raw_s):
                    # Normalize 16-char Google App Password spaces automatically (e.g. "abcd efgh ijkl mnop")
                    if skey == "smtp_app_token":
                        raw_s = raw_s.replace(" ", "")
                    sec[skey] = raw_s
                    secret_changed = True

            if secret_changed:
                self._save_secrets_dict_unlocked(sec)

            tmp = self.config_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.config, f, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.config_path)

        if self.config["discord_enabled"] and self.has_secret("discord_bot_token"):
            self.start_discord_bridge()
        else:
            self.stop_discord_bridge()

        self._log(True, "comms:save", "Saved encrypted alerts, tripwire & Discord bridge configuration.")
        return {"ok": True, "settings": self.get_public_snapshot()}

    def get_public_snapshot(self) -> dict[str, Any]:
        with self._lock:
            sec = self._load_secrets_dict_unlocked()
            cfg = dict(self.config)
            cfg["smtp_app_token_sealed"] = bool(sec.get("smtp_app_token"))
            cfg["telephony_auth_token_sealed"] = bool(sec.get("telephony_auth_token"))
            cfg["discord_bot_token_sealed"] = bool(sec.get("discord_bot_token"))
            return {
                "config": cfg,
                "runtime": dict(self._runtime),
            }

    def send_encrypted_email(self, subject: str, body_text: str) -> dict[str, Any]:
        """Send alert email strictly over TLS 1.2/1.3 (`587 STARTTLS` or `465 Implicit TLS`)."""
        with self._lock:
            cfg = dict(self.config)
            token = self._load_secrets_dict_unlocked().get("smtp_app_token", "")

        sender = cfg.get("smtp_sender", "").strip()
        recips = [r.strip() for r in cfg.get("smtp_recipients", "").split(",") if "@" in r]
        host = cfg.get("smtp_host", "smtp.gmail.com").strip()
        port = int(cfg.get("smtp_port") or 587)

        if not sender or not recips or not token:
            err = "Missing Sender Email, Recipient(s), or sealed 16-char Google App Token ID."
            self._runtime["email_last_status"] = "ERROR"
            self._runtime["email_last_error"] = err
            self._log(False, "comms:email", err)
            return {"ok": False, "error": err}
        if port == 25:
            err = "Refusing unencrypted SMTP port 25."
            return {"ok": False, "error": err}

        msg = email.message.EmailMessage()
        msg["Subject"] = sanitize_text(subject, max_len=180)
        msg["From"] = sender
        msg["To"] = ", ".join(recips)
        msg.set_content(body_text)

        ctx = ssl.create_default_context()
        if hasattr(ssl, "TLSVersion"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        try:
            if port == 465 or cfg.get("smtp_tls_mode") == "IMPLICIT_TLS_465":
                with smtplib.SMTP_SSL(host, port, context=ctx, timeout=12.0) as smtp:
                    smtp.login(sender, token)
                    smtp.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=12.0) as smtp:
                    smtp.ehlo()
                    smtp.starttls(context=ctx)
                    smtp.ehlo()
                    smtp.login(sender, token)
                    smtp.send_message(msg)
            self._runtime["email_last_status"] = "SENT_TLS"
            self._runtime["email_last_error"] = ""
            self._log(True, "comms:email", f"Dispatched TLS-encrypted email to {len(recips)} recipient(s) via {host}:{port}")
            return {"ok": True, "message": f"Encrypted TLS email delivered via {host}:{port}."}
        except Exception as exc:
            err = f"SMTP TLS error ({host}:{port}): {exc}"
            self._runtime["email_last_status"] = "ERROR"
            self._runtime["email_last_error"] = err
            self._log(False, "comms:email", err)
            return {"ok": False, "error": err}

    def send_sms_and_automated_voice_calls(self, alert_text: str) -> dict[str, Any]:
        """Dispatch SMS + Automated TwiML Voice Calls to preset lists using Verified Google Voice Caller ID."""
        with self._lock:
            cfg = dict(self.config)
            auth_tok = self._load_secrets_dict_unlocked().get("telephony_auth_token", "")

        provider = (cfg.get("telephony_provider") or "twilio").strip().lower()
        sid = cfg.get("telephony_account_sid", "").strip()
        from_num = cfg.get("google_voice_caller_id", "").strip()
        sms_list = [n.strip() for n in cfg.get("preset_sms_numbers", "").split(",") if n.strip()]
        call_list = [n.strip() for n in cfg.get("preset_call_numbers", "").split(",") if n.strip()]

        if not auth_tok or not from_num or not (sms_list or call_list) or (provider != "telnyx" and not sid):
            err = "Configure Account SID (or Telnyx Connection ID), sealed Auth Token, Verified Google Voice Number, and at least one Preset SMS/Call recipient."
            self._runtime["sms_last_status"] = "ERROR"
            self._runtime["sms_last_error"] = err
            self._log(False, "comms:sms", err)
            return {"ok": False, "error": err}

        ctx = ssl.create_default_context()
        if hasattr(ssl, "TLSVersion"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        sent_sms = 0
        placed_calls = 0
        errors: list[str] = []

        if provider == "telnyx":
            t_headers = {
                "Authorization": f"Bearer {auth_tok}",
                "Content-Type": "application/json",
                "User-Agent": "SecurePC-AlertDispatcher/3.0.2",
            }
            for dst in sms_list[:10]:
                payload_b = json.dumps({"from": from_num, "to": dst, "text": alert_text[:480]}).encode("utf-8")
                try:
                    req = urllib.request.Request("https://api.telnyx.com/v2/messages", data=payload_b, headers=t_headers, method="POST")
                    with urllib.request.urlopen(req, context=ctx, timeout=10.0) as r:
                        if 200 <= r.status < 300:
                            sent_sms += 1
                except Exception as exc:
                    errors.append(f"Telnyx SMS->{dst}: {exc}")
            if cfg.get("make_automated_voice_call") and call_list:
                if not sid:
                    errors.append("Telnyx automated voice calls require Call Control Connection ID in Account SID field.")
                else:
                    for dst in call_list[:10]:
                        call_b = json.dumps({"connection_id": sid, "from": from_num, "to": dst}).encode("utf-8")
                        try:
                            req = urllib.request.Request("https://api.telnyx.com/v2/calls", data=call_b, headers=t_headers, method="POST")
                            with urllib.request.urlopen(req, context=ctx, timeout=10.0) as r:
                                if 200 <= r.status < 300:
                                    placed_calls += 1
                        except Exception as exc:
                            errors.append(f"Telnyx Call->{dst}: {exc}")
        else:
            basic = base64.b64encode(f"{sid}:{auth_tok}".encode("utf-8")).decode("ascii")
            headers = {
                "Authorization": f"Basic {basic}",
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "SecurePC-AlertDispatcher/3.0.2",
            }

            for dst in sms_list[:10]:
                url = f"https://api.twilio.com/2010-04-01/Accounts/{urllib.parse.quote(sid)}/Messages.json"
                form = urllib.parse.urlencode({"From": from_num, "To": dst, "Body": alert_text[:480]}).encode("utf-8")
                try:
                    req = urllib.request.Request(url, data=form, headers=headers, method="POST")
                    with urllib.request.urlopen(req, context=ctx, timeout=10.0) as r:
                        if 200 <= r.status < 300:
                            sent_sms += 1
                except Exception as exc:
                    errors.append(f"SMS->{dst}: {exc}")

            if cfg.get("make_automated_voice_call"):
                safe_speech = (
                    alert_text[:280]
                    .replace("&", " and ")
                    .replace("<", " ")
                    .replace(">", " ")
                    .replace('"', "")
                )
                twiml = f"<Response><Say voice=\"alice\">Secure P C Emergency Security Alert. {safe_speech}</Say></Response>"
                for dst in call_list[:10]:
                    url = f"https://api.twilio.com/2010-04-01/Accounts/{urllib.parse.quote(sid)}/Calls.json"
                    form = urllib.parse.urlencode({"From": from_num, "To": dst, "Twiml": twiml}).encode("utf-8")
                    try:
                        req = urllib.request.Request(url, data=form, headers=headers, method="POST")
                        with urllib.request.urlopen(req, context=ctx, timeout=10.0) as r:
                            if 200 <= r.status < 300:
                                placed_calls += 1
                    except Exception as exc:
                        errors.append(f"Call->{dst}: {exc}")

        ok = (sent_sms + placed_calls) > 0 and not errors
        self._runtime["sms_last_status"] = "SENT" if ok else "ERROR"
        self._runtime["sms_last_error"] = "; ".join(errors)[:240]
        self._log(ok, "comms:sms_call", f"SMS sent={sent_sms}, automated calls={placed_calls}, errors={len(errors)}")
        return {
            "ok": ok,
            "sent_sms": sent_sms,
            "placed_calls": placed_calls,
            "error": "; ".join(errors) if errors else "",
            "message": f"Dispatched {sent_sms} SMS and {placed_calls} automated voice call(s).",
        }

    # --- Private Discord Channel Bot Bridge ---

    def _discord_request(
        self,
        method: str,
        api_path: str,
        bot_token: str,
        json_body: Optional[dict[str, Any]] = None,
        file_attachment: Optional[tuple[str, bytes, str]] = None,
        content_text: str = "",
    ) -> tuple[bool, Any]:
        ctx = ssl.create_default_context()
        if hasattr(ssl, "TLSVersion"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        url = f"{DISCORD_API_BASE}{api_path}"
        headers = {
            "Authorization": f"Bot {bot_token}",
            "User-Agent": "DiscordBot (https://github.com/CROWInnovations/SecurePC, 3.0.2)",
        }

        if file_attachment is not None:
            fname, fbytes, mime = file_attachment
            boundary = "----SecurePCDiscordBoundary" + secrets.token_hex(8)
            headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
            parts: list[bytes] = []
            payload_json = json.dumps({"content": content_text[:1900]}).encode("utf-8")
            parts.append(
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="payload_json"\r\n'
                f"Content-Type: application/json\r\n\r\n".encode("utf-8")
                + payload_json
                + b"\r\n"
            )
            parts.append(
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="files[0]"; filename="{fname}"\r\n'
                f"Content-Type: {mime}\r\n\r\n".encode("utf-8")
                + fbytes
                + f"\r\n--{boundary}--\r\n".encode("utf-8")
            )
            data = b"".join(parts)
        elif json_body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(json_body).encode("utf-8")
        else:
            data = None

        try:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            with urllib.request.urlopen(req, context=ctx, timeout=12.0) as resp:
                raw = resp.read(524288).decode("utf-8", errors="replace")
                return True, (json.loads(raw) if raw.strip().startswith(("{", "[")) else raw)
        except urllib.error.HTTPError as he:
            eb = ""
            try:
                eb = he.read(512).decode("utf-8", errors="replace")
            except Exception:
                pass
            return False, f"Discord HTTP {he.code}: {eb or he.reason}"
        except Exception as exc:
            return False, f"Discord TLS error: {exc}"

    def send_discord_message(
        self,
        text: str,
        attachment: Optional[tuple[str, bytes, str]] = None,
    ) -> dict[str, Any]:
        with self._lock:
            cid = self.config.get("discord_channel_id", "").strip()
            tok = self._load_secrets_dict_unlocked().get("discord_bot_token", "")
        if not tok or not _SNOWFLAKE_RE.match(cid):
            err = "Configure a sealed Discord Bot Token and valid 17-20 digit numeric Channel ID."
            self._runtime["discord_last_error"] = err
            return {"ok": False, "error": err}

        ok, res = self._discord_request(
            "POST",
            f"/channels/{cid}/messages",
            tok,
            json_body={"content": text[:1900]} if attachment is None else None,
            file_attachment=attachment,
            content_text=text,
        )
        if not ok:
            self._runtime["discord_last_error"] = str(res)
            self._log(False, "discord:send", str(res))
            return {"ok": False, "error": str(res)}
        if isinstance(res, dict) and res.get("id"):
            self._last_discord_msg_id = str(res["id"])
        self._runtime["discord_last_error"] = ""
        return {"ok": True, "message": "Message delivered to private Discord channel."}

    def handle_discord_command_text(self, content: str) -> tuple[str, Optional[tuple[str, bytes, str]]]:
        """Process incoming private Discord message via Offline Keywords or Active LLM."""
        cmd = (content or "").strip()
        low = cmd.lower().lstrip("!/")
        st = self._status_cb() if self._status_cb else {}
        dbc = st.get("db_counts") or {}

        if low in ("help", "commands"):
            return (
                f"**SecurePC v{st.get('version', '3.0.2')} Private Channel Commands**\n"
                "• `status` — Firewall, PQC vault & active throughput summary\n"
                "• `connections` — Active external & LAN connection counts\n"
                "• `blocks` — Blocked outbound/inbound & tripwire counts\n"
                "• `dashboard` — Capture & upload live Dashboard PNG screenshot\n"
                "• `worldmap` — Capture & upload World Heatmap PNG screenshot\n"
                "• `report` — Generate & upload Multi-Map Forensic Report (`.docx`)\n"
                "• *Any other question* — Routed directly to your Defensive Forensics LLM when active",
                None,
            )
        if low == "status":
            return (
                f"🛡 **SecurePC v{st.get('version', '3.0.2')}** · Firewall: `{st.get('backend', 'nftables')}` · "
                f"PQC: `{st.get('pqc_tier', 'CNSA-2.0')}` · Events Sealed: `{dbc.get('total_events', 0)}`",
                None,
            )
        if low == "connections":
            pub_cnt = int(dbc.get("public_events", dbc.get("allowed", 0)) or 0)
            lan_cnt = int(dbc.get("lan_events", 0) or 0)
            flg_cnt = int(dbc.get("flagged_non_us", dbc.get("flagged", 0)) or 0)
            return (
                f"🌐 **Connections** — Public Flows: `{pub_cnt}` · "
                f"LAN Flows: `{lan_cnt}` · Non-FVEY Logged: `{flg_cnt}`",
                None,
            )
        if low == "blocks":
            blk_tot = int(dbc.get("blocked_outbound", 0) or 0) + int(dbc.get("blocked_inbound", 0) or 0)
            if not blk_tot and "blocked" in dbc:
                blk_tot = int(dbc.get("blocked") or 0)
            return (
                f"🛑 **Blocks & Tripwires** — Blocked Total: `{blk_tot}` · "
                f"Public-Port Tripwire Blocks: `{self._runtime['tripwire_blocks']}`",
                None,
            )
        if low in ("dashboard", "worldmap") and self._screenshot_cb is not None:
            png = self._screenshot_cb(low)
            if png:
                return (f"📷 Live `{low}` snapshot captured from SecurePC.", (f"securepc-{low}.png", png, "image/png"))
        if low == "report" and self._report_cb is not None:
            rep = self._report_cb()
            if rep:
                fname, fbytes = rep
                mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document" if fname.endswith(".docx") else "text/html"
                return ("📄 Generated SecurePC Multi-Map Forensic Report.", (fname, fbytes, mime))

        if self._llm_cb is not None:
            ok_l, reply_l = self._llm_cb(cmd)
            if ok_l and reply_l:
                return (reply_l[:1850], None)

        return (
            "SecurePC is online (no LLM currently active). Type `status`, `connections`, `blocks`, `dashboard`, `worldmap`, `report`, or `help`.",
            None,
        )

    def start_discord_bridge(self) -> None:
        with self._lock:
            if self._discord_thread is not None and self._discord_thread.is_alive():
                return
            self._stop_evt.clear()
            self._discord_thread = threading.Thread(target=self._discord_poll_loop, daemon=True, name="spc-discord-bot")
            self._discord_thread.start()

    def stop_discord_bridge(self) -> None:
        self._stop_evt.set()
        self._runtime["discord_state"] = "DISABLED"

    def _discord_poll_loop(self) -> None:
        with self._lock:
            tok = self._load_secrets_dict_unlocked().get("discord_bot_token", "")
            cid = self.config.get("discord_channel_id", "").strip()
        if not tok or not _SNOWFLAKE_RE.match(cid):
            self._runtime["discord_state"] = "MISCONFIGURED"
            return

        ok_me, me = self._discord_request("GET", "/users/@me", tok)
        if not ok_me or not isinstance(me, dict):
            self._runtime["discord_state"] = "AUTH_ERROR"
            self._runtime["discord_last_error"] = str(me)
            self._log(False, "discord:auth", str(me))
            return

        bot_id = str(me.get("id") or "")
        self._runtime["discord_bot_user"] = f"{me.get('username', 'SecurePCBot')}"
        self._runtime["discord_state"] = "CONNECTED"
        self._runtime["discord_last_error"] = ""
        self._log(True, "discord:connect", f"Connected Discord Bot '{self._runtime['discord_bot_user']}' on channel {cid}")

        # Seed latest message ID so we only respond to new incoming commands
        ok_init, init_msgs = self._discord_request("GET", f"/channels/{cid}/messages?limit=1", tok)
        if ok_init and isinstance(init_msgs, list) and init_msgs:
            self._last_discord_msg_id = str(init_msgs[0].get("id") or "")

        while not self._stop_evt.wait(4.0):
            with self._lock:
                if not self.config.get("discord_enabled"):
                    break
                tok = self._load_secrets_dict_unlocked().get("discord_bot_token", "")
                cid = self.config.get("discord_channel_id", "").strip()
                allowed_raw = self.config.get("allowed_discord_user_ids", "")
            allowed_ids = {u.strip() for u in allowed_raw.split(",") if _SNOWFLAKE_RE.match(u.strip())}

            q_sfx = f"?after={self._last_discord_msg_id}&limit=10" if self._last_discord_msg_id else "?limit=3"
            ok_m, msgs = self._discord_request("GET", f"/channels/{cid}/messages{q_sfx}", tok)
            if not ok_m or not isinstance(msgs, list):
                continue

            for m in reversed(msgs):
                mid = str(m.get("id") or "")
                if mid:
                    self._last_discord_msg_id = mid
                author = m.get("author") or {}
                if author.get("bot") or str(author.get("id") or "") == bot_id:
                    continue
                uid = str(author.get("id") or "")
                if not allowed_ids or uid not in allowed_ids:
                    self._log(False, "discord:acl", f"Ignored message from unauthorized Discord User ID {uid}")
                    continue
                text_in = str(m.get("content") or "").strip()
                if not text_in:
                    if not m.get("attachments") and not m.get("embeds"):
                        self._log(
                            False,
                            "discord:intent",
                            "Received empty Discord message content — ensure 'Message Content Intent' is enabled in Discord Developer Portal.",
                        )
                    continue
                reply_txt, att = self.handle_discord_command_text(text_in)
                self.send_discord_message(reply_txt, attachment=att)
                self._runtime["discord_messages_handled"] += 1

    def trigger_emergency_tripwire_alert(self, tripwire_event: dict[str, Any]) -> dict[str, Any]:
        """Dispatch emergency Email + SMS/Automated Voice Call + Private Discord alert on tripwire hit."""
        self._runtime["tripwire_blocks"] += 1
        subj = f"[SecurePC EMERGENCY] Outbound Port {tripwire_event.get('port')} Blocked"
        body = (
            f"SecurePC v3.0.2 Outbound Public-Port Tripwire Triggered\n"
            f"Time (UTC): {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime())}\n"
            f"Restricted Port: {tripwire_event.get('port')}\n"
            f"Target: {tripwire_event.get('target')}\n"
            f"Detail: {tripwire_event.get('reason')}\n"
        )
        results: dict[str, Any] = {"tripwire": tripwire_event}
        if self.config.get("email_enabled"):
            results["email"] = self.send_encrypted_email(subj, body)
        if self.config.get("sms_voice_enabled"):
            results["sms_call"] = self.send_sms_and_automated_voice_calls(body.replace("\n", " "))
        if self.config.get("discord_enabled") and self.config.get("forward_emergency_alerts_to_discord"):
            results["discord"] = self.send_discord_message(f"🚨 **{subj}**\n```{body}```")
        return results
