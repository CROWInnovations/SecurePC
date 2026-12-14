#!/usr/bin/env python3
"""
SecurePC — Hardened Offline Localhost Forensic Web Console Server
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Binds strictly to 127.0.0.1 (never 0.0.0.0), authenticates every request with a
256-bit CSPRNG session token + strict Host/Origin/CSRF checks, streams read-only
telemetry from /run/securepc/control.sock via SSE, and routes privileged actions
through Polkit (pkexec) to /usr/local/lib/securepc/bin/securepc-admin-helper.
"""

from __future__ import annotations

import argparse
import http.cookies
import http.server
import json
import mimetypes
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from typing import Any


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(SCRIPT_DIR)
WEB_DIR = os.path.join(BASE_DIR, "web") if os.path.isdir(os.path.join(BASE_DIR, "web")) else "/usr/local/lib/securepc/web"
SOCK_PATH = "/run/securepc/control.sock"
ADMIN_HELPER = (
    "/usr/local/lib/securepc/bin/securepc-admin-helper"
    if os.path.isfile("/usr/local/lib/securepc/bin/securepc-admin-helper")
    else os.path.join(SCRIPT_DIR, "securepc-admin-helper")
)

ALLOWED_ADMIN_ACTIONS = {  # SECUREPC_WHITELIST_COLS_PATCH_V3
    "block",
    "allow",
    "unallow",
    "ignore",  # SECUREPC_IGNORED_TAB_PATCH_V4
    "unignore",
    "log-policy",
    "log-rotate-now",
    "allow-temp",
    "ack",
    "freeze-pid",
    "resume-pid",
    "kill-pid",
    "set-extra-countries",
    "set-vt-key",
    "db-rekey",
    "reload",
    "update",
    "update-force",
    "harden-apply",
    "harden-rollback",
    "harden-heal",
    "harden-baseline",
    "emergency-lockdown",
    "stop-service",
    "ipc-op",
}


def ipc_call(op: str, params: dict[str, Any] | None = None, timeout: float = 10.0) -> dict[str, Any]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(SOCK_PATH)
        req = json.dumps({"op": op, "params": params or {}}) + "\n"
        s.sendall(req.encode("utf-8"))
        chunks = []
        while True:
            buf = s.recv(65536)
            if not buf:
                break
            chunks.append(buf)
            if b"\n" in buf:
                break
        raw = b"".join(chunks).split(b"\n", 1)[0]
        return json.loads(raw.decode("utf-8", errors="replace")) if raw else {"ok": False, "error": "Empty IPC response"}
    except Exception as exc:
        return {"ok": False, "error": f"SecurePC monitor IPC unavailable ({exc})"}
    finally:
        try:
            s.close()
        except Exception:
            pass


def run_admin_action(action: str, args: list[str], stdin_payload: str | None = None) -> dict[str, Any]:
    if action not in ALLOWED_ADMIN_ACTIONS:
        return {"ok": False, "error": f"Disallowed action: {action}"}
    if not os.path.isfile(ADMIN_HELPER):
        return {"ok": False, "error": f"Admin helper not found: {ADMIN_HELPER}"}

    cmd = [ADMIN_HELPER, action] + [str(a) for a in args]
    if os.geteuid() != 0:
        if shutil.which("pkexec"):
            cmd = ["pkexec"] + cmd
        else:
            return {"ok": False, "error": "Polkit (pkexec) not available; run via sudo securepc CLI."}
    if action in ("update", "update-force") or (action == "ipc-op" and args and args[0] == "llama_install"):
        timeout_s = 210
    elif action == "harden-heal":
        timeout_s = 140
    else:
        timeout_s = 60
    try:
        res = subprocess.run(cmd, input=stdin_payload, capture_output=True, text=True, timeout=timeout_s)
        if res.returncode == 0:
            out = res.stdout.strip()
            try:
                return json.loads(out) if out.startswith("{") else {"ok": True, "message": out or "Action completed."}
            except Exception:
                return {"ok": True, "message": out or "Action completed."}
        err = (res.stderr or res.stdout or "").strip()
        if res.returncode in (126, 127):
            return {"ok": False, "error": "Authentication canceled or denied by Polkit."}
        return {"ok": False, "error": err or f"Admin helper exited with code {res.returncode}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Privileged action timed out."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def load_or_create_token(token_file: str) -> str:
    os.makedirs(os.path.dirname(token_file), mode=0o700, exist_ok=True)
    if os.path.isfile(token_file) and not os.path.islink(token_file):
        try:
            st = os.stat(token_file)
            if st.st_uid == os.geteuid():
                with open(token_file, "r", encoding="utf-8") as rf:
                    existing = rf.read().strip()
                if len(existing) >= 32 and all(c.isalnum() or c in "-_" for c in existing):
                    os.chmod(token_file, 0o600)
                    return existing
        except Exception:
            pass
    tok = secrets.token_urlsafe(32)
    fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(tok + "\n")
    return tok


class ConsoleServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_cls, token: str, csrf_token: str = ""):
        self.auth_token = token
        self.csrf_token = csrf_token or secrets.token_urlsafe(24)  # SECUREPC_UPDATER_IPC_PATCH_V12
        self._boot_lock = threading.Lock()
        self._boot_nonces: dict[str, float] = {}
        super().__init__(server_address, handler_cls)

    def handle_error(self, request, client_address):
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            return
        super().handle_error(request, client_address)

    def mint_bootstrap_nonce(self, ttl_s: float = 20.0) -> str:
        """AUD-06: Single-use short-lived bootstrap nonce so browser CLI never holds reusable auth_token."""
        now = time.time()
        nonce = secrets.token_urlsafe(24)
        with self._boot_lock:
            self._boot_nonces = {k: exp for k, exp in self._boot_nonces.items() if exp > now}
            if len(self._boot_nonces) > 32:
                self._boot_nonces.clear()
            self._boot_nonces[nonce] = now + ttl_s
        return nonce

    def consume_bootstrap_nonce(self, nonce: str) -> bool:
        if not nonce:
            return False
        now = time.time()
        with self._boot_lock:
            exp = self._boot_nonces.pop(nonce, 0.0)
        return exp > now


class ConsoleHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        # Keep stdout quiet unless debugging
        pass

    def _valid_host_and_origin(self) -> bool:
        """AUD-06: Strict exact-port Host and Origin validation (blocks cross-port local apps & DNS rebinding)."""
        port = self.server.server_port
        host = (self.headers.get("Host") or "").strip().lower()
        allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            allowed_hosts.update({"127.0.0.1", "localhost"})
        if host not in allowed_hosts:
            return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and origin not in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}:
            return False
        return True

    def _check_auth(self, query_params: dict[str, list[str]]) -> tuple[bool, bool, bool]:
        """Return (is_authorized, should_set_cookies, via_header_token)."""
        hdr_tok = (self.headers.get("X-SecurePC-Token") or "").strip()
        if hdr_tok and secrets.compare_digest(hdr_tok, self.server.auth_token):
            return True, False, True
        boot_nonce = (query_params.get("boot", [""])[0] or "").strip()
        if boot_nonce and self.server.consume_bootstrap_nonce(boot_nonce):
            return True, True, False
        q_tok = (query_params.get("token", [""])[0] or "").strip()
        if q_tok and secrets.compare_digest(q_tok, self.server.auth_token):
            return True, True, False
        cookie_hdr = self.headers.get("Cookie") or ""
        if cookie_hdr:
            c = http.cookies.SimpleCookie()
            try:
                c.load(cookie_hdr)
                if "spc_token" in c and secrets.compare_digest(c["spc_token"].value, self.server.auth_token):
                    need_csrf_sync = ("spc_csrf" not in c) or (not secrets.compare_digest(c["spc_csrf"].value, self.server.csrf_token))
                    return True, need_csrf_sync, False
            except Exception:
                pass
        return False, False, False

    def _emit_session_cookies(self) -> None:
        self.send_header("Set-Cookie", f"spc_token={self.server.auth_token}; HttpOnly; SameSite=Strict; Path=/")
        self.send_header("Set-Cookie", f"spc_csrf={self.server.csrf_token}; SameSite=Strict; Path=/")

    def _send_json(self, code: int, obj: Any, set_cookie: bool = False) -> None:
        raw = json.dumps(obj, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; script-src 'self'")
        if set_cookie:
            self._emit_session_cookies()
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, rel_path: str, set_cookie: bool = False) -> None:
        clean = os.path.normpath(rel_path).lstrip("/")
        if ".." in clean.split(os.sep):
            self._send_json(403, {"ok": False, "error": "Forbidden"})
            return
        full = os.path.join(WEB_DIR, clean or "index.html")
        if clean == "banner.jpg" and not os.path.isfile(full):
            alt_banner = os.path.join(BASE_DIR, "securepc_banner.jpg")
            if os.path.isfile(alt_banner):
                full = alt_banner
        if not os.path.isfile(full):
            self._send_json(404, {"ok": False, "error": "Not found"})
            return
        ctype, _ = mimetypes.guess_type(full)
        with open(full, "rb") as f:
            raw = f.read()
        self.send_response(200)
        self.send_header("Content-Type", (ctype or "application/octet-stream") + ("; charset=utf-8" if (ctype or "").startswith(("text/", "application/javascript")) else ""))
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; script-src 'self'")
        if set_cookie:
            self._emit_session_cookies()
        self.end_headers()
        self.wfile.write(raw)

    def _stream_sse(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        try:
            s.connect(SOCK_PATH)
            s.sendall((json.dumps({"op": "subscribe"}) + "\n").encode("utf-8"))
            buf = b""
            while True:
                try:
                    chunk = s.recv(8192)
                except socket.timeout:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if not line:
                        continue
                    self.wfile.write(b"data: " + line + b"\n\n")
                    self.wfile.flush()
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass

    def do_GET(self) -> None:
        if not self._valid_host_and_origin():
            self._send_json(403, {"ok": False, "error": "Invalid Host/Origin"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # Serve non-sensitive static brand shield icons & web app manifest even before cookie bootstrap so
        # Chromium --app= window frames, OS panels, and browser tabs always show the shield icon
        if path in ("/favicon.ico", "/shield-icon.png", "/shield-icon-64.png", "/manifest.webmanifest"):
            self._send_file(path.lstrip("/"), set_cookie=False)
            return

        qp = urllib.parse.parse_qs(parsed.query)
        authed, set_ck, _ = self._check_auth(qp)
        if not authed:
            self._send_json(401, {"ok": False, "error": "Unauthorized — launch via 'securepc console' or system tray."})
            return

        if path in ("/", "/index.html"):
            if set_ck and ("boot" in qp or "token" in qp):
                # Consume bootstrap nonce / URL token and redirect cleanly without credentials in URL
                safe_qp = {k: v for k, v in qp.items() if k not in ("boot", "token")}
                clean_qs = urllib.parse.urlencode(safe_qp, doseq=True)
                redir_loc = f"/?{clean_qs}" if clean_qs else "/"
                self.send_response(302)
                self.send_header("Location", redir_loc)
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self._emit_session_cookies()
                self.end_headers()
                return
            self._send_file("index.html", set_cookie=set_ck)
            return
        if path in ("/styles.css", "/app.js", "/banner.jpg"):
            self._send_file(path.lstrip("/"), set_cookie=set_ck)
            return

        if path == "/api/v1/stream":
            self._stream_sse()
            return
        if path == "/api/v1/status":
            self._send_json(200, ipc_call("status"))
            return
        if path == "/api/v1/live":
            lim = int(qp.get("limit", ["120"])[0] or "120")
            self._send_json(200, ipc_call("live", {"limit": lim}))
            return
        if path == "/api/v1/lan":
            lim = int(qp.get("limit", ["120"])[0] or "120")
            self._send_json(200, ipc_call("lan", {"limit": lim}))
            return
        if path == "/api/v1/events":
            params = {k: v[0] for k, v in qp.items() if k != "token" and v}
            self._send_json(200, ipc_call("events", params))
            return
        if path == "/api/v1/export_csv":
            params = {k: v[0] for k, v in qp.items() if k != "token" and v}
            self._send_json(200, ipc_call("export_csv", params, timeout=20.0))
            return
        if path == "/api/v1/forensics":
            pid = int(qp.get("pid", ["0"])[0] or "0")
            binary = qp.get("binary", [""])[0]
            self._send_json(200, ipc_call("forensics", {"pid": pid, "binary": binary}, timeout=15.0))
            return
        if path == "/api/v1/cert":
            self._send_json(
                200,
                ipc_call(
                    "cert",
                    {
                        "ip": qp.get("ip", [""])[0],
                        "port": qp.get("port", ["443"])[0],
                        "sni": qp.get("sni", [""])[0],
                    },
                    timeout=15.0,
                ),
            )
            return
        if path == "/api/v1/virustotal":
            self._send_json(200, ipc_call("virustotal", {"sha256": qp.get("sha256", [""])[0]}, timeout=15.0))
            return
        if path == "/api/v1/countries":
            self._send_json(200, ipc_call("countries"))
            return
        if path == "/api/v1/policy":
            self._send_json(200, ipc_call("policy_files"))
            return
        if path == "/api/v1/db_verify":
            self._send_json(200, ipc_call("db_verify", timeout=90.0))
            return
        if path == "/api/v1/privesc":
            params = {k: v[0] for k, v in qp.items() if k != "token" and v}
            self._send_json(200, ipc_call("privesc_scan", params, timeout=25.0))
            return
        if path == "/api/v1/hardening":
            params = {k: v[0] for k, v in qp.items() if k != "token" and v}
            self._send_json(200, ipc_call("hardening_scan", params, timeout=25.0))
            return
        if path in ("/api/v1/twin", "/api/v1/access"):  # SECUREPC_ACCESS_ANALYTICS_PATCH_V7
            params = {k: v[0] for k, v in qp.items() if k != "token" and v}
            if str(params.get("ui_prefs_op", "")).strip().lower() == "set":
                self._send_json(405, {"ok": False, "error": "Mutating ui_prefs_op=set requires POST /api/v1/ipc_op with X-SecurePC-CSRF"})
                return
            if path == "/api/v1/access" and "access_op" not in params:
                params["access_op"] = "query"
            self._send_json(200, ipc_call("system_twin", params, timeout=20.0))
            return
        if path == "/api/v1/console_ping":  # SECUREPC_UPDATER_IPC_PATCH_V12
            ver_s = "0.0.0"
            for vf in (os.path.join(BASE_DIR, "VERSION"), "/usr/local/lib/securepc/VERSION"):
                if os.path.isfile(vf):
                    try:
                        ver_s = open(vf, "r", encoding="utf-8").readline().strip().lstrip("v")
                        break
                    except Exception:
                        pass
            self._send_json(200, {"ok": True, "console_pid": os.getpid(), "ui_version": ver_s}, set_cookie=set_ck)
            return
        if path == "/api/v1/update_check":
            updater = (
                os.path.join(SCRIPT_DIR, "securepc-update.py")
                if os.path.isfile(os.path.join(SCRIPT_DIR, "securepc-update.py"))
                else "/usr/local/lib/securepc/bin/securepc-update.py"
            )
            try:
                res = subprocess.run(
                    [sys.executable, "-I", updater, "--check", "--json"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                raw_out = (res.stdout or "").strip()
                data = json.loads(raw_out) if raw_out.startswith("{") else {"ok": False, "error": (res.stderr or raw_out or "Update check failed").strip()}
                self._send_json(200, {"ok": bool(data.get("ok")), "data": data, "error": data.get("error", "")})
            except Exception as exc:
                self._send_json(200, {"ok": False, "error": str(exc)})
            return

        # --- SecurePC v3.0.1 Endpoints (Atlas, Data Tracker, Heatmaps, LLM, Sandbox, Comms, Telemetry & Folder Picker) ---
        if path == "/api/v1/wan_probe":
            self._send_json(200, ipc_call("wan_probe", timeout=10.0))
            return
        if path == "/api/v1/atlas/countries":
            self._send_json(200, ipc_call("atlas_countries", timeout=15.0))
            return
        if path == "/api/v1/atlas/country_detail":
            self._send_json(200, ipc_call("atlas_country_detail", {"iso": qp.get("iso", ["US"])[0]}, timeout=15.0))
            return
        if path == "/api/v1/data_tracker":
            params = {k: v[0] for k, v in qp.items() if k != "token" and v}
            self._send_json(200, ipc_call("data_tracker", params, timeout=15.0))
            return
        if path == "/api/v1/heatmaps":
            params = {k: v[0] for k, v in qp.items() if k != "token" and v}
            self._send_json(200, ipc_call("heatmaps", params, timeout=15.0))
            return
        if path == "/api/v1/llm":
            self._send_json(200, ipc_call("llm_workspace", timeout=15.0))
            return
        if path == "/api/v1/llama":
            self._send_json(200, ipc_call("llama_status", timeout=10.0))
            return
        if path == "/api/v1/comms":
            self._send_json(200, ipc_call("comms_get", timeout=10.0))
            return
        if path == "/api/v1/telemetry":
            params = {k: v[0] for k, v in qp.items() if k != "token" and v}
            self._send_json(200, ipc_call("telemetry_status", params, timeout=15.0))
            return
        if path == "/api/v1/browse_dirs":
            req_dir = (qp.get("dir", [""])[0] or "").strip()
            default_shots = os.path.join(os.path.expanduser("~"), "Pictures", "SecurePC")
            cur = os.path.abspath(req_dir) if req_dir else (
                os.path.expanduser("~/Pictures") if os.path.isdir(os.path.expanduser("~/Pictures")) else os.path.expanduser("~")
            )
            if not os.path.isdir(cur):
                cur = os.path.expanduser("~")
            subdirs = []
            ggufs = []
            try:
                for entry in sorted(os.scandir(cur), key=lambda e: e.name.lower()):
                    if entry.name.startswith("."):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        subdirs.append(entry.name)
                    elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(".gguf"):
                        ggufs.append(entry.name)
            except Exception:
                pass
            self._send_json(200, {
                "ok": True,
                "data": {
                    "current": cur,
                    "parent": os.path.dirname(cur) if cur != "/" else "/",
                    "default_screenshots": default_shots,
                    "subdirs": subdirs[:200],
                    "gguf_files": ggufs[:100],
                },
            })
            return

        self._send_json(404, {"ok": False, "error": "Unknown endpoint"})

    def do_POST(self) -> None:
        if not self._valid_host_and_origin():
            self._send_json(403, {"ok": False, "error": "Invalid Host/Origin"})
            return
        parsed = urllib.parse.urlparse(self.path)
        qp = urllib.parse.parse_qs(parsed.query)
        authed, _, via_hdr_tok = self._check_auth(qp)
        if not authed:
            self._send_json(401, {"ok": False, "error": "Unauthorized"})
            return

        if parsed.path == "/api/v1/bootstrap":
            if not via_hdr_tok:
                self._send_json(403, {"ok": False, "error": "X-SecurePC-Token header required to mint bootstrap nonce"})
                return
            nonce = self.server.mint_bootstrap_nonce(ttl_s=20.0)
            self._send_json(200, {"ok": True, "nonce": nonce, "ttl_s": 20})
            return

        # AUD-06: Require explicit X-SecurePC-Token or matching X-SecurePC-CSRF header on all mutating POST calls
        if not via_hdr_tok:
            csrf_hdr = (self.headers.get("X-SecurePC-CSRF") or "").strip()
            if not (csrf_hdr and secrets.compare_digest(csrf_hdr, self.server.csrf_token)):
                self._send_json(403, {"ok": False, "error": "Missing or invalid X-SecurePC-CSRF header"})
                return

        length = int(self.headers.get("Content-Length") or "0")
        max_len = 12 * 1024 * 1024 if parsed.path == "/api/v1/save_screenshot" else 131072
        if length > max_len:
            self._send_json(413, {"ok": False, "error": "Payload too large"})
            return
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "Invalid JSON"})
            return

        if parsed.path == "/api/v1/action":
            action = str(body.get("action", "")).strip()
            args = body.get("args") or []
            if not isinstance(args, list):
                self._send_json(400, {"ok": False, "error": "args must be a list"})
                return
            res = run_admin_action(action, [str(x) for x in args])
            self._send_json(200 if res.get("ok") else 400, res)
            return

        if parsed.path == "/api/v1/ipc_op":
            op_name = str(body.get("op") or "").strip()
            allowed_ipc_mutations = {
                "llm_settings_save", "llm_set_mode", "llm_sweep", "llm_decision_override",
                "gguf_scan", "gguf_cdr", "llama_install", "llama_start", "llama_stop",
                "comms_save", "comms_test_email", "comms_test_sms", "comms_test_discord",
                "telemetry_ingest", "report_export", "emergency_lockdown",
                "system_twin",
            }
            if op_name not in allowed_ipc_mutations:
                self._send_json(403, {"ok": False, "error": f"Disallowed IPC op '{op_name}'"})
                return
            params = body.get("params") if isinstance(body.get("params"), dict) else {}
            t_out = 190.0 if op_name == "llama_install" else 45.0
            root_gated_ops = {
                "llm_settings_save", "llm_set_mode", "llm_sweep", "llm_decision_override",
                "gguf_cdr", "llama_install", "llama_start", "llama_stop",
                "comms_save", "comms_test_email", "comms_test_sms", "comms_test_discord",
                "telemetry_ingest", "report_export", "emergency_lockdown",
            }
            is_showcase = getattr(self.server, "showcase_mode", False)
            if op_name in root_gated_ops and os.geteuid() != 0 and not is_showcase:
                # Pass JSON parameters via stdin so secrets never appear in /proc/<pid>/cmdline
                res = run_admin_action("ipc-op", [op_name, "--stdin"], stdin_payload=json.dumps(params))
            else:
                res = ipc_call(op_name, params, timeout=t_out)

            # Copy exported report bundle into desktop user's ~/Documents/SecurePC-Reports as non-root user
            if op_name == "report_export" and res.get("ok") and not is_showcase:
                rep_d = res.get("data") if isinstance(res.get("data"), dict) else res
                user_rep_dir = os.path.realpath(
                    os.path.abspath(
                        os.path.expanduser(
                            str(params.get("out_dir") or os.path.join("~", "Documents", "SecurePC-Reports"))
                        )
                    )
                )
                forbidden_trees = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev", "/run", "/var")
                if not any(user_rep_dir == ft or user_rep_dir.startswith(ft + "/") for ft in forbidden_trees) and "/." not in user_rep_dir:
                    try:
                        os.makedirs(user_rep_dir, mode=0o700, exist_ok=True)
                        for k_path in ("docx_path", "html_path"):
                            src_rp = str(rep_d.get(k_path) or "")
                            if src_rp and os.path.isfile(src_rp) and not os.path.islink(src_rp) and os.access(src_rp, os.R_OK):
                                dst_rp = os.path.join(user_rep_dir, os.path.basename(src_rp))
                                if os.path.abspath(dst_rp) != os.path.abspath(src_rp) and not (os.path.lexists(dst_rp) and os.path.islink(dst_rp)):
                                    fd_r = os.open(dst_rp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
                                    with open(src_rp, "rb") as srf, os.fdopen(fd_r, "wb") as dwf:
                                        shutil.copyfileobj(srf, dwf)
                                    rep_d[k_path] = dst_rp
                        rep_d["out_dir"] = user_rep_dir
                    except Exception:
                        pass
            self._send_json(200 if res.get("ok") else 400, res)
            return

        if parsed.path == "/api/v1/save_screenshot":
            import base64
            import struct
            folder = str(body.get("folder") or os.path.join(os.path.expanduser("~"), "Pictures", "SecurePC")).strip()
            fname = os.path.basename(str(body.get("filename") or f"SecurePC-Map-{int(time.time())}.png").strip())
            fname = re.sub(r"[^A-Za-z0-9._-]", "_", fname).lstrip(".")
            if not fname:
                fname = f"SecurePC-Map-{int(time.time())}.png"
            if not fname.lower().endswith(".png"):
                fname += ".png"
            b64 = str(body.get("png_base64") or "")
            if "," in b64:
                b64 = b64.split(",", 1)[1]
            try:
                png_bytes = base64.b64decode(b64)
                if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
                    self._send_json(400, {"ok": False, "error": "Invalid PNG image payload"})
                    return
                keep_chunks = {b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND", b"sRGB", b"gAMA", b"cHRM", b"pHYs"}
                clean_png = bytearray(b"\x89PNG\r\n\x1a\n")
                pos = 8
                while pos + 8 <= len(png_bytes):
                    clen = struct.unpack("!I", png_bytes[pos : pos + 4])[0]
                    ctype = png_bytes[pos + 4 : pos + 8]
                    cend = pos + 12 + clen
                    if cend > len(png_bytes):
                        break
                    if ctype in keep_chunks:
                        clean_png.extend(png_bytes[pos:cend])
                    pos = cend
                    if ctype == b"IEND":
                        break
                abs_folder = os.path.realpath(os.path.abspath(os.path.expanduser(folder)))
                forbidden_dirs = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev", "/run")
                if any(abs_folder == fd or abs_folder.startswith(fd + "/") for fd in forbidden_dirs) or "/." in abs_folder:
                    self._send_json(403, {"ok": False, "error": "Refusing to save screenshot into protected system or hidden directory"})
                    return
                os.makedirs(abs_folder, mode=0o755, exist_ok=True)
                out_p = os.path.join(abs_folder, fname)
                if os.path.lexists(out_p) and os.path.islink(out_p):
                    self._send_json(400, {"ok": False, "error": "Refusing symlink overwrite"})
                    return
                fd_png = os.open(out_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
                with os.fdopen(fd_png, "wb") as wf:
                    wf.write(bytes(clean_png))
                self._send_json(200, {"ok": True, "path": out_p, "bytes": len(clean_png)})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"Failed to save screenshot: {exc}"})
            return

        self._send_json(404, {"ok": False, "error": "Unknown endpoint"})


def main() -> int:
    ap = argparse.ArgumentParser(description="SecurePC Offline Localhost Forensic Web Console")
    ap.add_argument("--port", type=int, default=18443)
    ap.add_argument("--print-url", action="store_true")
    ap.add_argument("--showcase", action="store_true", help="Run isolated synthetic RFC 5737 showcase backend (zero host telemetry)")
    args = ap.parse_args()

    showcase_cleanup = None
    if args.showcase or os.environ.get("SECUREPC_SHOWCASE") == "1":
        import tempfile
        sys.path.insert(0, SCRIPT_DIR)
        from securepc_db import SecurePCForensicDB
        from securepc_ipc import SecurePCIPCServer
        from securepc_pqc_crypto import SecurePCPQCVault
        from securepc_showcase import get_showcase_bundle

        sc_td = tempfile.TemporaryDirectory(prefix="spc_showcase_")
        sc_dir = sc_td.name
        global SOCK_PATH
        SOCK_PATH = os.path.join(sc_dir, "control.sock")
        sc_conf = os.path.join(sc_dir, "etc")
        sc_logs = os.path.join(sc_dir, "logs")
        os.makedirs(sc_conf, mode=0o700, exist_ok=True)
        os.makedirs(sc_logs, mode=0o700, exist_ok=True)
        with open(os.path.join(sc_conf, "allowlist-domains.txt"), "w", encoding="utf-8") as wf:
            wf.write("security.ubuntu.com # added=2026-12-14 08:00:00 | note=Ubuntu Security Updates\napi.github.com # added=2026-12-14 08:00:00 | note=GitHub Release Verification\n")
        with open(os.path.join(sc_conf, "allowlist-ips.txt"), "w", encoding="utf-8") as wf:
            wf.write("198.51.100.10/32 # added=2026-12-14 08:00:00 | port=443 | note=SOC Bastion API\n")
        with open(os.path.join(sc_conf, "ignore-rules.json"), "w", encoding="utf-8") as wf:
            json.dump([{"id": "ign-demo01", "scope": "PROC_TARGET", "process": "systemd-timesyncd", "target": "ntp.ubuntu.com", "target_kind": "DOMAIN", "port": "123", "added": "2026-12-14 08:00:00", "note": "Routine NTP clock sync"}], wf)
        sc_ver = "3.0.2"
        vf_p = os.path.join(BASE_DIR, "VERSION")
        if os.path.isfile(vf_p):
            try:
                with open(vf_p, "r", encoding="utf-8") as _vf:
                    sc_ver = _vf.readline().strip() or sc_ver
            except Exception:
                pass
        with open(os.path.join(sc_logs, "securepc-app.log"), "w", encoding="utf-8") as wf:
            wf.write(
                f"[2026-12-14 08:00:01 UTC] [INFO] [monitor] SecurePC v{sc_ver} CNSA 2.0 daemon initialized (nftables + NFQUEUE)\n"
                "[2026-12-14 08:00:02 UTC] [INFO] [pqc:vault] Sealed SQLCipher DEK & OS Telemetry DEK with Hybrid ML-KEM-1024 + X448 (mlock active)\n"
                "[2026-12-14 08:00:04 UTC] [INFO] [llama:sandbox] Verified non-root llama.cpp sandbox account (nobody UID 65534, PR_SET_NO_NEW_PRIVS=1)\n"
                "[2026-12-14 08:00:08 UTC] [INFO] [discord:connect] Connected Private Discord Bot 'SecurePC-Sentinel' on locked channel\n"
                "[2026-12-14 08:01:12 UTC] [ERROR] [tripwire:22] Blocked outbound TCP/22 to public endpoint relay-stage.bad-adnet.example (77.88.55.66:22); dispatched TLS alert\n"
            )

        sc_vault = SecurePCPQCVault(os.path.join(sc_dir, "keys"))
        sc_vault.ensure_initialized()
        sc_db = SecurePCForensicDB(os.path.join(sc_dir, "events.db"), vault=sc_vault)
        bundle = get_showcase_bundle()
        for ev in bundle["live_events"] + bundle["lan_events"]:
            sc_db.insert_event(ev)
        sc_db.seal_checkpoint(force=True)

        sc_ipc = SecurePCIPCServer(
            sock_path=SOCK_PATH,
            db=sc_db,
            vault=sc_vault,
            lists_dir=os.path.join(BASE_DIR, "lists"),
            conf_dir=sc_conf,
            unread_log_path=os.path.join(sc_logs, "unread-alerts.log"),
            unread_non_us_path=os.path.join(sc_logs, "unread-non-us.log"),
            version=sc_ver,
            state_root_dir=os.path.join(sc_dir, "state"),
            showcase_mode=True,
        )
        # Seed showcase LLM & Comms state so LLM tabs, decisions, Discovery Map & sealed Settings pills render richly
        llm_e = sc_ipc._get_llm_engine()
        llm_e.save_settings({
            "activate_llm": True,
            "connection_type": "EMBEDDED_GGUF",
            "gguf_path": "/var/lib/securepc/models/Qwen2.5-3B-Instruct-Q4_K_M.clean.gguf",
            "gguf_port": 11435,
            "gguf_gpu_layers": 99,
            "gguf_ctx_size": 8192,
            "auto_interval_minutes": 5,
            "cloud_api_key": "showcase-sealed-pqc-token",
        })
        llm_e.mode = "AUTO"
        llm_e.director_briefing = (
            "Correlated 4-sub-agent sweep across 6 external flows, 2 LAN/Docker sockets, and 6 active Linux ELF binaries. "
            "All system binaries (/opt/google/chrome/chrome, /usr/lib/firefox/firefox, /usr/bin/ssh) passed dpkg manifest digest "
            "and /proc/pid/maps .so verification. Contained 2 threats: outbound TCP/22 Public-Port Tripwire to relay-stage.bad-adnet.example "
            "and ad-malvertising SNI callout to pixel-sync.adtrack-cdn.example."
        )
        llm_e.agents = {
            "director": {"name": "Forensics Director", "status": "ONLINE", "summary": "AUTO sweep active (5m interval) · 2 threats contained"},
            "sub_web": {"name": "Web & External Traffic", "status": "ALERT", "summary": "Blocked 1 malvertising SNI & 1 Public-Port Tripwire"},
            "sub_proc": {"name": "Services & Processes", "status": "VERIFIED", "summary": "6 active network daemons/PIDs unmasked via systemd"},
            "sub_binary": {"name": "Binary Hash & Signatures", "status": "VERIFIED", "summary": "6/6 ELF binaries match dpkg manifest digests (0 rogue .so)"},
            "sub_lan": {"name": "Local IP & Port Traffic", "status": "ACTIVE", "summary": "LAN SSH 192.168.50.20:22 permitted & logged; Docker bridge clean"},
        }
        llm_e.binary_verifications = [
            {"pid": 2840, "binary": "/opt/google/chrome/chrome", "package_name": "google-chrome-stable", "installed_at": "2026-12-01 14:20:00Z", "suspicious_module_count": 0, "trust_verdict": "VERIFIED_OS_PACKAGE", "trust_tone": "emerald", "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
            {"pid": 3120, "binary": "/usr/lib/firefox/firefox", "package_name": "firefox", "installed_at": "2026-11-28 09:15:00Z", "suspicious_module_count": 0, "trust_verdict": "VERIFIED_OS_PACKAGE", "trust_tone": "emerald", "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"},
            {"pid": 3812, "binary": "/usr/bin/ssh", "package_name": "openssh-client", "installed_at": "2026-11-15 18:05:00Z", "suspicious_module_count": 0, "trust_verdict": "VERIFIED_OS_PACKAGE", "trust_tone": "emerald", "sha256": "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d"},
            {"pid": 4912, "binary": "/usr/bin/curl", "package_name": "curl", "installed_at": "2026-11-15 18:05:00Z", "suspicious_module_count": 0, "trust_verdict": "VERIFIED_OS_PACKAGE", "trust_tone": "amber", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        ]
        llm_e.decisions = [
            {"id": "llm-demo-1", "ts_iso": "2026-12-14T08:01:12Z", "ts_epoch": time.time() - 44, "verb": "BLOCK_DOMAIN", "target": "relay-stage.bad-adnet.example", "severity": "CRITICAL", "status": "BLOCKED", "ignored": False, "reason": "Outbound TCP/22 Public-Port Tripwire triggered from curl (PID 4912) to Moscow endpoint."},
            {"id": "llm-demo-2", "ts_iso": "2026-12-14T08:00:45Z", "ts_epoch": time.time() - 75, "verb": "BLOCK_DOMAIN", "target": "pixel-sync.adtrack-cdn.example", "severity": "HIGH", "status": "BLOCKED", "ignored": False, "reason": "Cross-origin malvertising iframe callout blocked via NFQUEUE TLS SNI filter."},
            {"id": "llm-demo-3", "ts_iso": "2026-12-14T08:00:20Z", "ts_epoch": time.time() - 110, "verb": "FLAG_SUSPICIOUS", "target": "mirror.eu-central.example", "severity": "LOW", "status": "FLAGGED", "ignored": False, "reason": "Non-FVEY package mirror in Frankfurt (DE); packagekitd ELF digest verified clean."},
        ]
        llm_e.discovery_map = llm_e._build_discovery_map(bundle["live_events"], llm_e.binary_verifications, "")

        comms_e = sc_ipc._get_comms_engine()
        comms_e.save_settings({
            "tripwire_enabled": True,
            "email_enabled": True,
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_sender": "soc-alerts@corp.example",
            "smtp_recipients": "secops@corp.example",
            "smtp_app_token": "abcd efgh ijkl mnop",
            "sms_voice_enabled": True,
            "telephony_provider": "twilio",
            "telephony_account_sid": "AC00000000000000000000000000000000",
            "telephony_auth_token": "showcase_telephony_secret",
            "google_voice_caller_id": "+12025550199",
            "preset_sms_numbers": "+12025550144",
            "preset_call_numbers": "+12025550144, +12025550175",
            "discord_channel_id": "1200000000000000000",
            "allowed_discord_user_ids": "900000000000000001",
            "discord_bot_token": "showcase_discord_secret",
            "discord_enabled": False,
        })
        comms_e._runtime["discord_state"] = "CONNECTED"
        comms_e._runtime["discord_bot_user"] = "SecurePC-Sentinel"
        comms_e._runtime["email_last_status"] = "SENT_TLS"
        comms_e._runtime["tripwire_blocks"] = 1

        tel_db = sc_ipc._get_telemetry_db()
        if tel_db:
            tel_db.seal_records([
                {"channel": "PRIV_AUTH", "source": "auth.log", "message": "sudo: analyst : TTY=pts/0 ; USER=root ; COMMAND=/usr/local/bin/securepc status"},
                {"channel": "FIREWALL", "source": "nftables", "message": "[SECUREPC-BLK:TRIPWIRE] OUT=eth0 DST=77.88.55.66 DPT=22 PROTO=TCP"},
                {"channel": "MAC_LSM", "source": "systemd-journald", "message": "apparmor=\"STATUS\" operation=\"profile_load\" name=\"securepc-llama-sandbox\""},
                {"channel": "REMOTE_SSH", "source": "auth.log", "message": "sshd[1840]: Accepted publickey for analyst from 192.168.50.20 port 54122 ssh2"},
            ])

        for ev in bundle["live_events"]:
            sc_ipc._recent_events.appendleft(ev)
        for lev in bundle["lan_events"]:
            sc_ipc._recent_lan.appendleft(lev)
            sc_ipc._record_lan_peer_unlocked(lev)
        sc_ipc.start()
        showcase_cleanup = (sc_ipc, sc_db, sc_td)

    cache_dir = os.path.join(os.path.expanduser("~"), ".cache", "securepc")
    token_file = os.path.join(cache_dir, "console.token")
    csrf_file = os.path.join(cache_dir, "console.csrf")
    port_file = os.path.join(cache_dir, "console.port")
    token = load_or_create_token(token_file)
    csrf_token = load_or_create_token(csrf_file)

    port = args.port
    srv = None
    # Retry primary requested port first across hot-swap window so open browser windows never drift ports
    primary_tries = [port] * 12 + [port + 1, port + 2, 0]
    for idx_try, candidate in enumerate(primary_tries):
        try:
            srv = ConsoleServer(("127.0.0.1", candidate), ConsoleHandler, token=token, csrf_token=csrf_token)
            port = srv.server_address[1]
            break
        except OSError:
            if idx_try < 11:
                time.sleep(0.18)
            continue
    if srv is None:
        sys.stderr.write("ERROR: Unable to bind localhost console server.\n")
        return 1
    srv.showcase_mode = bool(showcase_cleanup)

    with open(port_file, "w", encoding="utf-8") as pf:
        pf.write(str(port) + "\n")
    os.chmod(port_file, 0o600)

    url = f"http://127.0.0.1:{port}/?token={token}"
    if args.print_url:
        print(url, flush=True)
    else:
        print(f"SecurePC Offline Forensic Console listening on http://127.0.0.1:{port}/", flush=True)
        print(f"Authenticated URL: {url}", flush=True)

    def _graceful_stop(_signum, _frame):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _graceful_stop)
    signal.signal(signal.SIGINT, _graceful_stop)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
