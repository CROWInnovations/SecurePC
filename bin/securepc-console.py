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


def run_admin_action(action: str, args: list[str]) -> dict[str, Any]:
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
    timeout_s = 180 if action in ("update", "update-force") else 60
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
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
            if set_ck and ("boot" in qp):
                # Consume single-use bootstrap nonce and redirect cleanly to '/' with HttpOnly cookies
                self.send_response(302)
                self.send_header("Location", "/")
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
                "/usr/local/lib/securepc/bin/securepc-update.py"
                if os.path.isfile("/usr/local/lib/securepc/bin/securepc-update.py")
                else os.path.join(SCRIPT_DIR, "securepc-update.py")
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
        if length > 65536:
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

        self._send_json(404, {"ok": False, "error": "Unknown endpoint"})


def main() -> int:
    ap = argparse.ArgumentParser(description="SecurePC Offline Localhost Forensic Web Console")
    ap.add_argument("--port", type=int, default=18443)
    ap.add_argument("--print-url", action="store_true")
    args = ap.parse_args()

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
