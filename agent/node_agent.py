#!/usr/bin/env python3
"""Amnezia Dashboard node agent (stdlib only). Runs on a remote server that hosts AmneziaWG interfaces.

Env: AGENT_TOKEN (required), AGENT_PORT (default 8787), AGENT_CERT / AGENT_KEY (TLS, omit for plain HTTP in dev),
     AWG_CONF_DIR (default /etc/amnezia/amneziawg), AWG_DRY_RUN=1 (tests)
"""
import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import ssl
import subprocess
import time

TOKEN = os.environ.get("AGENT_TOKEN", "")
PORT = int(os.environ.get("AGENT_PORT", "8787"))
CONF_DIR = os.environ.get("AWG_CONF_DIR", "/etc/amnezia/amneziawg")
DRY = os.environ.get("AWG_DRY_RUN") == "1"
NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,15}$")
VERSION = "1"


def run(cmd, timeout=60):
    if DRY:
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def name_of(a):
    n = str(a.get("name", ""))
    if not NAME_RE.match(n):
        raise ValueError("bad interface name")
    return n


def op_info(a):
    out_if, ip = "eth0", ""
    try:
        o = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"dev (\S+)", o)
        s = re.search(r"src (\S+)", o)
        out_if, ip = (m.group(1) if m else out_if), (s.group(1) if s else "")
    except Exception:
        pass
    return {"version": VERSION, "hostname": socket.gethostname(), "out_iface": out_if, "pub_ip": ip,
            "load": os.getloadavg()[0] if hasattr(os, "getloadavg") else 0}


def op_write_conf(a):
    n = name_of(a)
    os.makedirs(CONF_DIR, exist_ok=True)
    p = os.path.join(CONF_DIR, n + ".conf")
    with open(p + ".tmp", "w") as f:
        f.write(a["text"])
    os.chmod(p + ".tmp", 0o600)
    os.replace(p + ".tmp", p)
    return True


def op_is_up(a):
    n = name_of(a)
    if DRY:
        return os.path.exists(os.path.join(CONF_DIR, n + ".conf"))
    return run(["awg", "show", n]).returncode == 0


def _svc(action):
    def f(a):
        n = name_of(a)
        if action == "up":
            r = run(["systemctl", "enable", "--now", "awg-quick@" + n], 90)
        elif action == "down":
            r = run(["systemctl", "disable", "--now", "awg-quick@" + n], 90)
        else:
            r = run(["systemctl", "restart", "awg-quick@" + n], 90)
        return {"ok": r.returncode == 0, "msg": (r.stderr or r.stdout).strip()}
    return f


def op_syncconf(a):
    n = name_of(a)
    if DRY:
        return {"ok": True, "msg": ""}
    r = run(["bash", "-c", 'awg syncconf "$0" <(awg-quick strip "$0")', n])
    return {"ok": r.returncode == 0, "msg": (r.stderr or r.stdout).strip()}


def op_dump(a):
    n = name_of(a)
    if DRY:
        return ""
    r = run(["awg", "show", n, "dump"])
    return r.stdout if r.returncode == 0 else ""


def op_journal(a):
    n = name_of(a)
    if DRY:
        return ""
    return run(["journalctl", "-u", "awg-quick@" + n, "-n", str(int(a.get("n", 25))), "--no-pager"]).stdout


def op_delete_conf(a):
    n = name_of(a)
    try:
        os.remove(os.path.join(CONF_DIR, n + ".conf"))
    except OSError:
        pass
    return True


OPS = {"info": op_info, "write_conf": op_write_conf, "is_up": op_is_up, "up": _svc("up"), "down": _svc("down"),
       "restart": _svc("restart"), "syncconf": op_syncconf, "dump": op_dump, "journal": op_journal,
       "delete_conf": op_delete_conf}


class H(http.server.BaseHTTPRequestHandler):
    server_version = "node"

    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(min(n, 4_000_000))
            ts = self.headers.get("X-Ts", "0")
            want = hmac.new(TOKEN.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            if self.path != "/rpc" or not TOKEN or not hmac.compare_digest(want, self.headers.get("X-Sig", "")) \
                    or abs(time.time() - int(ts)) > 60:
                return self.reply(401, {"ok": False, "error": "unauthorized"})
            j = json.loads(body)
            fn = OPS.get(j.get("op"))
            if not fn:
                return self.reply(400, {"ok": False, "error": "unknown op"})
            return self.reply(200, {"ok": True, "result": fn(j.get("args") or {})})
        except Exception as e:
            return self.reply(500, {"ok": False, "error": str(e)})

    def do_GET(self):
        self.reply(404, {"ok": False})


if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("AGENT_TOKEN is required")
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), H)
    if os.environ.get("AGENT_CERT"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.environ["AGENT_CERT"], os.environ["AGENT_KEY"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
