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
VERSION = "3"


def run(cmd, timeout=60):
    if DRY:
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def name_of(a):
    n = str(a.get("name", ""))
    if not NAME_RE.match(n):
        raise ValueError("bad interface name")
    return n


def engine_kind():
    """'kernel' (fast, in-kernel module) or 'userspace' (amneziawg-go)."""
    return "kernel" if os.path.exists("/sys/module/amneziawg") else "userspace"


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
            "load": os.getloadavg()[0] if hasattr(os, "getloadavg") else 0, "engine": engine_kind(), "cores": os.cpu_count()}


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


BLOCK_SCRIPT = r"""
set -e
ipset create ad_block hash:net family inet maxelem 400000 -exist
ipset create ad_block_new hash:net family inet maxelem 400000 -exist
ipset flush ad_block_new
ipset restore -exist < "$1"
ipset swap ad_block_new ad_block
ipset destroy ad_block_new
iptables -N AD_BLOCK 2>/dev/null || true
iptables -F AD_BLOCK
iptables -A AD_BLOCK -m set --match-set ad_block dst -j DROP
iptables -C FORWARD -i awg+ -j AD_BLOCK 2>/dev/null || iptables -I FORWARD 1 -i awg+ -j AD_BLOCK
"""


def op_block_apply(a):
    cidrs = [c for c in a.get("cidrs", []) if re.fullmatch(r"[0-9./]{7,18}", str(c))]
    if DRY:
        return {"count": len(cidrs)}
    path = "/tmp/ad_block.restore"
    with open(path, "w") as f:
        f.write("".join("add ad_block_new %s\n" % c for c in cidrs))
    r = subprocess.run(["bash", "-c", BLOCK_SCRIPT, "x", path], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip())
    return {"count": len(cidrs)}


def op_fix(a):
    what = a.get("what")
    if what == "ip_forward":
        r = run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        return {"ok": r.returncode == 0}
    raise ValueError("unknown fix")


def op_health(a):
    out = {"ip_forward": False, "awg": bool(subprocess.run(["which", "awg"], capture_output=True).returncode == 0),
           "awg_go": bool(subprocess.run(["which", "amneziawg-go"], capture_output=True).returncode == 0)}
    try:
        out["ip_forward"] = open("/proc/sys/net/ipv4/ip_forward").read().strip() == "1"
    except OSError:
        pass
    if not DRY:
        r = run(["iptables-save", "-t", "nat"])
        out["nat"] = r.stdout
    return out


def _police(rate):
    rate = float(rate)
    burst_kb = max(64, int(rate * 1000 / 8 * 0.15))
    return "action police rate %dkbit burst %dk mtu 64k drop" % (int(round(rate * 1000)), burst_kb)


def op_ratelimit(a):
    """Stepped fair-use limit: {name, limits: {ip: mbit}} (empty = remove all)."""
    import ipaddress
    n = name_of(a)
    limits = a.get("limits") or {}
    if DRY:
        return {"limited": len(limits)}
    subprocess.run(["tc", "qdisc", "del", "dev", n, "clsact"], capture_output=True, timeout=15)
    if not limits:
        return {"limited": 0}
    L = ["qdisc add dev %s clsact" % n,
         "filter add dev %s egress prio 10 handle 1: protocol ip u32 divisor 256" % n,
         "filter add dev %s egress prio 10 protocol ip u32 ht 800:: match ip dst 0.0.0.0/0 hashkey mask 0x000000ff at 16 link 1:" % n,
         "filter add dev %s ingress prio 10 handle 1: protocol ip u32 divisor 256" % n,
         "filter add dev %s ingress prio 10 protocol ip u32 ht 800:: match ip src 0.0.0.0/0 hashkey mask 0x000000ff at 12 link 1:" % n]
    for raw, rate in list(limits.items())[:20000]:
        try:
            ip = ipaddress.ip_address(str(raw).split("/")[0])
            r = max(0.5, min(10000.0, float(rate)))
        except (ValueError, TypeError):
            continue
        if ip.version != 4:
            continue
        b = format(int(ip) & 0xff, "x")
        L.append("filter add dev %s egress prio 10 protocol ip u32 ht 1:%s: match ip dst %s/32 %s" % (n, b, ip, _police(r)))
        L.append("filter add dev %s ingress prio 10 protocol ip u32 ht 1:%s: match ip src %s/32 %s" % (n, b, ip, _police(r)))
    r = subprocess.run(["tc", "-force", "-batch", "-"], input="\n".join(L) + "\n", capture_output=True, text=True, timeout=120)
    err = (r.stderr or "").strip()
    if r.returncode != 0 or err:
        raise RuntimeError(err[:300] or "tc failed")
    return {"limited": len(limits)}


def op_netstat(a):
    """Byte counters of interfaces {name: [rx, tx]} for live speed."""
    out = {}
    for n in a.get("names") or []:
        if not NAME_RE.match(str(n)):
            continue
        try:
            base = "/sys/class/net/%s/statistics/" % n
            out[n] = [int(open(base + "rx_bytes").read()), int(open(base + "tx_bytes").read())]
        except (OSError, ValueError):
            pass
    return {"ts": time.time(), "c": out}


OPS = {"netstat": op_netstat, "ratelimit": op_ratelimit, "info": op_info, "write_conf": op_write_conf, "is_up": op_is_up, "up": _svc("up"), "down": _svc("down"),
       "restart": _svc("restart"), "syncconf": op_syncconf, "dump": op_dump, "journal": op_journal,
       "delete_conf": op_delete_conf, "block_apply": op_block_apply, "fix": op_fix, "health": op_health}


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
