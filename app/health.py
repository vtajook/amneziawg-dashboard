"""Health center + per-account diagnose, with safe one-click fixes."""
import os
import shutil
import subprocess
import time

import backup
import core
import db
import engine
import nodes


def _c(cid, name, status, detail="", fix=""):
    return {"id": cid, "name": name, "status": status, "detail": detail, "fix": fix}


def _cmd_ok(*cmd):
    try:
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=15)
    except Exception:
        return None


def run_checks():
    out = []
    dry = engine.DRY
    for b in ("awg", "awg-quick", "amneziawg-go"):
        out.append(_c("bin_" + b, b, "ok" if (dry or shutil.which(b)) else "fail", "" if (dry or shutil.which(b)) else "not installed, run install.sh --rebuild-engine"))
    try:
        fwd = open("/proc/sys/net/ipv4/ip_forward").read().strip() == "1"
    except OSError:
        fwd = dry
    out.append(_c("ip_forward", "IPv4 forwarding", "ok" if fwd else "fail", "" if fwd else "disabled, users have no internet", "" if fwd else "ip_forward"))
    import core
    ek = core.engine_kind()
    out.append(_c("engine", "Engine", "ok" if (dry or ek == "kernel") else "warn",
                  "kernel module (fast)" if ek == "kernel" else "userspace amneziawg-go: uses much more CPU. Run install.sh, option 6, to build the kernel module"))
    du = shutil.disk_usage("/")
    pct = round(du.used * 100 / du.total)
    out.append(_c("disk", "Disk", "ok" if pct < 90 else "warn", "%d%% used" % pct))
    try:
        db.set_setting("health_ping", int(time.time()))
        out.append(_c("db", "Database", "ok"))
    except Exception as e:
        out.append(_c("db", "Database", "fail", str(e)))
    if backup.tg_ready():
        try:
            import urllib.request
            urllib.request.urlopen("https://api.telegram.org/bot%s/getMe" % db.get_setting("tg_token"), timeout=6).read()
            out.append(_c("tg", "Telegram", "ok"))
        except Exception as e:
            out.append(_c("tg", "Telegram", "warn", "unreachable: %s" % e))
    nat = ""
    if not dry:
        r = _cmd_ok("iptables-save", "-t", "nat")
        nat = r.stdout if r else ""
    for iface in db.all_ifaces():
        label = "%s%s" % (iface["node"]["name"] + "/" if iface.get("node") else "", iface["name"])
        iid = iface["id"]
        up = engine.is_up(iface)
        out.append(_c("up%d" % iid, label + " running", "ok" if (up or not iface["enabled"]) else "fail",
                      "" if up else ("stopped" if not iface["enabled"] else "not running"), "" if (up or not iface["enabled"]) else "restart:%d" % iid))
        if not iface["enabled"]:
            continue
        if not iface.get("node") and not dry and os.path.isfile(engine.conf_path(iface["name"])):
            t = core.now()
            peers = [p for p in db.q("SELECT * FROM peers WHERE interface_id=? ORDER BY id", (iid,)) if core.peer_state(p, t) == "active"]
            same = open(engine.conf_path(iface["name"])).read() == engine.render_server_conf(iface, peers)
            out.append(_c("conf%d" % iid, label + " config matches panel", "ok" if same else "warn", "" if same else "config file differs from the panel database", "" if same else "apply:%d" % iid))
        if not iface.get("node") and not dry:
            import ipaddress
            net = str(ipaddress.ip_interface(iface["address"]).network)
            has = ("-s %s" % net) in nat and "MASQUERADE" in nat
            out.append(_c("nat%d" % iid, label + " NAT rule", "ok" if has else "fail", "" if has else "MASQUERADE rule missing, users connect but have no internet", "" if has else "restart:%d" % iid))
        dups = db.q("SELECT ip, COUNT(*) c FROM peers WHERE interface_id=? GROUP BY ip HAVING c>1", (iid,))
        if dups:
            out.append(_c("dup%d" % iid, label + " duplicate IPs", "fail", ", ".join(d["ip"] for d in dups)))
    for n in db.q("SELECT * FROM nodes WHERE enabled=1"):
        try:
            info = nodes.rpc(n, "info", timeout=6)
            ok = int(info.get("version", 1)) >= 2
            out.append(_c("node%d" % n["id"], "node " + n["name"], "ok" if ok else "warn", "" if ok else "old agent, rerun install.sh --node to update"))
            h = nodes.rpc(n, "health", timeout=10) if ok else {}
            if h and not h.get("ip_forward", True):
                out.append(_c("nodefwd%d" % n["id"], "node %s forwarding" % n["name"], "fail", "ip_forward is off", "nodefwd:%d" % n["id"]))
        except RuntimeError as e:
            out.append(_c("node%d" % n["id"], "node " + n["name"], "fail", str(e)))
    return out


def fix(code):
    kind, _, arg = code.partition(":")
    if kind == "ip_forward":
        if engine.DRY:
            return True, "dry-run"
        r = subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], capture_output=True, text=True)
        return r.returncode == 0, r.stderr.strip()
    if kind == "restart":
        return engine.restart(db.get_iface(int(arg)))
    if kind == "apply":
        return core.sync_iface(int(arg))
    if kind == "nodefwd":
        n = db.q("SELECT * FROM nodes WHERE id=?", (int(arg),), one=True)
        nodes.rpc(n, "fix", what="ip_forward")
        return True, ""
    return False, "unknown fix"


def diagnose_peer(p):
    """Return [(status, text)] explaining why an account may not work."""
    out = []
    iface = db.get_iface(p["interface_id"])
    st = core.peer_state(p)
    if st != "active":
        out.append(("fail", "state is %s, the account is blocked on the server" % st))
    if p["private_key"] and engine.pub_from_private(p["private_key"]) != p["public_key"]:
        out.append(("fail", "private/public key mismatch, use New keys"))
    if not engine.is_up(iface):
        out.append(("fail", "interface %s is not running" % iface["name"]))
    elif st == "active" and not engine.DRY:
        d = engine.dump(iface)
        if p["public_key"] not in d:
            out.append(("warn", "account is active but not loaded on the interface, run Health center -> fix"))
    if not (iface["endpoint_host"] or iface["pub_ip"]):
        out.append(("fail", "interface has no endpoint host/IP"))
    ep = engine.endpoint_for(iface, p)
    try:
        port = int(ep.rsplit(":", 1)[1])
        if not (p.get("endpoint_override") or "").strip() and port not in engine.allowed_ports(iface):
            out.append(("fail", "client port %d is not open on the interface (add it to extra ports)" % port))
    except ValueError:
        pass
    t = core.now()
    if not p["last_handshake"]:
        out.append(("warn", "never connected. Check the app config, try config type Standard, port %s and that the ISP does not block it" % ep.rsplit(":", 1)[-1]))
    elif t - p["last_handshake"] > 3600:
        out.append(("warn", "last connection was %d min ago" % ((t - p["last_handshake"]) // 60)))
    if p.get("strikes"):
        out.append(("warn", "used from several devices, %d penalties so far" % p["strikes"]))
    if p["quota_bytes"] and core.used(p) > 0.9 * p["quota_bytes"]:
        out.append(("warn", "volume is above 90%"))
    if not iface.get("node") and not engine.DRY:
        out += _server_checks(iface, p)
    if not any(s != "ok" for s, _ in out):
        out.append(("ok", "no problem found"))
    return out


def _sh(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return str(e)


def _server_checks(iface, p):
    """Checks on this server that explain 'connecting forever' / 'connected but nothing loads'."""
    out = []
    host = (iface["endpoint_host"] or "").strip()
    addrs = _sh("ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1")
    if host and host.replace(".", "").isdigit():
        if host in addrs.split():
            out.append(("ok", "endpoint IP %s is configured on this server" % host))
        else:
            out.append(("fail", "endpoint IP %s is NOT configured on this server (it has: %s). "
                                "Add it to the server network (netplan) or use one of these IPs" % (host, " ".join(addrs.split()))))
    port = int(iface["listen_port"])
    if (":%d " % port) in _sh("ss -lunH"):
        out.append(("ok", "UDP %d is listening" % port))
    else:
        out.append(("fail", "nothing listens on UDP %d (interface not running?)" % port))
    if _sh("sysctl -n net.ipv4.ip_forward").strip() != "1":
        out.append(("fail", "ip_forward is off, run: sysctl -w net.ipv4.ip_forward=1"))
    if "MASQUERADE" not in _sh("iptables -t nat -S POSTROUTING"):
        out.append(("fail", "no NAT (MASQUERADE) rule, restart the interface"))
    # live probe: does anything arrive on the port, and from where?
    if shutil.which("tcpdump"):
        cap = _sh("timeout 8 tcpdump -ni any -c 20 udp port %d 2>/dev/null" % port, timeout=12)
        srcs = sorted({ln.split(" > ")[0].split()[-1].rsplit(".", 1)[0] for ln in cap.splitlines() if " > " in ln and " IP " in ln})
        lines = len([ln for ln in cap.splitlines() if " IP " in ln])
        if lines:
            out.append(("ok", "packets arriving on UDP %d in 8 s: %d (from %s)" % (port, lines, ", ".join(srcs[:6]))))
        else:
            out.append(("fail", "no packet reached UDP %d in 8 s. Turn the app on and run this again; if still none, "
                                "the ISP or the datacenter blocks this IP/port" % port))
    dump = _sh("awg show %s" % iface["name"])
    seg = dump.split("peer: " + p["public_key"])
    if len(seg) > 1:
        info = seg[1].split("peer: ")[0].strip()
        out.append(("ok" if "latest handshake" in info else "warn", "server view of this account: " + " | ".join(x.strip() for x in info.splitlines() if x.strip())))
    rt = _sh("ip route get 1.1.1.1").split("\n")[0]
    out.append(("ok", "route: " + rt.strip()))
    return out
