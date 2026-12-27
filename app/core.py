import ipaddress
import os
import re
import secrets
import shutil
import threading
import time
from collections import defaultdict, deque

import backup
import db
import engine
import fairuse
import trafficctl

GB = 1024 ** 3
_recent = defaultdict(lambda: deque(maxlen=64))  # peer_id -> (ts, ip)
_monitor_started = False


def now():
    return int(time.time())


# ---------------------------------------------------------------- usage counting
_um = {"ts": 0, "mode": "download"}


def usage_mode():
    """'download' = only traffic sent to the user counts (default), 'total' = download + upload."""
    if time.time() - _um["ts"] > 15:
        m = db.get_setting("usage_mode", "download")
        _um.update(ts=time.time(), mode=m if m in ("download", "total") else "download")
    return _um["mode"]


def used(p):
    # server side: rx = received from the user (upload), tx = sent to the user (download)
    return int(p["used_tx"] or 0) if usage_mode() == "download" else int(p["used_rx"] or 0) + int(p["used_tx"] or 0)


# ---------------------------------------------------------------- live state (filled by the monitor, read by pages)
_up = {}          # iface_id -> (is_up, ts)
_rates = {}       # iface_id -> (down_bps, up_bps, ts)


def iface_up(iface, max_age=60):
    """Interface state from the monitor cache (no slow node call on every page)."""
    v = _up.get(iface["id"])
    if v and time.time() - v[1] < max_age:
        return v[0]
    up = engine.is_up(iface)
    _up[iface["id"]] = (up, time.time())
    return up


_ctr = {}         # iface_id -> (rx_bytes, tx_bytes, ts) last counter sample
_live = {}        # iface_id -> (down_bps, up_bps, ts) speed from interface counters
_peer_rate = {}   # peer_id -> (down_bps, up_bps, ts) from the monitor


def _sample_counters(ifaces):
    """Read interface byte counters (this server: /sys, nodes: one call per node)."""
    import nodes
    now_t = time.time()
    by_node, out = {}, {}
    for i in ifaces:
        if i.get("node"):
            by_node.setdefault(i["node_id"], (i["node"], []))[1].append(i)
            continue
        try:
            base = "/sys/class/net/%s/statistics/" % i["name"]
            out[i["id"]] = (int(open(base + "rx_bytes").read()), int(open(base + "tx_bytes").read()), now_t)
        except (OSError, ValueError):
            pass
    for node, its in by_node.values():
        try:
            r = nodes.rpc(node, "netstat", timeout=4, names=[i["name"] for i in its])
            for i in its:
                v = (r.get("c") or {}).get(i["name"])
                if v:
                    out[i["id"]] = (int(v[0]), int(v[1]), now_t)
        except (RuntimeError, AttributeError):
            pass
    for iid, (rx, tx, ts) in out.items():
        prev = _ctr.get(iid)
        if prev and ts - prev[2] >= 1.5:
            el = ts - prev[2]
            drx, dtx = rx - prev[0], tx - prev[1]
            if drx >= 0 and dtx >= 0:     # counters reset when the interface restarts
                # server side: tx = sent to users (download), rx = from users (upload)
                _live[iid] = (int(dtx * 8 / el), int(drx * 8 / el), ts)
            _ctr[iid] = (rx, tx, ts)
        elif not prev:
            _ctr[iid] = (rx, tx, ts)


_last_sample = {"ts": 0.0}


def net_rates(max_age=2.0):
    """Live user traffic in bit/s from interface counters: local, nodes, total -> [download, upload]."""
    ifs = [i for i in db.all_ifaces() if i["enabled"]]
    if time.time() - _last_sample["ts"] >= max_age:
        _last_sample["ts"] = time.time()
        _sample_counters(ifs)
    t = time.time()
    out = {"local": [0, 0], "nodes": [0, 0]}
    for i in ifs:
        r = _live.get(i["id"]) or _rates.get(i["id"])
        if not r or t - r[2] > 120:
            continue
        k = "nodes" if i.get("node_id") else "local"
        out[k][0] += r[0]
        out[k][1] += r[1]
    out["total"] = [out["local"][0] + out["nodes"][0], out["local"][1] + out["nodes"][1]]
    return out


# ---------------------------------------------------------------- peer state
_group_over = set()


def refresh_groups():
    """Groups (multi-location subscriptions) share one volume; mark groups over quota."""
    global _group_over
    col = "p.used_tx" if usage_mode() == "download" else "p.used_rx+p.used_tx"
    rows = db.q("""SELECT s.id, s.quota_bytes q, COALESCE(SUM(%s),0) u FROM subs s
                   LEFT JOIN peers p ON p.sub_id=s.id GROUP BY s.id""" % col)
    _group_over = {r["id"] for r in rows if r["q"] and r["u"] >= r["q"]}


def peer_state(p, t=None):
    t = t or now()
    if not p["enabled"]:
        return "disabled"
    if p.get("sub_id") and p["sub_id"] in _group_over:
        return "quota"
    if p.get("blocked_until", 0) > t or p["flagged"] == 1:
        return "flagged"
    if p["expire_at"] and t > p["expire_at"]:
        return "expired"
    if p["quota_bytes"] and used(p) >= p["quota_bytes"]:
        return "quota"
    return "active"


def sync_iface(iface_id):
    refresh_groups()
    iface = db.get_iface(iface_id)
    if not iface:
        return False, "no such interface"
    t = now()
    peers = [p for p in db.q("SELECT * FROM peers WHERE interface_id=? ORDER BY id", (iface_id,)) if peer_state(p, t) == "active"]
    return engine.apply(iface, peers)


# ---------------------------------------------------------------- peers
def _quota(gb):
    try:
        return int(float(gb) * GB) if gb else 0
    except (TypeError, ValueError):
        return 0


def create_peers(iface_id, names, owner_id, days=0, gb=0, start_on_connect=False, note="",
                 endpoint_override="", plan_id=0, sync=True, cfg_type="", is_test=0, hours=0, mb=0):
    """days + hours = time limit (hours are for short test accounts, e.g. 2h);
    mb (if > 0) overrides gb for small volumes such as a 50 MB test."""
    iface = db.get_iface(iface_id)
    if not iface:
        raise ValueError("interface not found")
    used = {r["ip"] for r in db.q("SELECT ip FROM peers WHERE interface_id=?", (iface_id,))}
    out, t = [], now()
    days = int(days or 0)
    try:
        hours = max(0.0, float(hours or 0))
    except (TypeError, ValueError):
        hours = 0.0
    secs = days * 86400 + int(round(hours * 3600))
    quota = int(float(mb) * 1048576) if mb and float(mb) > 0 else _quota(gb)
    if hours and start_on_connect:      # an hour-based account always starts now
        start_on_connect = False
    for name in names:
        ip = engine.alloc_ip(iface["address"], used)
        used.add(ip)
        priv = engine.gen_private()
        row = dict(interface_id=iface_id, name=name, note=note, owner_id=owner_id, ip=ip, private_key=priv,
                   public_key=engine.pub_from_private(priv), psk=engine.gen_psk(), token=secrets.token_urlsafe(18),
                   created=t, expire_at=0 if (start_on_connect or not secs) else t + secs,
                   duration_days=days if start_on_connect else 0, start_on_connect=1 if (start_on_connect and days) else 0,
                   quota_bytes=quota, endpoint_override=endpoint_override, plan_id=plan_id, cfg_type=cfg_type, is_test=is_test)
        cols = ",".join(row)
        row["id"] = db.x("INSERT INTO peers(%s) VALUES(%s)" % (cols, ",".join("?" * len(row))), tuple(row.values()))
        out.append(row)
    if sync:
        sync_iface(iface_id)
    return out


def renew_peer(pid, days=0, gb=None, reset_usage=True):
    p = db.q("SELECT * FROM peers WHERE id=?", (pid,), one=True)
    if not p:
        raise ValueError("peer not found")
    t, days = now(), int(days or 0)
    if days:
        if p["start_on_connect"] and not p["expire_at"]:
            db.x("UPDATE peers SET duration_days=? WHERE id=?", (days, pid))
        else:
            base = max(t, p["expire_at"] or 0)
            db.x("UPDATE peers SET expire_at=? WHERE id=?", (base + days * 86400, pid))
    if gb is not None:  # None = keep current volume, 0 = unlimited
        db.x("UPDATE peers SET quota_bytes=? WHERE id=?", (_quota(gb), pid))
    if reset_usage:
        db.x("UPDATE peers SET used_rx=0, used_tx=0, flagged=0, blocked_until=0, strikes=0, fu_anchor=?, fu_idx=0, fu_base=0 WHERE id=?", (t, pid))
    sync_iface(p["interface_id"])


def delete_peer(pid):
    p = db.q("SELECT * FROM peers WHERE id=?", (pid,), one=True)
    if p:
        db.x("DELETE FROM peers WHERE id=?", (pid,))
        sync_iface(p["interface_id"])


def regen_peer_keys(pid):
    p = db.q("SELECT * FROM peers WHERE id=?", (pid,), one=True)
    priv = engine.gen_private()
    db.x("UPDATE peers SET private_key=?, public_key=?, psk=?, token=?, flagged=0 WHERE id=?",
         (priv, engine.pub_from_private(priv), engine.gen_psk(), secrets.token_urlsafe(18), pid))
    sync_iface(p["interface_id"])


# ---------------------------------------------------------------- interfaces
def next_iface_name():
    taken = {i["name"] for i in db.all_ifaces()}
    n = 0
    while "awg%d" % n in taken or os.path.exists(engine.conf_path("awg%d" % n)):
        n += 1
    return "awg%d" % n


def next_free_subnet():
    used = [ipaddress.ip_interface(i["address"]).network for i in db.all_ifaces()]
    for second in range(9, 250):
        cand = ipaddress.ip_network("10.%d.0.0/20" % second)
        if not any(cand.overlaps(u) for u in used):
            return "%s/20" % (cand.network_address + 1)
    return "10.200.0.1/20"


def create_interface(f):
    profile = f.get("profile", "v31")
    node_id = int(f.get("node_id") or 0)
    node = db.q("SELECT * FROM nodes WHERE id=?", (node_id,), one=True) if node_id else None
    if node_id and not node:
        raise ValueError("node not found")
    if node:
        import nodes
        info = nodes.rpc(node, "info")
        out_if, ip = info["out_iface"], info["pub_ip"]
    else:
        out_if, ip = engine.detect_network()
    priv = engine.gen_private()
    port = int(f.get("listen_port") or 443)
    row = dict(name=f.get("name") or next_iface_name(), listen_port=port,
               address=f.get("address") or next_free_subnet(),
               endpoint_host=f.get("endpoint_host") or ip, endpoint_port=int(f.get("endpoint_port") or port),
               dns=f.get("dns") or "1.1.1.1", mtu=int(f.get("mtu") or 1380),
               out_iface=f.get("out_iface") or out_if, pub_ip=f.get("pub_ip", ip), extra_ports=f.get("extra_ports", "53,3478"),
               private_key=priv, public_key=engine.pub_from_private(priv), profile=profile,
               params=__import__("json").dumps(engine.gen_params(profile)),
               sig_preset=f.get("sig_preset", "standard"), sig_value=f.get("sig_value", ""), enabled=1, node_id=node_id)
    _check_subnet_free(row["address"])
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", row["name"]):
        raise ValueError("bad interface name")
    iid = db.x("INSERT INTO interfaces(%s) VALUES(%s)" % (",".join(row), ",".join("?" * len(row))), tuple(row.values()))
    iface = db.get_iface(iid)
    try:
        engine.write_conf(iface, [])
    except RuntimeError as e:
        db.x("DELETE FROM interfaces WHERE id=?", (iid,))
        raise ValueError(str(e))
    ok, msg = engine.up(iface)
    return iid, ok, msg


def _check_subnet_free(cidr, skip_id=None):
    """Interface subnets must not overlap (two interfaces giving out the same IPs breaks routing)."""
    net = ipaddress.ip_interface(cidr).network
    if net.prefixlen < 16 or net.prefixlen > 29:
        raise ValueError("subnet must be between /16 and /29 (default /20 = 4094 users)")
    for i in db.all_ifaces():
        if i["id"] != skip_id and ipaddress.ip_interface(i["address"]).network.overlaps(net):
            raise ValueError("subnet overlaps %s (%s)" % (i["name"], i["address"]))


def import_interface(name):
    path = engine.conf_path(name)
    iface, peers = engine.parse_conf(path)
    shutil.copy(path, path + ".bak-" + str(now()))
    params = {k: iface[k] for k in engine.PARAM_ORDER if k in iface}
    profile = "v31" if any(k in params for k in ("S3", "S4", "HeaderProtectionKey")) else "classic"
    postup = iface.get("PostUp", "")
    m = re.search(r"-o (\S+)", postup)
    out_if, ip = engine.detect_network()
    priv = iface["PrivateKey"]
    port = int(iface.get("ListenPort", 443))
    row = dict(name=name, listen_port=port, address=iface["Address"].split(",")[0].strip(), endpoint_host=ip,
               endpoint_port=port, dns="1.1.1.1", mtu=1380, out_iface=m.group(1) if m else out_if, pub_ip=ip,
               extra_ports="", private_key=priv, public_key=engine.pub_from_private(priv), profile=profile,
               params=__import__("json").dumps(params), sig_preset="standard", sig_value="", enabled=1)
    iid = db.x("INSERT INTO interfaces(%s) VALUES(%s)" % (",".join(row), ",".join("?" * len(row))), tuple(row.values()))
    t = now()
    for p in peers:
        ipv = p.get("AllowedIPs", "").split(",")[0].split("/")[0].strip()
        if not ipv or not p.get("PublicKey"):
            continue
        if db.q("SELECT id FROM peers WHERE public_key=?", (p["PublicKey"],), one=True):
            continue
        db.x("INSERT INTO peers(interface_id,name,owner_id,ip,private_key,public_key,psk,token,created) VALUES(?,?,?,?,?,?,?,?,?)",
             (iid, p.get("name") or "peer-" + ipv, 1, ipv, "", p["PublicKey"], p.get("PresharedKey", ""), secrets.token_urlsafe(18), t))
    sync_iface(iid)
    return iid, len(peers)


def delete_interface(iid):
    iface = db.get_iface(iid)
    engine.down(iface)
    db.x("DELETE FROM peers WHERE interface_id=?", (iid,))
    db.x("DELETE FROM interfaces WHERE id=?", (iid,))
    if iface.get("node"):
        try:
            import nodes
            nodes.rpc(iface["node"], "delete_conf", name=iface["name"])
        except RuntimeError:
            pass
        return
    try:
        os.remove(engine.conf_path(iface["name"]))
    except OSError:
        pass


def move_interface(iid, node_id):
    """Move an interface (keys, obfuscation params, all users) to another server: a node, or 0 = this server.
    The new copy is started first; the old one is stopped only after the new one is up."""
    import nodes
    iface = db.get_iface(iid)
    if not iface:
        raise ValueError("interface not found")
    node_id = int(node_id or 0)
    if node_id == int(iface.get("node_id") or 0):
        raise ValueError("the interface is already there")
    node = db.q("SELECT * FROM nodes WHERE id=?", (node_id,), one=True) if node_id else None
    if node_id and not node:
        raise ValueError("node not found")
    if node:
        info = nodes.rpc(node, "info", timeout=10)
        out_if, ip = info["out_iface"], info["pub_ip"]
    else:
        out_if, ip = engine.detect_network()
    for other in db.all_ifaces():
        if other["id"] != iid and int(other.get("node_id") or 0) == node_id and (
                other["name"] == iface["name"] or other["listen_port"] == iface["listen_port"]):
            raise ValueError("%s already uses this name or port there" % other["name"])
    old = dict(iface)
    new = dict(iface, node_id=node_id, node=node, out_iface=out_if, pub_ip=ip)
    if not iface.get("endpoint_host") or iface.get("endpoint_host") == iface.get("pub_ip"):
        new["endpoint_host"] = iface.get("endpoint_host") or ip   # keep the old endpoint: users' configs stay the same
    t = now()
    peers = [p for p in db.q("SELECT * FROM peers WHERE interface_id=? ORDER BY id", (iid,)) if peer_state(p, t) == "active"]
    try:
        engine.write_conf(new, peers)
    except RuntimeError as e:
        raise ValueError("could not write the config there: %s" % e)
    ok, m = engine.up(new)
    if not ok or not engine.is_up(new):
        engine.down(new)
        raise ValueError("could not start it there: %s" % (m or "not running"))
    db.x("UPDATE interfaces SET node_id=?, out_iface=?, pub_ip=? WHERE id=?", (node_id, out_if, ip, iid))
    db.x("UPDATE peers SET last_rx=0, last_tx=0 WHERE interface_id=?", (iid,))   # new server counters start at 0
    engine.down(old)
    try:
        if old.get("node"):
            nodes.rpc(old["node"], "delete_conf", name=old["name"])
            nodes.rpc(old["node"], "ratelimit", name=old["name"], limits={})
        else:
            os.replace(engine.conf_path(old["name"]), engine.conf_path(old["name"]) + ".moved-%d" % t)
    except (RuntimeError, OSError):
        pass
    _up.pop(iid, None)
    _rates.pop(iid, None)
    _last_tick.pop(iid, None)
    fairuse._state["applied"].pop((int(old.get("node_id") or 0), old["name"]), None)
    return node["name"] if node else "local"


# ---------------------------------------------------------------- monitor
def monitor_tick():
    t = now()
    refresh_groups()
    mode = db.get_setting("single_user", "off")
    su_ips = int(db.get_setting("su_ips", "3"))
    su_window = int(db.get_setting("su_window", "600"))
    for iface in db.all_ifaces():
        try:
            _tick_iface(iface, t, mode, su_ips, su_window)
        except Exception as e:
            print("monitor %s: %s" % (iface["name"], e), flush=True)


_last_tick = {}


def _tick_iface(iface, t, mode, su_ips, su_window):
    if not iface["enabled"]:
        _up[iface["id"]] = (False, time.time())
        return
    up = engine.is_up(iface)
    _up[iface["id"]] = (up, time.time())
    if not up:
        if not engine.DRY or iface.get("node"):
            engine.write_conf(iface, [p for p in db.q("SELECT * FROM peers WHERE interface_id=?", (iface["id"],)) if peer_state(p, t) == "active"])
            engine.up(iface)
        return
    d = engine.dump(iface)
    peers = db.q("SELECT * FROM peers WHERE interface_id=?", (iface["id"],))
    upd = []
    tot_rx = tot_tx = 0
    for p in peers:
        s = d.get(p["public_key"])
        if s:
            drx = s["rx"] - p["last_rx"] if s["rx"] >= p["last_rx"] else s["rx"]
            dtx = s["tx"] - p["last_tx"] if s["tx"] >= p["last_tx"] else s["tx"]
            pt = _peer_rate.get(p["id"])
            if pt and time.time() - pt[2] > 1:
                el = time.time() - pt[2]
                _peer_rate[p["id"]] = (int(dtx * 8 / el), int(drx * 8 / el), time.time())
            else:
                _peer_rate[p["id"]] = (0, 0, time.time())
            p["used_rx"] += drx
            p["used_tx"] += dtx
            tot_rx += drx
            tot_tx += dtx
            p["last_rx"], p["last_tx"] = s["rx"], s["tx"]
            if s["handshake"]:
                p["last_handshake"] = s["handshake"]
            if s["endpoint"]:
                p["last_endpoint"] = s["endpoint"]
                ipx = s["endpoint"].rsplit(":", 1)[0]
                rec = _recent[p["id"]]
                if not rec or rec[-1][1] != ipx:
                    rec.append((t, ipx))
            if p["start_on_connect"] and not p["expire_at"] and s["handshake"] and p["duration_days"]:
                p["expire_at"] = t + p["duration_days"] * 86400
                p["start_on_connect"] = 0
            if mode != "off" and not p["flagged"] and p["blocked_until"] <= t:
                ips = {ip for ts, ip in _recent[p["id"]] if ts >= t - su_window}
                if len(ips) >= su_ips:
                    if mode == "disable":
                        ladder = [int(x) for x in (db.get_setting("su_penalty", "10,60,360") or "10").split(",") if x.strip().isdigit()] or [10]
                        p["blocked_until"] = t + ladder[min(p["strikes"], len(ladder) - 1)] * 60
                        p["strikes"] += 1
                        _recent[p["id"]].clear()
                        db.audit("system", "single-user-block", "%s strike %d" % (p["name"], p["strikes"]), p["id"])
                    else:
                        p["flagged"] = 2
        upd.append((p["used_rx"], p["used_tx"], p["last_rx"], p["last_tx"], p["last_handshake"],
                    p["last_endpoint"], p["expire_at"], p["start_on_connect"], p["flagged"], p["blocked_until"], p["strikes"], p["id"]))
    db.xmany("UPDATE peers SET used_rx=?,used_tx=?,last_rx=?,last_tx=?,last_handshake=?,last_endpoint=?,expire_at=?,start_on_connect=?,flagged=?,blocked_until=?,strikes=? WHERE id=?", upd)
    prev = _last_tick.get(iface["id"])
    _last_tick[iface["id"]] = time.time()
    if prev and time.time() - prev > 1:
        el = time.time() - prev
        _rates[iface["id"]] = (int(tot_tx * 8 / el), int(tot_rx * 8 / el), time.time())
    if tot_rx or tot_tx:
        day = time.strftime("%Y-%m-%d")
        db.x("INSERT INTO traffic_daily(day,iface_id,rx,tx) VALUES(?,?,?,?) ON CONFLICT(day,iface_id) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx",
             (day, iface["id"], tot_rx, tot_tx))
    want = {p["public_key"] for p in peers if peer_state(p, t) == "active"}
    if (not engine.DRY or iface.get("node")) and want != set(d):
        sync_iface(iface["id"])


def cleanup_expired():
    days = int(db.get_setting("auto_delete_days", "0") or 0)
    if not days:
        return
    t = now()
    for p in db.q("SELECT id, name, interface_id FROM peers WHERE expire_at>0 AND expire_at<?", (t - days * 86400,)):
        db.x("DELETE FROM peers WHERE id=?", (p["id"],))
        db.audit("system", "auto-delete", p["name"])


def engine_kind():
    """'kernel' (fast, in-kernel module) or 'userspace' (amneziawg-go)."""
    return "kernel" if os.path.exists("/sys/module/amneziawg") else "userspace"


def server_info():
    info = {"engine": engine_kind(), "cores": os.cpu_count()}
    try:
        info["load"] = os.getloadavg()[0]
        mem = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
        info["mem_pct"] = round(100 - mem["MemAvailable"] * 100 / mem["MemTotal"])
        du = shutil.disk_usage("/")
        info["disk_pct"] = round(du.used * 100 / du.total)
        info["uptime_h"] = round(float(open("/proc/uptime").read().split()[0]) / 3600)
    except Exception:
        pass
    return info


_iface_seen = {}


def _alerts():
    if not backup.tg_ready() or db.get_setting("tg_alerts", "1") != "1":
        return
    for iface in db.all_ifaces():
        if not iface["enabled"]:
            continue
        up = engine.is_up(iface)
        prev = _iface_seen.get(iface["id"])
        _iface_seen[iface["id"]] = up
        if prev is not None and prev != up:
            where = iface["node"]["name"] if iface.get("node") else "local"
            backup.tg_send("%s %s/%s %s" % ("✅" if up else "🔴", where, iface["name"], "is up" if up else "is DOWN"))


def _loop():
    last_clean = 0
    while True:
        try:
            monitor_tick()
            backup.scheduled_tick()
            trafficctl.tick()
            fairuse.tick()
            net_rates(max_age=5)          # keeps the live speed warm
            _alerts()
            if time.time() - last_clean > 3600:
                last_clean = time.time()
                cleanup_expired()
        except Exception as e:  # keep the loop alive
            print("monitor error:", e, flush=True)
        time.sleep(int(os.environ.get("AD_INTERVAL", "10")))


def repair_params():
    """Interfaces made by older versions could carry S3/S4 below 12 with header protection,
    which every AmneziaWG engine and app refuses (client error: wgTurnOn -1). Fix and restart."""
    import json
    for i in db.all_ifaces():
        params = i["params"]
        if not isinstance(params, dict):
            try:
                params = json.loads(params or "{}")
            except ValueError:
                continue
        params = dict(params)
        if engine.fix_params(params):
            db.x("UPDATE interfaces SET params=? WHERE id=?", (json.dumps(params), i["id"]))
            print("repaired obfuscation params of", i["name"], flush=True)
            try:
                sync_iface(i["id"])
                engine.restart(db.get_iface(i["id"]))
            except Exception as e:
                print("repair restart failed:", i["name"], e, flush=True)


def start_monitor():
    global _monitor_started
    if not _monitor_started:
        _monitor_started = True
        threading.Thread(target=repair_params, daemon=True).start()
        threading.Thread(target=_loop, daemon=True).start()
        import bot
        bot.start()


def stats(owner_id=None):
    t = now()
    peers = db.q("SELECT * FROM peers" + (" WHERE owner_id=%d" % owner_id if owner_id else ""))
    st = defaultdict(int)
    for p in peers:
        st[peer_state(p, t)] += 1
        st["traffic"] += used(p)
        if p["last_handshake"] and t - p["last_handshake"] < 180:
            st["online"] += 1
    st["total"] = len(peers)
    return dict(st)


def price_for(user, days, gb):
    """Reseller price from the reseller's own price list (month / per GB / extra month)."""
    months = max(1, -(-int(days or 30) // 30))
    if not gb:
        return user["price_month"] * months
    return int(round(float(gb) * user["price_gb"])) + (months - 1) * user["price_extra_month"]


def delete_expired(iface_id=None, owner_id=None):
    t = now()
    sql, args = "SELECT * FROM peers WHERE expire_at>0 AND expire_at<?", [t]
    if iface_id:
        sql += " AND interface_id=?"
        args.append(iface_id)
    if owner_id:
        sql += " AND owner_id=?"
        args.append(owner_id)
    rows = db.q(sql, args)
    if rows:
        backup.make_backup("before-delete-expired")
    ifs = set()
    for p in rows:
        db.x("DELETE FROM peers WHERE id=?", (p["id"],))
        ifs.add(p["interface_id"])
    for i in ifs:
        sync_iface(i)
    return len(rows)


def traffic_summary():
    rows = db.q("SELECT day, SUM(rx) rx, SUM(tx) tx FROM traffic_daily GROUP BY day ORDER BY day")
    by = {r["day"]: r["rx"] + r["tx"] for r in rows}
    today = time.strftime("%Y-%m-%d")
    days = [time.strftime("%Y-%m-%d", time.localtime(time.time() - i * 86400)) for i in range(29, -1, -1)]
    series = [by.get(d, 0) for d in days]
    return {"today": by.get(today, 0), "yesterday": by.get(days[-2], 0), "week": sum(series[-7:]), "month": sum(series),
            "total": sum(by.values()), "days": days, "series": series}


# ---------------------------------------------------------------- groups (multi-location subscription, shared volume/time)
def create_group(owner_id, iface_ids, name, days=0, gb=0, note="", cfg_type="", endpoint_override=""):
    t = now()
    token = secrets.token_urlsafe(18)
    sid = db.x("INSERT INTO subs(token,name,owner_id,quota_bytes,expire_at,created) VALUES(?,?,?,?,?,?)",
               (token, name, owner_id, _quota(gb), t + int(days) * 86400 if days else 0, t))
    for iid in iface_ids:
        iface = db.get_iface(iid)
        ps = create_peers(iid, ["%s-%s" % (name, iface["name"])], owner_id, 0, 0, False, note, endpoint_override, 0,
                          sync=False, cfg_type=cfg_type)
        db.x("UPDATE peers SET sub_id=?, expire_at=? WHERE id=?", (sid, t + int(days) * 86400 if days else 0, ps[0]["id"]))
    for iid in iface_ids:
        sync_iface(iid)
    return sid


def group_members(sid):
    return db.q("SELECT * FROM peers WHERE sub_id=? ORDER BY id", (sid,))


def _sync_members(sid):
    for i in {p["interface_id"] for p in group_members(sid)}:
        sync_iface(i)


def renew_group(sid, days=0, gb=None, reset_usage=True):
    s = db.q("SELECT * FROM subs WHERE id=?", (sid,), one=True)
    exp = s["expire_at"]
    if days:
        exp = max(now(), exp or 0) + int(days) * 86400
    quota = _quota(gb) if gb is not None else s["quota_bytes"]
    db.x("UPDATE subs SET expire_at=?, quota_bytes=? WHERE id=?", (exp, quota, sid))
    db.x("UPDATE peers SET expire_at=? WHERE sub_id=?", (exp, sid))
    if reset_usage:
        db.x("UPDATE peers SET used_rx=0, used_tx=0, flagged=0, blocked_until=0, strikes=0 WHERE sub_id=?", (sid,))
    _sync_members(sid)


def set_group_enabled(sid, on):
    db.x("UPDATE subs SET enabled=? WHERE id=?", (1 if on else 0, sid))
    db.x("UPDATE peers SET enabled=? WHERE sub_id=?", (1 if on else 0, sid))
    _sync_members(sid)


def delete_group(sid):
    ifs = {p["interface_id"] for p in group_members(sid)}
    db.x("DELETE FROM peers WHERE sub_id=?", (sid,))
    db.x("DELETE FROM subs WHERE id=?", (sid,))
    for i in ifs:
        sync_iface(i)


def group_view(s):
    ms = group_members(s["id"])
    t = now()
    for p in ms:
        p["used"] = used(p)
    s["used"] = sum(p["used"] for p in ms)
    s["members"] = ms
    s["days_left"] = int((s["expire_at"] - t) / 86400) if s["expire_at"] else None
    if not s["enabled"]:
        s["state"] = "disabled"
    elif s["expire_at"] and t > s["expire_at"]:
        s["state"] = "expired"
    elif s["quota_bytes"] and s["used"] >= s["quota_bytes"]:
        s["state"] = "quota"
    else:
        s["state"] = "active"
    s["online"] = any(p["last_handshake"] and t - p["last_handshake"] < 180 for p in ms)
    return s
