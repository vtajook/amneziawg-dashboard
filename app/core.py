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
import trafficctl

GB = 1024 ** 3
_recent = defaultdict(lambda: deque(maxlen=64))  # peer_id -> (ts, ip)
_monitor_started = False


def now():
    return int(time.time())


# ---------------------------------------------------------------- peer state
_group_over = set()


def refresh_groups():
    """Groups (multi-location subscriptions) share one volume; mark groups over quota."""
    global _group_over
    rows = db.q("""SELECT s.id, s.quota_bytes q, COALESCE(SUM(p.used_rx+p.used_tx),0) u FROM subs s
                   LEFT JOIN peers p ON p.sub_id=s.id GROUP BY s.id""")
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
    if p["quota_bytes"] and (p["used_rx"] + p["used_tx"]) >= p["quota_bytes"]:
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
                 endpoint_override="", plan_id=0, sync=True, cfg_type="", is_test=0):
    iface = db.get_iface(iface_id)
    if not iface:
        raise ValueError("interface not found")
    used = {r["ip"] for r in db.q("SELECT ip FROM peers WHERE interface_id=?", (iface_id,))}
    out, t = [], now()
    days = int(days or 0)
    for name in names:
        ip = engine.alloc_ip(iface["address"], used)
        used.add(ip)
        priv = engine.gen_private()
        row = dict(interface_id=iface_id, name=name, note=note, owner_id=owner_id, ip=ip, private_key=priv,
                   public_key=engine.pub_from_private(priv), psk=engine.gen_psk(), token=secrets.token_urlsafe(18),
                   created=t, expire_at=0 if (start_on_connect or not days) else t + days * 86400,
                   duration_days=days if start_on_connect else 0, start_on_connect=1 if (start_on_connect and days) else 0,
                   quota_bytes=_quota(gb), endpoint_override=endpoint_override, plan_id=plan_id, cfg_type=cfg_type, is_test=is_test)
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
        db.x("UPDATE peers SET used_rx=0, used_tx=0, flagged=0, blocked_until=0, strikes=0 WHERE id=?", (pid,))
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
    ipaddress.ip_interface(row["address"])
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


def _tick_iface(iface, t, mode, su_ips, su_window):
    if not iface["enabled"]:
        return
    if not engine.is_up(iface):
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


def server_info():
    info = {}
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
            _alerts()
            if time.time() - last_clean > 3600:
                last_clean = time.time()
                cleanup_expired()
        except Exception as e:  # keep the loop alive
            print("monitor error:", e, flush=True)
        time.sleep(int(os.environ.get("AD_INTERVAL", "15")))


def start_monitor():
    global _monitor_started
    if not _monitor_started:
        _monitor_started = True
        threading.Thread(target=_loop, daemon=True).start()
        import bot
        bot.start()


def stats(owner_id=None):
    t = now()
    peers = db.q("SELECT * FROM peers" + (" WHERE owner_id=%d" % owner_id if owner_id else ""))
    st = defaultdict(int)
    for p in peers:
        st[peer_state(p, t)] += 1
        st["traffic"] += p["used_rx"] + p["used_tx"]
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
    s["used"] = sum(p["used_rx"] + p["used_tx"] for p in ms)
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
