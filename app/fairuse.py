"""Stepped fair-use speed limit.

The more a user downloads, the lower the speed: e.g. after 70 GB -> 3 Mbit/s,
after 100 GB -> 2, after 130 GB -> 1.5. Counted per 30-day month of the
account (default) or over the whole plan (steps x months). Applied with tc
police per user IP on the AmneziaWG interface, on this server and on nodes.
"""
import ipaddress
import json
import subprocess
import time

import db
import engine
import nodes

GB = 1024 ** 3
MONTH = 30 * 86400
DEFAULT_TIERS = [{"gb": 70, "mbit": 3}, {"gb": 100, "mbit": 2}, {"gb": 130, "mbit": 1.5}]
_state = {"last": 0, "limited": [], "err": "", "applied": {}}


# ---------------------------------------------------------------- settings
def clean_tiers(raw):
    out = {}
    for t in raw or []:
        try:
            gb, mb = float(t.get("gb")), float(t.get("mbit"))
        except (TypeError, ValueError, AttributeError):
            continue
        if gb > 0 and mb >= 0.5:
            out[round(gb, 2)] = round(min(mb, 10000.0), 2)
    return [{"gb": g, "mbit": out[g]} for g in sorted(out)][:6]


def settings():
    try:
        tiers = clean_tiers(json.loads(db.get_setting("fu_tiers", "") or "null") or DEFAULT_TIERS)
    except ValueError:
        tiers = list(DEFAULT_TIERS)
    mode = db.get_setting("fu_mode", "monthly")
    return {"enabled": db.get_setting("fu_enabled", "1") == "1",
            "mode": mode if mode in ("monthly", "plan") else "monthly",
            "tiers": tiers or list(DEFAULT_TIERS)}


def save(enabled, mode, tiers):
    tiers = clean_tiers(tiers)
    if not tiers:
        raise ValueError("each step needs GB > 0 and a speed of at least 0.5 Mbit/s")
    db.set_setting("fu_enabled", "1" if enabled else "0")
    db.set_setting("fu_mode", mode if mode in ("monthly", "plan") else "monthly")
    db.set_setting("fu_tiers", json.dumps(tiers))
    _state["last"] = 0          # apply on the next monitor round
    return settings()


_gq = {"ts": 0, "ids": set()}


def _group_has_quota(sid):
    """Multi-location subscriptions with a shared volume count as volume plans."""
    if time.time() - _gq["ts"] > 30:
        _gq.update(ts=time.time(), ids={r["id"] for r in db.q("SELECT id FROM subs WHERE quota_bytes>0")})
    return sid in _gq["ids"]


def rate_for(used_bytes, mult, tiers):
    rate = None
    for t in tiers:
        if used_bytes >= t["gb"] * GB * mult:
            rate = t["mbit"]
    return rate


# ---------------------------------------------------------------- counting
def _anchor(p):
    if p.get("fu_anchor"):
        return int(p["fu_anchor"])
    if p.get("expire_at") and p.get("duration_days"):
        return int(p["expire_at"]) - int(p["duration_days"]) * 86400
    return int(p.get("created") or time.time())


def plan_months(p, anchor):
    if not p.get("expire_at"):
        return 1
    return max(1, int(round((int(p["expire_at"]) - anchor) / MONTH)))


def month_usage(p, used, t):
    """(usage in the current 30-day month, month index, changed db values or None)."""
    anchor = _anchor(p)
    idx = max(0, int((t - anchor) // MONTH))
    base = int(p.get("fu_base") or 0)
    fi = p.get("fu_idx")
    fi = -1 if fi is None else int(fi)
    if fi != idx or used < base:
        # new month (or usage was reset): count from here. Month 1 counts from zero.
        base = 0 if (idx == 0 or used < base) else used
        return used - base, idx, (anchor, idx, base)
    upd = (anchor, idx, base) if not p.get("fu_anchor") else None
    return used - base, idx, upd


# ---------------------------------------------------------------- tc
def _police(rate):
    rate = float(rate)
    burst_kb = max(64, int(rate * 1000 / 8 * 0.15))   # ~150 ms of traffic
    return "action police rate %dkbit burst %dk mtu 64k drop" % (int(round(rate * 1000)), burst_kb)


def tc_script(dev, limits):
    """tc batch lines: police each IP both ways (egress = download, ingress = upload).
    IPv4 uses a u32 hash on the last address byte so hundreds of users stay cheap."""
    if not limits:
        return []
    L = ["qdisc add dev %s clsact" % dev,
         "filter add dev %s egress prio 10 handle 1: protocol ip u32 divisor 256" % dev,
         "filter add dev %s egress prio 10 protocol ip u32 ht 800:: match ip dst 0.0.0.0/0 hashkey mask 0x000000ff at 16 link 1:" % dev,
         "filter add dev %s ingress prio 10 handle 1: protocol ip u32 divisor 256" % dev,
         "filter add dev %s ingress prio 10 protocol ip u32 ht 800:: match ip src 0.0.0.0/0 hashkey mask 0x000000ff at 12 link 1:" % dev]
    for raw in sorted(limits):
        try:
            ip = ipaddress.ip_address(str(raw).split("/")[0])
            pol = _police(limits[raw])
        except (ValueError, TypeError):
            continue
        if ip.version != 4:
            continue
        b = format(int(ip) & 0xff, "x")
        L.append("filter add dev %s egress prio 10 protocol ip u32 ht 1:%s: match ip dst %s/32 %s" % (dev, b, ip, pol))
        L.append("filter add dev %s ingress prio 10 protocol ip u32 ht 1:%s: match ip src %s/32 %s" % (dev, b, ip, pol))
    return L


def apply_local(dev, limits):
    if engine.DRY:
        return True, ""
    subprocess.run(["tc", "qdisc", "del", "dev", dev, "clsact"], capture_output=True, timeout=15)
    lines = tc_script(dev, limits)
    if not lines:
        return True, ""
    r = subprocess.run(["tc", "-force", "-batch", "-"], input="\n".join(lines) + "\n",
                       capture_output=True, text=True, timeout=120)
    err = (r.stderr or "").strip()
    return r.returncode == 0 and not err, err[:300]


def _has_clsact(dev):
    if engine.DRY:
        return True
    try:
        return "clsact" in subprocess.run(["tc", "qdisc", "show", "dev", dev], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return False


# ---------------------------------------------------------------- monitor hook
def tick(force=False):
    import core
    t = int(time.time())
    if not force and t - _state["last"] < 60:
        return
    _state["last"] = t
    s = settings()
    limited, errs, upd = [], [], []
    for iface in db.all_ifaces():
        limits = {}
        if s["enabled"] and iface["enabled"]:
            for p in db.q("SELECT * FROM peers WHERE interface_id=?", (iface["id"],)):
                if core.peer_state(p, t) != "active":
                    continue
                if p["quota_bytes"] or (p.get("sub_id") and _group_has_quota(p["sub_id"])):
                    continue          # volume plans are never speed-limited, only unlimited ones
                u = core.used(p)
                if s["mode"] == "plan":
                    anchor = _anchor(p)
                    months = plan_months(p, anchor)
                    counted, month_no, ch = u, None, None
                    rate = rate_for(u, months, s["tiers"])
                else:
                    counted, idx, ch = month_usage(p, u, t)
                    months, month_no = plan_months(p, ch[0] if ch else _anchor(p)), idx + 1
                    rate = rate_for(counted, 1, s["tiers"])
                if ch:
                    upd.append((ch[0], ch[1], ch[2], p["id"]))
                if rate is None:
                    continue
                limits[p["ip"]] = rate
                limited.append({"id": p["id"], "name": p["name"], "iface": iface["name"],
                                "node": iface["node"]["name"] if iface.get("node") else "",
                                "counted_gb": round(counted / GB, 1), "total_gb": round(u / GB, 1),
                                "month_no": month_no, "months": months, "rate": rate})
        key = (iface.get("node_id") or 0, iface["name"])
        want = frozenset(limits.items())
        prev = _state["applied"].get(key)
        if iface.get("node"):
            if prev and prev[0] == want and t - prev[1] < 600:
                continue
            try:
                nodes.rpc(iface["node"], "ratelimit", timeout=60, name=iface["name"], limits=limits)
                _state["applied"][key] = (want, t)
            except RuntimeError as e:
                errs.append("%s/%s: %s" % (iface["node"]["name"], iface["name"], e))
        else:
            if prev and prev[0] == want and (not limits or _has_clsact(iface["name"])):
                continue
            ok, m = apply_local(iface["name"], limits)
            if ok:
                _state["applied"][key] = (want, t)
            else:
                errs.append("%s: %s" % (iface["name"], m))
    if upd:
        db.xmany("UPDATE peers SET fu_anchor=?, fu_idx=?, fu_base=? WHERE id=?", upd)
    _state["limited"] = sorted(limited, key=lambda d: -d["counted_gb"])
    _state["err"] = "; ".join(errs)


def status():
    return {"limited": _state["limited"], "err": _state["err"], "checked": _state["last"]}


def limited_ids():
    return {d["id"]: d["rate"] for d in _state["limited"]}
