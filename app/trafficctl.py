"""Traffic control: block destination IPs / CIDRs / domains / countries for VPN users (ipset + iptables)."""
import ipaddress
import os
import re
import socket
import subprocess
import time
import urllib.request

import db
import engine
import nodes

CACHE = os.path.join(db.DATA_DIR, "cc")
_state = {"last": 0, "count": 0, "err": ""}


def _lines(key):
    return [x.strip() for x in re.split(r"[\n,; ]+", db.get_setting(key, "") or "") if x.strip()]


def country_cidrs(cc):
    cc = cc.lower()
    if not re.fullmatch(r"[a-z]{2}", cc):
        return []
    os.makedirs(CACHE, exist_ok=True)
    p = os.path.join(CACHE, cc + ".zone")
    if not os.path.isfile(p) or time.time() - os.path.getmtime(p) > 7 * 86400:
        try:
            data = urllib.request.urlopen("https://www.ipdeny.com/ipblocks/data/countries/%s.zone" % cc, timeout=30).read()
            open(p, "wb").write(data)
        except Exception as e:
            _state["err"] = "country %s: %s" % (cc, e)
    try:
        return [l.strip() for l in open(p) if l.strip()]
    except OSError:
        return []


def collect():
    out = set()
    for x in _lines("tc_ips"):
        try:
            out.add(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            pass
    for d in _lines("tc_domains"):
        try:
            for r in socket.getaddrinfo(d, None, socket.AF_INET):
                out.add(r[4][0] + "/32")
        except OSError:
            pass
    for cc in _lines("tc_countries"):
        out.update(country_cidrs(cc))
    return sorted(out)


SCRIPT = r"""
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


def apply_local(cidrs):
    if engine.DRY:
        return True, ""
    path = "/tmp/ad_block.restore"
    with open(path, "w") as f:
        f.write("".join("add ad_block_new %s\n" % c for c in cidrs))
    r = subprocess.run(["bash", "-c", SCRIPT, "x", path], capture_output=True, text=True, timeout=120)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def apply_all():
    if db.get_setting("tc_enabled", "0") != "1":
        cidrs = []
    else:
        _state["err"] = ""
        cidrs = collect()
    ok, m = apply_local(cidrs)
    errs = [] if ok else ["local: " + m]
    for n in db.q("SELECT * FROM nodes WHERE enabled=1"):
        try:
            nodes.rpc(n, "block_apply", timeout=60, cidrs=cidrs)
        except RuntimeError as e:
            errs.append("%s: %s" % (n["name"], e))
    _state.update(last=int(time.time()), count=len(cidrs), err="; ".join(errs + ([_state["err"]] if _state["err"] else [])))
    return not errs


def status():
    return dict(_state)


def tick():
    if db.get_setting("tc_enabled", "0") == "1" and time.time() - _state["last"] > 1800:
        apply_all()
