"""Telegram management bot (long polling). Only answers the configured admin chat id."""
import json
import threading
import time
import urllib.parse
import urllib.request

import backup
import core
import db
import engine

_started = False
HELP = """Amnezia Dashboard bot
/stats - summary
/find NAME - account info
/new NAME DAYS GB [iface] - create account
/renew NAME DAYS [GB]
/disable NAME   /enable NAME   /del NAME
/sub NAME - link and config
/expiring [days]
/online - online accounts
/backup - send a backup now"""


def _api(method, **params):
    tok = db.get_setting("tg_token")
    data = urllib.parse.urlencode(params).encode()
    return json.loads(urllib.request.urlopen("https://api.telegram.org/bot%s/%s" % (tok, method), data, timeout=40).read())


def _peer(name):
    return db.q("SELECT * FROM peers WHERE name=? OR token=? ORDER BY id LIMIT 1", (name, name), one=True)


def _line(p):
    pv = dict(p)
    st = core.peer_state(pv)
    left = ("%dd" % int((p["expire_at"] - core.now()) / 86400)) if p["expire_at"] else "inf"
    q = ("/%.1fGB" % (p["quota_bytes"] / 1024 ** 3)) if p["quota_bytes"] else ""
    return "%s [%s] %.2fGB%s %s" % (p["name"], st, (p["used_rx"] + p["used_tx"]) / 1024 ** 3, q, left)


def handle(text):
    parts = text.strip().split()
    if not parts:
        return HELP
    cmd, args = parts[0].split("@")[0].lower(), parts[1:]
    base = (db.get_setting("public_url") or "").rstrip("/")
    if cmd in ("/start", "/help"):
        return HELP
    if cmd == "/stats":
        s = core.stats()
        return "total %d · online %d · active %d · expired %d · volume-out %d\ntraffic %.1f GB" % (
            s.get("total", 0), s.get("online", 0), s.get("active", 0), s.get("expired", 0), s.get("quota", 0), s.get("traffic", 0) / 1024 ** 3)
    if cmd == "/online":
        t = core.now()
        rows = [p for p in db.q("SELECT * FROM peers") if p["last_handshake"] and t - p["last_handshake"] < 180]
        return "\n".join(_line(p) for p in rows[:60]) or "nobody online"
    if cmd == "/expiring":
        d = int(args[0]) if args and args[0].isdigit() else 3
        t = core.now()
        rows = [p for p in db.q("SELECT * FROM peers WHERE expire_at>0 ORDER BY expire_at") if 0 <= p["expire_at"] - t <= d * 86400]
        return "\n".join(_line(p) for p in rows[:60]) or "none"
    if cmd == "/backup":
        ok = backup.tg_send_file(backup.make_backup("bot"), "backup")
        return "sent" if ok else "failed"
    if cmd == "/new":
        if len(args) < 3:
            return "/new NAME DAYS GB [iface]"
        ifs = db.all_ifaces()
        iface = (db.get_iface_by_name(args[3]) if len(args) > 3 else None) or (ifs[0] if ifs else None)
        if not iface:
            return "no interface"
        admin = db.q("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1", one=True)["id"]
        p = core.create_peers(iface["id"], [args[0]], admin, int(args[1]), float(args[2]))[0]
        return "created %s\n%s/s/%s" % (p["name"], base, p["token"])
    if not args:
        return HELP
    p = _peer(args[0])
    if not p:
        return "not found"
    if cmd == "/find":
        return _line(p)
    if cmd == "/sub":
        return "%s/s/%s" % (base, p["token"])
    if cmd in ("/disable", "/enable"):
        db.x("UPDATE peers SET enabled=? WHERE id=?", (1 if cmd == "/enable" else 0, p["id"]))
        core.sync_iface(p["interface_id"])
        return "ok"
    if cmd == "/del":
        core.delete_peer(p["id"])
        return "deleted"
    if cmd == "/renew":
        core.renew_peer(p["id"], int(args[1]) if len(args) > 1 else 0, float(args[2]) if len(args) > 2 else None, True)
        return "renewed: " + _line(_peer(args[0]))
    return HELP


def _loop():
    offset = 0
    while True:
        tok, chat = db.get_setting("tg_token"), db.get_setting("tg_chat")
        if not tok or not chat or db.get_setting("tg_bot", "0") != "1":
            time.sleep(30)
            continue
        try:
            r = _api("getUpdates", offset=offset, timeout=25)
            for u in r.get("result", []):
                offset = u["update_id"] + 1
                m = u.get("message") or {}
                if str((m.get("chat") or {}).get("id")) != str(chat) and str((m.get("from") or {}).get("id")) != str(chat):
                    continue
                if m.get("text"):
                    try:
                        reply = handle(m["text"])
                    except Exception as e:
                        reply = "error: %s" % e
                    backup.tg_send(reply)
        except Exception as e:
            print("bot:", e, flush=True)
            time.sleep(10)


def start():
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_loop, daemon=True).start()
