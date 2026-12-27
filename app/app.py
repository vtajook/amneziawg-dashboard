import csv
import functools
import gzip
import io
import sqlite3
import hashlib
import json
import os
import re
import secrets
import time
from collections import defaultdict, deque

from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, request, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import core
import db
import engine
import i18n
import nodes
import health
import totp
import trafficctl
import fairuse
import backup as bk

try:
    import segno
except ImportError:  # QR is optional
    segno = None

db.init()
app = Flask(__name__)
if not db.get_setting("secret_key"):
    db.set_setting("secret_key", secrets.token_hex(32))
app.secret_key = db.get_setting("secret_key")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=86400 * 7)
core.start_monitor()
_fails = {}
_hits = defaultdict(lambda: deque())
_sc = {}


def S(key, default=""):
    """Cached settings read (20s) to keep per-request cost low."""
    v = _sc.get(key)
    if v and time.time() - v[1] < 20:
        return v[0]
    val = db.get_setting(key, default)
    _sc[key] = (val, time.time())
    return val


def trust_proxy():
    return S("trust_proxy", "0") == "1"


def client_ip():
    if trust_proxy():
        ip = request.headers.get("CF-Connecting-IP") or (request.headers.get("X-Forwarded-For", "").split(",")[0].strip())
        if ip:
            return ip
    return request.remote_addr or "?"


def is_https():
    if request.is_secure:
        return True
    return trust_proxy() and request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"


def _asset_version():
    h = hashlib.md5()
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
    for n in sorted(os.listdir(root)):
        h.update(str(os.path.getmtime(os.path.join(root, n))).encode())
    return h.hexdigest()[:8]


ASSET_V = _asset_version()


# ---------------------------------------------------------------- helpers
def lang():
    return request.cookies.get("lang") or db.get_setting("default_lang", "fa")


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    return db.q("SELECT * FROM users WHERE id=? AND active=1", (uid,), one=True)


@app.before_request
def _ratelimit():
    if request.path.startswith("/static/"):
        return
    app.config["SESSION_COOKIE_SECURE"] = is_https()
    limit = int(S("rate_limit", "300") or 0)
    if not limit:
        return
    ip, t = client_ip(), time.time()
    dq = _hits[ip]
    while dq and dq[0] < t - 60:
        dq.popleft()
    if len(dq) >= limit:
        r = Response("Too many requests", status=429)
        r.headers["Retry-After"] = "30"
        return r
    dq.append(t)
    if len(_hits) > 5000:
        for k in [k for k, v in _hits.items() if not v or v[-1] < t - 60]:
            _hits.pop(k, None)


@app.after_request
def _after(resp):
    p = request.path
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if p.startswith("/static/"):
        resp.headers["Cache-Control"] = "public, max-age=31536000, immutable" if request.args.get("v") else "no-cache, must-revalidate"
    elif resp.mimetype == "text/html":
        resp.headers["Cache-Control"] = "private, no-store, max-age=0"
        resp.headers["Vary"] = "Cookie, Accept-Encoding"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                                   "script-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    elif p.startswith("/api/") or p.startswith("/c/"):
        resp.headers["Cache-Control"] = "no-store"
    if is_https() and S("hsts", "0") == "1":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if (resp.status_code == 200 and not resp.direct_passthrough and "Content-Encoding" not in resp.headers
            and "gzip" in request.headers.get("Accept-Encoding", "")
            and resp.mimetype in ("text/html", "text/css", "text/plain", "application/javascript", "text/javascript",
                                  "application/json", "image/svg+xml", "text/csv")):
        data = resp.get_data()
        if len(data) > 600:
            resp.set_data(gzip.compress(data, 5))
            resp.headers["Content-Encoding"] = "gzip"
            resp.headers["Content-Length"] = str(len(resp.get_data()))
    return resp


@app.before_request
def _before():
    g.user = current_user()
    g.lang = lang()
    if request.path.startswith("/api/") or request.path.startswith("/c/"):
        return
    if request.method == "POST" and request.endpoint != "login":
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "x")):
            abort(400, "bad csrf token")


@app.context_processor
def _ctx():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return dict(t=i18n.make_t(g.lang), L=g.lang, user=g.user, csrf=session["csrf"],
                title=db.get_setting("panel_title", "Amnezia Dashboard"), imp=session.get("imp"),
                fmt_bytes=i18n.fmt_bytes, av=ASSET_V, fmt_date=lambda ts, tm=False: i18n.fmt_date(ts, g.lang, tm),
                now=core.now())


def login_required(f):
    @functools.wraps(f)
    def w(*a, **k):
        if not g.user:
            return redirect(url_for("login"))
        return f(*a, **k)
    return w


def admin_required(f):
    @functools.wraps(f)
    def w(*a, **k):
        if not g.user:
            return redirect(url_for("login"))
        if g.user["role"] != "admin":
            abort(403)
        return f(*a, **k)
    return w


def msg(text, cat="ok"):
    flash(text, cat)


def peer_view(p, ifaces=None):
    t = core.now()
    p["state"] = core.peer_state(p, t)
    p["used"] = core.used(p)
    p["online"] = bool(p["last_handshake"] and t - p["last_handshake"] < 180)
    p["limit_mbit"] = fairuse.limited_ids().get(p["id"])
    # plan length and days left, shown as "90/23"
    if p["expire_at"]:
        p["plan_days"] = max(1, int(round((p["expire_at"] - fairuse._anchor(p)) / 86400)))
    else:
        p["plan_days"] = p["duration_days"] or 0
    p["days_left"] = max(0, -(-(p["expire_at"] - t) // 86400)) if p["expire_at"] else None   # rounded up: 90/90 right after purchase
    return p


def own_peer(pid):
    p = db.q("SELECT * FROM peers WHERE id=?", (pid,), one=True)
    if not p or (g.user["role"] != "admin" and p["owner_id"] != g.user["id"]):
        abort(404)
    return p


def charge(user, amount, note):
    """Deduct amount from a reseller wallet. Raises ValueError when not enough."""
    if user["role"] == "admin" or not amount:
        return
    fresh = db.q("SELECT balance FROM users WHERE id=?", (user["id"],), one=True)
    if fresh["balance"] < amount:
        raise ValueError("insufficient balance")
    db.ledger_add(user["id"], -amount, note)


def allowed_ifaces(user):
    ifs = db.all_ifaces()
    if user["role"] == "admin" or not (user.get("allowed_ifaces") or "").strip():
        return ifs
    ok = {int(x) for x in user["allowed_ifaces"].split(",") if x.strip().isdigit()}
    return [i for i in ifs if i["id"] in ok]


def make_peers(user, form):
    """Create accounts for admin or reseller. Returns list of peers."""
    adm = user["role"] == "admin"
    iface = db.get_iface(int(form["interface_id"]))
    if not iface or iface["id"] not in {i["id"] for i in allowed_ifaces(user)}:
        raise ValueError("interface not allowed")
    is_test = bool(form.get("test"))
    plan = None
    days, gb = int(form.get("days") or 0), float(form.get("gb") or 0)
    hours, mb = float(form.get("hours") or 0), float(form.get("mb") or 0)
    pid = int(form.get("plan_id") or 0)
    if pid:
        plan = db.q("SELECT * FROM plans WHERE id=? AND active=1", (pid,), one=True)
        if not plan:
            raise ValueError("plan not found")
        days, gb = plan["days"], plan["gb"]
        hours, mb = 0, 0
    count = max(1, min(int(form.get("count") or 1), 200)) if adm else 1
    if is_test:
        days, gb, count = int(db.get_setting("test_days", "1")), float(db.get_setting("test_gb", "1")), 1
        hours, mb = float(db.get_setting("test_hours", "0") or 0), float(db.get_setting("test_mb", "0") or 0)
        if hours > 0:
            days = 0
        if not adm:
            used = db.q("SELECT COUNT(*) c FROM peers WHERE owner_id=? AND is_test=1", (user["id"],), one=True)["c"]
            if used >= user["max_tests"]:
                raise ValueError("test accounts limit reached")
    cost = 0
    if not adm and not is_test:
        if plan:
            cost = plan["reseller_price"]
        elif user["price_month"] or user["price_gb"]:
            if not days and not hours:
                raise ValueError("days required")
            cost = core.price_for(user, max(1, days), (mb / 1024.0) if mb else gb)
        else:
            raise ValueError("price list not set, ask the admin")
    if not adm:
        have = db.q("SELECT COUNT(*) c FROM peers WHERE owner_id=?", (user["id"],), one=True)["c"]
        if user["max_peers"] and have + count > user["max_peers"]:
            raise ValueError("account limit reached")
        if db.q("SELECT balance FROM users WHERE id=?", (user["id"],), one=True)["balance"] < cost * count:
            raise ValueError("insufficient balance")
    name = (form.get("name") or "user").strip()[:60]
    names = [name] if count == 1 else ["%s-%d" % (name, i + 1) for i in range(count)]
    peers = core.create_peers(iface["id"], names, user["id"], days, gb, bool(form.get("start_on_connect")) and adm,
                              form.get("note", ""), form.get("endpoint_override", "").strip() if adm else "",
                              plan["id"] if plan else 0, cfg_type=form.get("cfg_type", ""), is_test=1 if is_test else 0,
                              hours=hours, mb=mb)
    for p in peers:
        charge(user, cost, "new %s" % p["name"])
        db.audit(user["username"], "create-test" if is_test else "create", p["name"], p["id"])
    return peers


def qr_svg(text):
    if not segno or not text:
        return ""
    return segno.make(text, error="l").svg_inline(scale=4, dark="#111", light="#fff", border=2)


def public_base():
    return (db.get_setting("public_url") or request.host_url).rstrip("/")


# ---------------------------------------------------------------- auth / misc
@app.route("/lang/<l>")
def set_lang(l):
    r = redirect(request.referrer or url_for("index"))
    r.set_cookie("lang", "fa" if l == "fa" else "en", max_age=86400 * 365)
    return r


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = client_ip()
        rec = [x for x in _fails.get(ip, []) if x > time.time() - 300]
        if len(rec) >= 5:
            abort(429)
        u = db.q("SELECT * FROM users WHERE username=? AND active=1", (request.form.get("username", ""),), one=True)
        if u and check_password_hash(u["pw_hash"], request.form.get("password", "")) and \
                (not u["totp_secret"] or totp.verify(u["totp_secret"], request.form.get("code", ""))):
            session.clear()
            session["uid"] = u["id"]
            session["csrf"] = secrets.token_hex(16)
            session.permanent = True
            db.audit(u["username"], "login", ip)
            return redirect(url_for("index"))
        rec.append(time.time())
        _fails[ip] = rec
        db.audit(request.form.get("username", "?")[:40], "login-failed", ip)
        msg("Invalid username, password or 2FA code", "err")
    return render_template("login.html")


@app.route("/impersonate/<int:uid>", methods=["POST"])
@admin_required
def impersonate(uid):
    u = db.q("SELECT * FROM users WHERE id=? AND role='reseller'", (uid,), one=True) or abort(404)
    session["imp"] = g.user["id"]
    session["uid"] = u["id"]
    db.audit(g.user["username"], "impersonate", u["username"])
    return redirect(url_for("index"))


@app.route("/unimpersonate", methods=["POST"])
@login_required
def unimpersonate():
    if session.get("imp"):
        session["uid"] = session.pop("imp")
    return redirect(url_for("resellers") if True else "/")


@app.route("/logout", methods=["POST", "GET"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    owner = None if g.user["role"] == "admin" else g.user["id"]
    ifs = db.all_ifaces()
    for i in ifs:
        i["up"] = core.iface_up(i)
    adm = g.user["role"] == "admin"
    return render_template("index.html", st=core.stats(owner), ifaces=ifs, srv=core.server_info(), tr=core.traffic_summary() if adm else None,
                           rates=core.net_rates() if adm else None, fu_count=len(fairuse.status()["limited"]) if adm else 0)


# ---------------------------------------------------------------- peers
@app.route("/peers", methods=["GET", "POST"])
@login_required
def peers():
    if request.method == "POST":
        try:
            ps = make_peers(g.user, request.form)
            msg("%s: %d" % (i18n.make_t(g.lang)("saved"), len(ps)))
            if len(ps) == 1:
                return redirect(url_for("peer_page", pid=ps[0]["id"]))
        except Exception as e:
            msg(str(e), "err")
        return redirect(url_for("peers"))
    qs, state, iid = request.args.get("q", "").strip(), request.args.get("state", ""), request.args.get("interface", "")
    sql, args = "SELECT * FROM peers WHERE 1=1", []
    if g.user["role"] != "admin":
        sql += " AND owner_id=?"
        args.append(g.user["id"])
    if iid.isdigit():
        sql += " AND interface_id=?"
        args.append(int(iid))
    if qs:
        sql += " AND (name LIKE ? OR ip LIKE ? OR note LIKE ?)"
        args += ["%" + qs + "%"] * 3
    rows = [peer_view(p) for p in db.q(sql + " ORDER BY id DESC", args)]
    if state:
        rows = [p for p in rows if p["state"] == state or (state == "online" and p["online"])]
    try:
        page = max(1, int(request.args.get("page", 1) or 1))
        per = int(request.args.get("per") or session.get("per") or 50)
    except ValueError:
        page, per = 1, 50
    per = per if per in (25, 50, 100, 200, 500) else 50
    session["per"] = per
    pages = max(1, (len(rows) + per - 1) // per)
    page = min(page, pages)
    plans = db.q("SELECT * FROM plans WHERE active=1 ORDER BY id")
    return render_template("peers.html", cfg_types=list(engine.CFG_TYPES), rows=rows[(page - 1) * per:page * per], total=len(rows), page=page, pages=pages, per=per,
                           ifaces=allowed_ifaces(g.user), plans=plans, qs=qs, state=state, iid=iid, tests_left=(max(0, g.user["max_tests"] - db.q("SELECT COUNT(*) c FROM peers WHERE owner_id=? AND is_test=1", (g.user["id"],), one=True)["c"]) if g.user["role"] != "admin" else None))


@app.route("/peers/<int:pid>")
@login_required
def peer_page(pid):
    p = peer_view(own_peer(pid))
    iface = db.get_iface(p["interface_id"])
    conf = engine.render_client_conf(iface, p)
    return render_template("peer.html", cfg_types=list(engine.CFG_TYPES), cur_type=engine.cfg_type_of(iface, p), p=p, iface=iface, conf=conf, qr=qr_svg(conf),
                           link=public_base() + "/s/" + p["token"], ep=engine.endpoint_for(iface, p),
                           logs=db.q("SELECT * FROM audit WHERE peer_id=? ORDER BY id DESC LIMIT 15", (pid,)),
                           plans=db.q("SELECT * FROM plans WHERE active=1 ORDER BY id"))


@app.route("/peers/<int:pid>/do", methods=["POST"])
@login_required
def peer_do(pid):
    p = own_peer(pid)
    f, a, adm = request.form, request.form.get("a"), g.user["role"] == "admin"
    try:
        if a in ("enable", "disable"):
            db.x("UPDATE peers SET enabled=? WHERE id=?", (1 if a == "enable" else 0, pid))
            core.sync_iface(p["interface_id"])
        elif a == "delete":
            if not adm and not g.user["can_delete"]:
                abort(403)
            db.audit(g.user["username"], "delete", p["name"], pid)
            core.delete_peer(pid)
            return redirect(url_for("peers"))
        elif a == "renew":
            if not adm and not g.user["can_renew"]:
                abort(403)
            gbv = float(f["gb"]) if f.get("gb", "") != "" else None
            if f.get("plan_id"):
                plan = db.q("SELECT * FROM plans WHERE id=?", (int(f["plan_id"]),), one=True)
                charge(g.user, plan["reseller_price"], "renew %s" % p["name"])
                core.renew_peer(pid, plan["days"], plan["gb"], True)
            elif adm:
                core.renew_peer(pid, int(f.get("days") or 0), gbv, bool(f.get("reset")))
            else:
                days = int(f.get("days") or 0)
                if not days or not (g.user["price_month"] or g.user["price_gb"]):
                    raise ValueError("choose a plan or days")
                charge(g.user, core.price_for(g.user, days, gbv or 0), "renew %s" % p["name"])
                core.renew_peer(pid, days, gbv, True)
            db.audit(g.user["username"], "renew", p["name"], pid)
        elif a == "reset":
            db.x("UPDATE peers SET used_rx=0, used_tx=0 WHERE id=?", (pid,))
            core.sync_iface(p["interface_id"])
        elif a == "clearflag":
            db.x("UPDATE peers SET flagged=0, blocked_until=0, strikes=0 WHERE id=?", (pid,))
            core.sync_iface(p["interface_id"])
        elif a == "regen":
            core.regen_peer_keys(pid)
            db.audit(g.user["username"], "regen-keys", p["name"], pid)
        elif a == "cfgtype":
            db.x("UPDATE peers SET cfg_type=? WHERE id=?", (f.get("cfg_type", ""), pid))
        elif a == "edit":
            expire = 0
            if f.get("expire_days"):
                expire = core.now() + int(f["expire_days"]) * 86400
            else:
                expire = p["expire_at"]
            if f.get("no_expire"):
                expire = 0
            db.x("UPDATE peers SET name=?, note=?, endpoint_override=?, quota_bytes=?, expire_at=? WHERE id=?",
                 (f.get("name", p["name"])[:60], f.get("note", ""), f.get("endpoint_override", "").strip(),
                  core._quota(f.get("gb")), expire, pid))
            core.sync_iface(p["interface_id"])
        msg(i18n.make_t(g.lang)("saved"))
    except Exception as e:
        msg(str(e), "err")
    return redirect(url_for("peer_page", pid=pid))


@app.route("/peers/bulk", methods=["POST"])
@login_required
def peers_bulk():
    ids = [int(i) for i in request.form.getlist("ids") if i.isdigit()]
    a, adm = request.form.get("a"), g.user["role"] == "admin"
    n, ifs = 0, set()
    for pid in ids:
        try:
            p = own_peer(pid)
        except Exception:
            continue
        if a in ("enable", "disable"):
            db.x("UPDATE peers SET enabled=? WHERE id=?", (1 if a == "enable" else 0, pid))
        elif a == "delete" and (adm or g.user["can_delete"]):
            db.x("DELETE FROM peers WHERE id=?", (pid,))
        elif a == "renew" and adm:
            core.renew_peer(pid, int(request.form.get("days") or 0), float(request.form["gb"]) if request.form.get("gb", "") != "" else None, True)
        elif a == "type" and request.form.get("cfg_type") in engine.CFG_TYPES:
            db.x("UPDATE peers SET cfg_type=? WHERE id=?", (request.form["cfg_type"], pid))
        else:
            continue
        ifs.add(p["interface_id"])
        n += 1
    for i in ifs:
        core.sync_iface(i)
    db.audit(g.user["username"], "bulk-" + str(a), "%d accounts" % n)
    msg("%s: %d" % (i18n.make_t(g.lang)("saved"), n))
    return redirect(request.referrer or url_for("peers"))


@app.route("/peers/export.csv")
@login_required
def peers_export():
    rows = db.q("SELECT * FROM peers" + ("" if g.user["role"] == "admin" else " WHERE owner_id=%d" % g.user["id"]) + " ORDER BY id")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "name", "ip", "state", "used_gb", "quota_gb", "expire_date", "last_handshake", "config_link"])
    for p in rows:
        p = peer_view(p)
        w.writerow([p["id"], p["name"], p["ip"], p["state"], round(p["used"] / 1024 ** 3, 3), round(p["quota_bytes"] / 1024 ** 3, 2),
                    i18n.fmt_date(p["expire_at"], "en"), i18n.fmt_date(p["last_handshake"], "en", True), public_base() + "/c/" + p["token"]])
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=accounts.csv"})


@app.route("/backup", methods=["GET", "POST"])
@admin_required
def backup():
    if request.method == "POST":
        f, a = request.form, request.form.get("a")
        try:
            if a == "now":
                p = bk.make_backup("manual")
                msg(os.path.basename(p))
            elif a == "tg":
                p = os.path.join(bk.BACKUP_DIR, os.path.basename(f["name"]))
                msg("sent" if bk.tg_send_file(p, "Amnezia Dashboard backup") else "Telegram failed (check token/chat)", "ok" if bk.tg_ready() else "err")
            elif a == "delete":
                os.remove(os.path.join(bk.BACKUP_DIR, os.path.basename(f["name"])))
            elif a == "preview":
                p = os.path.join(bk.BACKUP_DIR, os.path.basename(f["name"]))
                return render_template("backup.html", rows=bk.list_backups(), tg=bk.tg_ready(), prev=bk.preview(p), prev_name=os.path.basename(p), s=_backup_settings())
            elif a == "upload":
                up = request.files.get("file")
                if not up:
                    raise ValueError("no file")
                os.makedirs(bk.BACKUP_DIR, exist_ok=True)
                name = "uploaded-%d.db.gz" % core.now()
                path = os.path.join(bk.BACKUP_DIR, name)
                raw = up.read()
                import gzip as _gz
                with _gz.open(path, "wb") as gz:
                    gz.write(raw if not raw[:2] == b"\x1f\x8b" else _gz.decompress(raw))
                return render_template("backup.html", rows=bk.list_backups(), tg=bk.tg_ready(), prev=bk.preview(path), prev_name=name, s=_backup_settings())
            elif a == "restore":
                bk.restore(os.path.join(bk.BACKUP_DIR, os.path.basename(f["name"])))
                for i in db.all_ifaces():
                    core.sync_iface(i["id"])
                session.clear()
                return redirect(url_for("login"))
            elif a == "settings":
                for k in ("backup_interval_h", "backup_keep", "tg_token", "tg_chat"):
                    db.set_setting(k, f.get(k, "").strip())
                for k in ("backup_tg", "tg_alerts", "tg_bot"):
                    db.set_setting(k, "1" if f.get(k) else "0")
                _sc.clear()
                if f.get("tg_test"):
                    msg("Telegram OK" if bk.tg_send("Amnezia Dashboard: test message") else "Telegram failed", "ok")
                else:
                    msg(i18n.make_t(g.lang)("saved"))
        except Exception as e:
            msg(str(e), "err")
        return redirect(url_for("backup"))
    return render_template("backup.html", rows=bk.list_backups(), tg=bk.tg_ready(), prev=None, s=_backup_settings())


def _backup_settings():
    return {k: db.get_setting(k, d) for k, d in (("backup_interval_h", "0"), ("backup_keep", "10"), ("tg_token", ""), ("tg_chat", ""), ("backup_tg", "1"), ("tg_alerts", "1"), ("tg_bot", "0"))}


@app.route("/backup/download/<name>")
@admin_required
def backup_download(name):
    p = os.path.join(bk.BACKUP_DIR, os.path.basename(name))
    if not os.path.isfile(p):
        abort(404)
    return Response(open(p, "rb").read(), mimetype="application/octet-stream", headers={"Content-Disposition": 'attachment; filename="%s"' % os.path.basename(p)})


def _version():
    for base in (os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."), os.path.dirname(os.path.abspath(__file__))):
        try:
            return open(os.path.join(base, "VERSION")).read().strip()
        except OSError:
            continue
    return "dev"


def _commit():
    try:
        return open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "COMMIT")).read().strip()
    except OSError:
        return ""


@app.route("/update", methods=["GET", "POST"])
@admin_required
def update_page():
    repo = os.environ.get("AD_REPO_SLUG", "vtajook/amneziawg-dashboard")
    if request.method == "POST":
        import subprocess
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "install.sh")
        if not os.path.isfile(script):
            msg("install.sh not found next to the panel", "err")
        else:
            bk.make_backup("before-update")
            db.audit(g.user["username"], "panel-update", "")
            subprocess.Popen(["systemd-run", "--no-block", "--unit=amnezia-update-%d" % core.now(), "bash", script, "--update"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            msg("update started; the panel restarts in about a minute")
        return redirect(url_for("update_page"))
    latest, err = "", ""
    try:
        import urllib.request
        req = urllib.request.Request("https://api.github.com/repos/%s/commits/main" % repo, headers={"User-Agent": "amnezia-dashboard"})
        j = json.loads(urllib.request.urlopen(req, timeout=10).read())
        latest = j["sha"]
        latest_msg = j["commit"]["message"].splitlines()[0]
    except Exception as e:
        err, latest_msg = str(e), ""
    cur = _commit()
    ns = []
    for n in db.q("SELECT * FROM nodes ORDER BY id"):
        try:
            ns.append((n["name"], nodes.rpc(n, "info", timeout=4).get("version")))
        except RuntimeError as e:
            ns.append((n["name"], "offline"))
    return render_template("update.html", version=_version(), cur=cur, latest=latest, latest_msg=latest_msg, err=err,
                           uptodate=bool(cur and latest and cur == latest), repo=repo, ns=ns)


@app.route("/menu")
@login_required
def menu_page():
    return render_template("menu.html")


@app.route("/audit")
@admin_required
def audit_page():
    return render_template("audit.html", rows=db.q("SELECT * FROM audit ORDER BY id DESC LIMIT 200"))


@app.route("/s/<token>")
def sub_page(token):
    p = db.q("SELECT * FROM peers WHERE token=?", (token,), one=True)
    if not p:
        abort(404)
    p = peer_view(p)
    iface = db.get_iface(p["interface_id"])
    conf = engine.render_client_conf(iface, p)
    l = request.args.get("lang")
    resp = Response(render_template("sub.html", p=p, conf=conf, qr=qr_svg(conf), token=token, L=l if l in ("fa", "en") else g.lang,
                                    t=i18n.make_t(l if l in ("fa", "en") else g.lang),
                                    fmt_date=lambda ts: i18n.fmt_date(ts, l if l in ("fa", "en") else g.lang)))
    if l in ("fa", "en"):
        resp.set_cookie("lang", l, max_age=86400 * 365)
    return resp


# ---------------------------------------------------------------- groups (multi-location subscriptions)
def own_group(sid):
    s = db.q("SELECT * FROM subs WHERE id=?", (sid,), one=True)
    if not s or (g.user["role"] != "admin" and s["owner_id"] != g.user["id"]):
        abort(404)
    return s


def _group_cost(user, plan, days, gb):
    if user["role"] == "admin":
        return 0
    if plan:
        return plan["reseller_price"]
    if user["price_month"] or user["price_gb"]:
        if not days:
            raise ValueError("days required")
        return core.price_for(user, days, gb)
    raise ValueError("price list not set, ask the admin")


@app.route("/groups", methods=["GET", "POST"])
@login_required
def groups():
    if request.method == "POST":
        f, u = request.form, g.user
        try:
            ids = [int(x) for x in f.getlist("iface") if x.isdigit()]
            allowed = {i["id"] for i in allowed_ifaces(u)}
            if len(ids) < 1 or not set(ids) <= allowed:
                raise ValueError("choose interfaces")
            plan = db.q("SELECT * FROM plans WHERE id=?", (int(f["plan_id"]),), one=True) if f.get("plan_id", "0") not in ("", "0") else None
            days, gb = (plan["days"], plan["gb"]) if plan else (int(f.get("days") or 0), float(f.get("gb") or 0))
            cost = _group_cost(u, plan, days, gb)
            if u["role"] != "admin":
                have = db.q("SELECT COUNT(*) c FROM peers WHERE owner_id=?", (u["id"],), one=True)["c"]
                if u["max_peers"] and have + len(ids) > u["max_peers"]:
                    raise ValueError("account limit reached")
            charge(u, cost, "group %s" % f.get("name", ""))
            sid = core.create_group(u["id"], ids, (f.get("name") or "user").strip()[:60], days, gb, f.get("note", ""), f.get("cfg_type", ""))
            db.audit(u["username"], "create-group", f.get("name", ""))
            return redirect(url_for("group_page", sid=sid))
        except Exception as e:
            msg(str(e), "err")
        return redirect(url_for("groups"))
    rows = db.q("SELECT * FROM subs" + ("" if g.user["role"] == "admin" else " WHERE owner_id=%d" % g.user["id"]) + " ORDER BY id DESC")
    return render_template("groups.html", rows=[core.group_view(s) for s in rows], ifaces=allowed_ifaces(g.user),
                           plans=db.q("SELECT * FROM plans WHERE active=1 ORDER BY id"), cfg_types=list(engine.CFG_TYPES))


@app.route("/groups/<int:sid>")
@login_required
def group_page(sid):
    s = core.group_view(own_group(sid))
    ifs = {i["id"]: i for i in db.all_ifaces()}
    for p in s["members"]:
        p["iface"] = ifs.get(p["interface_id"])
    return render_template("group.html", s=s, link=public_base() + "/g/" + s["token"], plans=db.q("SELECT * FROM plans WHERE active=1 ORDER BY id"))


@app.route("/groups/<int:sid>/do", methods=["POST"])
@login_required
def group_do(sid):
    s, f, a = own_group(sid), request.form, request.form.get("a")
    adm = g.user["role"] == "admin"
    try:
        if a in ("enable", "disable"):
            core.set_group_enabled(sid, a == "enable")
        elif a == "delete":
            if not adm and not g.user["can_delete"]:
                abort(403)
            core.delete_group(sid)
            return redirect(url_for("groups"))
        elif a == "renew":
            if not adm and not g.user["can_renew"]:
                abort(403)
            gbv = float(f["gb"]) if f.get("gb", "") != "" else None
            plan = db.q("SELECT * FROM plans WHERE id=?", (int(f["plan_id"]),), one=True) if f.get("plan_id") else None
            days = plan["days"] if plan else int(f.get("days") or 0)
            if plan:
                gbv = plan["gb"]
            if not adm:
                charge(g.user, _group_cost(g.user, plan, days, gbv or 0), "renew group %s" % s["name"])
            core.renew_group(sid, days, gbv, True)
            db.audit(g.user["username"], "renew-group", s["name"])
        msg(i18n.make_t(g.lang)("saved"))
    except Exception as e:
        msg(str(e), "err")
    return redirect(url_for("group_page", sid=sid))


@app.route("/g/<token>")
def group_sub(token):
    s = db.q("SELECT * FROM subs WHERE token=?", (token,), one=True) or abort(404)
    s = core.group_view(s)
    l = request.args.get("lang")
    lg = l if l in ("fa", "en") else g.lang
    items = []
    for p in s["members"]:
        p = peer_view(dict(p))
        iface = db.get_iface(p["interface_id"])
        conf = engine.render_client_conf(iface, p)
        items.append(dict(name=iface["name"], node=iface["node"]["name"] if iface.get("node") else "", conf=conf, qr=qr_svg(conf), token=p["token"]))
    resp = Response(render_template("gsub.html", s=s, items=items, L=lg, t=i18n.make_t(lg), fmt_date=lambda ts: i18n.fmt_date(ts, lg)))
    if l in ("fa", "en"):
        resp.set_cookie("lang", l, max_age=86400 * 365)
    return resp


@app.route("/health", methods=["GET", "POST"])
@admin_required
def health_page():
    if request.method == "POST":
        if request.form.get("a") == "fixall":
            n = 0
            for c in health.run_checks():
                if c["fix"] and c["status"] != "ok":
                    ok, m = health.fix(c["fix"])
                    n += 1 if ok else 0
            msg("fixed: %d" % n)
        else:
            ok, m = health.fix(request.form.get("fix", ""))
            msg(m or "ok", "ok" if ok else "err")
        return redirect(url_for("health_page"))
    return render_template("health.html", checks=health.run_checks())


@app.route("/peers/<int:pid>/diagnose")
@login_required
def peer_diagnose(pid):
    p = own_peer(pid)
    return render_template("diagnose.html", p=p, res=health.diagnose_peer(p))


@app.route("/traffic-control", methods=["GET", "POST"])
@admin_required
def traffic_control():
    if request.method == "POST":
        f = request.form
        for k in ("tc_ips", "tc_domains", "tc_countries"):
            db.set_setting(k, f.get(k, "").strip())
        db.set_setting("tc_enabled", "1" if f.get("tc_enabled") else "0")
        ok = trafficctl.apply_all()
        db.audit(g.user["username"], "traffic-control", "enabled" if f.get("tc_enabled") else "disabled")
        msg("applied" if ok else "applied with errors, see below", "ok" if ok else "err")
        return redirect(url_for("traffic_control"))
    s = {k: db.get_setting(k, "") for k in ("tc_ips", "tc_domains", "tc_countries")}
    s["tc_enabled"] = db.get_setting("tc_enabled", "0")
    return render_template("trafficctl.html", s=s, st=trafficctl.status())


@app.route("/nodes", methods=["GET", "POST"])
@admin_required
def nodes_page():
    if request.method == "POST":
        f, a = request.form, request.form.get("a")
        try:
            if a == "add":
                node = dict(url=f["url"].strip(), token=f["token"].strip(), fingerprint=f.get("fingerprint", "").strip())
                info = nodes.rpc(node, "info", timeout=10)
                db.x("INSERT INTO nodes(name,url,token,fingerprint,enabled,created) VALUES(?,?,?,?,1,?)",
                     (f["name"].strip() or info["hostname"], node["url"], node["token"], node["fingerprint"], core.now()))
                db.audit(g.user["username"], "node-add", f["name"])
                msg("OK: " + info["hostname"])
            elif a == "delete":
                nid = int(f["id"])
                if db.q("SELECT id FROM interfaces WHERE node_id=?", (nid,), one=True):
                    raise ValueError("node still has interfaces")
                db.x("DELETE FROM nodes WHERE id=?", (nid,))
            elif a == "toggle":
                db.x("UPDATE nodes SET enabled=1-enabled WHERE id=?", (int(f["id"]),))
        except Exception as e:
            msg(str(e), "err")
        return redirect(url_for("nodes_page"))
    rows = db.q("SELECT * FROM nodes ORDER BY id")

    def _info(n):
        n["info"], n["err"] = None, ""
        try:
            n["info"] = nodes.rpc(n, "info", timeout=5)
        except RuntimeError as e:
            n["err"] = str(e)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as ex:   # all nodes at once, not one after another
        list(ex.map(_info, rows))
    for n in rows:
        n["online_peers"] = db.q("SELECT COUNT(*) c FROM peers p JOIN interfaces i ON i.id=p.interface_id WHERE i.node_id=? AND p.last_handshake>?",
                                 (n["id"], core.now() - 180), one=True)["c"]
        n["ifaces"] = db.q("SELECT COUNT(*) c FROM interfaces WHERE node_id=?", (n["id"],), one=True)["c"]
    return render_template("nodes.html", rows=rows)


@app.route("/c/<token>")
def conf_download(token):
    p = db.q("SELECT * FROM peers WHERE token=?", (token,), one=True)
    if not p:
        abort(404)
    conf = engine.render_client_conf(db.get_iface(p["interface_id"]), p)
    if not conf:
        abort(404)
    # octet-stream: with text/plain Android browsers save it as name.conf.txt and the app will not import it
    fn = re.sub(r"[^\w.-]", "_", p["name"]) + ".conf"
    return Response(conf, mimetype="application/octet-stream",
                    headers={"Content-Disposition": 'attachment; filename="%s"; filename*=UTF-8\'\'%s' % (fn, fn)})


@app.route("/c/<token>/qr")
def conf_qr(token):
    p = db.q("SELECT * FROM peers WHERE token=?", (token,), one=True)
    if not p:
        abort(404)
    conf = engine.render_client_conf(db.get_iface(p["interface_id"]), p)
    return Response(qr_svg(conf), mimetype="image/svg+xml")


# ---------------------------------------------------------------- interfaces
@app.route("/interfaces", methods=["GET", "POST"])
@admin_required
def interfaces():
    if request.method == "POST":
        a = request.form.get("a")
        try:
            if a == "create":
                iid, ok, m = core.create_interface(request.form)
                msg(("OK " if ok else "created, but start failed: ") + m, "ok" if ok else "err")
            elif a == "import":
                iid, n = core.import_interface(request.form["name"])
                msg("imported, peers: %d" % n)
        except Exception as e:
            msg(str(e), "err")
        return redirect(url_for("interfaces"))
    ifs = db.all_ifaces()
    known = {i["name"] for i in ifs}
    importable = []
    if os.path.isdir(engine.CONF_DIR):
        importable = [f[:-5] for f in sorted(os.listdir(engine.CONF_DIR)) if f.endswith(".conf") and f[:-5] not in known]
    for i in ifs:
        i["up"] = core.iface_up(i)
        i["peers"] = db.q("SELECT COUNT(*) c FROM peers WHERE interface_id=?", (i["id"],), one=True)["c"]
    out_if, ip = engine.detect_network()
    return render_template("interfaces.html", cfg_types=list(engine.CFG_TYPES), nodes=db.q("SELECT * FROM nodes WHERE enabled=1 ORDER BY id"), ifaces=ifs, importable=importable, defaults=dict(
        name=core.next_iface_name(), address=core.next_free_subnet(), out_iface=out_if, pub_ip=ip))


@app.route("/interfaces/<int:iid>", methods=["GET", "POST"])
@admin_required
def interface_page(iid):
    i = db.get_iface(iid) or abort(404)
    if request.method == "POST":
        f, a = request.form, request.form.get("a")
        try:
            if a == "save":
                if f["address"] != i["address"]:
                    engine.validate_resize(i["address"], f["address"])
                    core._check_subnet_free(f["address"], skip_id=iid)
                db.x("""UPDATE interfaces SET address=?, listen_port=?, endpoint_host=?, endpoint_port=?, dns=?, mtu=?,
                        out_iface=?, pub_ip=?, extra_ports=?, sig_preset=?, sig_value=? WHERE id=?""",
                     (f["address"], int(f["listen_port"]), f["endpoint_host"].strip(), int(f["endpoint_port"] or f["listen_port"]),
                      f["dns"].strip(), int(f["mtu"] or 1380), f["out_iface"].strip(), f["pub_ip"].strip(),
                      f.get("extra_ports", "").strip(), f.get("sig_preset", "standard"), f.get("sig_value", "").strip(), iid))
                core.sync_iface(iid)
                ok, m = engine.restart(i)  # PostUp rules / port / address need a restart
                msg("saved; restart: " + (m or "ok"), "ok" if ok else "err")
            elif a == "regen":
                prof = f.get("profile", i["profile"])
                db.x("UPDATE interfaces SET params=?, profile=? WHERE id=?", (json.dumps(engine.gen_params(prof)), prof, iid))
                core.sync_iface(iid)
                ok, m = engine.restart(i)
                msg("regenerated; restart: " + (m or "ok"), "ok" if ok else "err")
            elif a == "start":
                db.x("UPDATE interfaces SET enabled=1 WHERE id=?", (iid,))
                core.sync_iface(iid)
                ok, m = engine.up(i)
                msg(m or "started", "ok" if ok else "err")
            elif a == "stop":
                db.x("UPDATE interfaces SET enabled=0 WHERE id=?", (iid,))
                ok, m = engine.down(i)
                msg(m or "stopped", "ok" if ok else "err")
            elif a == "delete_expired":
                msg("deleted: %d" % core.delete_expired(iid))
            elif a == "move":
                where = core.move_interface(iid, int(f.get("node_id") or 0))
                db.audit(g.user["username"], "iface-move", "%s -> %s" % (i["name"], where))
                msg("moved to " + where)
            elif a == "delete":
                core.delete_interface(iid)
                return redirect(url_for("interfaces"))
        except Exception as e:
            msg(str(e), "err")
        return redirect(url_for("interface_page", iid=iid))
    i["up"] = core.iface_up(i, max_age=20)
    return render_template("interface.html", cfg_types=list(engine.CFG_TYPES), i=i, log=engine.journal(i), params=engine.params_lines(i["params"]),
                           nodes=db.q("SELECT * FROM nodes WHERE enabled=1 ORDER BY id"))


# ---------------------------------------------------------------- plans / resellers / keys / settings
@app.route("/plans", methods=["GET", "POST"])
@admin_required
def plans():
    if request.method == "POST":
        f, a = request.form, request.form.get("a")
        if a == "add":
            db.x("INSERT INTO plans(name,days,gb,price,reseller_price) VALUES(?,?,?,?,?)",
                 (f["name"], int(f.get("days") or 0), float(f.get("gb") or 0), int(f.get("price") or 0), int(f.get("reseller_price") or 0)))
        elif a == "delete":
            db.x("DELETE FROM plans WHERE id=?", (int(f["id"]),))
        return redirect(url_for("plans"))
    return render_template("plans.html", rows=db.q("SELECT * FROM plans ORDER BY id"))


@app.route("/resellers", methods=["GET", "POST"])
@admin_required
def resellers():
    newkey = None
    if request.method == "POST":
        f, a = request.form, request.form.get("a")
        try:
            uid = int(f["id"]) if f.get("id") else 0
            if a == "add":
                db.x("INSERT INTO users(username,pw_hash,role,balance,max_peers,can_delete,can_renew,created,price_month,price_gb,price_extra_month,max_tests) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                     (f["username"].strip(), generate_password_hash(f["password"]), "reseller", 0, int(f.get("max_peers") or 0),
                      1 if f.get("can_delete") else 0, 1 if f.get("can_renew") else 0, core.now(),
                      int(f.get("price_month") or 0), int(f.get("price_gb") or 0), int(f.get("price_extra_month") or 0), int(f.get("max_tests") or 3)))
            elif a == "topup":
                db.ledger_add(uid, int(f["amount"]), f.get("note") or "topup")
            elif a == "toggle":
                db.x("UPDATE users SET active=1-active WHERE id=? AND role='reseller'", (uid,))
            elif a == "passwd":
                db.x("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(f["password"]), uid))
            elif a == "perms":
                db.x("""UPDATE users SET max_peers=?, can_delete=?, can_renew=?, price_month=?, price_gb=?, price_extra_month=?,
                        max_tests=?, allowed_ifaces=? WHERE id=?""",
                     (int(f.get("max_peers") or 0), 1 if f.get("can_delete") else 0, 1 if f.get("can_renew") else 0,
                      int(f.get("price_month") or 0), int(f.get("price_gb") or 0), int(f.get("price_extra_month") or 0),
                      int(f.get("max_tests") or 0), ",".join(x for x in f.getlist("allowed") if x.isdigit()), uid))
            elif a == "apikey":
                newkey = "rk_" + secrets.token_urlsafe(32)
                db.x("UPDATE users SET api_key_hash=? WHERE id=?", (hashlib.sha256(newkey.encode()).hexdigest(), uid))
            elif a in ("block_all", "unblock_all"):
                db.x("UPDATE peers SET enabled=? WHERE owner_id=?", (0 if a == "block_all" else 1, uid))
                for i in db.all_ifaces():
                    core.sync_iface(i["id"])
                db.audit(g.user["username"], a, "reseller %d" % uid)
            elif a == "delete_expired":
                msg("deleted: %d" % core.delete_expired(owner_id=uid))
        except Exception as e:
            msg(str(e), "err")
        if not newkey:
            return redirect(url_for("resellers"))
    rows = db.q("SELECT * FROM users WHERE role='reseller' ORDER BY id")
    for r in rows:
        r["peers"] = db.q("SELECT COUNT(*) c FROM peers WHERE owner_id=?", (r["id"],), one=True)["c"]
        r["allowed"] = {int(x) for x in (r["allowed_ifaces"] or "").split(",") if x.strip().isdigit()}
    led = db.q("SELECT l.*, u.username FROM ledger l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 60")
    return render_template("resellers.html", rows=rows, ledger=led, ifaces=db.all_ifaces(), newkey=newkey)


@app.route("/ledger")
@login_required
def my_ledger():
    return render_template("resellers.html", rows=[], mine=True,
                           ledger=db.q("SELECT l.*, ? username FROM ledger l WHERE user_id=? ORDER BY id DESC LIMIT 100", (g.user["username"], g.user["id"])))


@app.route("/apikeys", methods=["GET", "POST"])
@admin_required
def apikeys():
    newkey = None
    if request.method == "POST":
        a = request.form.get("a")
        if a == "add":
            newkey = "ad_" + secrets.token_urlsafe(32)
            db.x("INSERT INTO api_keys(name,key_hash,created) VALUES(?,?,?)",
                 (request.form.get("name") or "bot", hashlib.sha256(newkey.encode()).hexdigest(), core.now()))
        elif a == "delete":
            db.x("DELETE FROM api_keys WHERE id=?", (int(request.form["id"]),))
    return render_template("apikeys.html", rows=db.q("SELECT * FROM api_keys ORDER BY id"), newkey=newkey, base=public_base())


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    newkey = None
    if request.method == "POST":
        f, a = request.form, request.form.get("a")
        if a == "password":
            if len(f.get("password", "")) < 6:
                msg("password too short", "err")
            else:
                db.x("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(f["password"]), g.user["id"]))
                msg(i18n.make_t(g.lang)("saved"))
        elif a == "general" and g.user["role"] == "admin":
            for k in ("panel_title", "public_url", "single_user", "su_ips", "su_window", "su_penalty", "default_lang",
                      "auto_delete_days", "rate_limit", "test_days", "test_gb", "test_hours", "test_mb", "usage_mode"):
                if k in f:
                    db.set_setting(k, f[k].strip())
            for k in ("trust_proxy", "hsts"):
                db.set_setting(k, "1" if f.get(k) else "0")
            _sc.clear()
            msg(i18n.make_t(g.lang)("saved"))
        elif a == "totp_start":
            session["totp_pending"] = totp.new_secret()
        elif a == "totp_enable":
            sec = session.get("totp_pending")
            if sec and totp.verify(sec, f.get("code", "")):
                db.x("UPDATE users SET totp_secret=? WHERE id=?", (sec, g.user["id"]))
                session.pop("totp_pending", None)
                db.audit(g.user["username"], "2fa-enabled")
                msg(i18n.make_t(g.lang)("saved"))
            else:
                msg("wrong code", "err")
        elif a == "totp_disable":
            if check_password_hash(g.user["pw_hash"], f.get("password", "")):
                db.x("UPDATE users SET totp_secret='' WHERE id=?", (g.user["id"],))
                db.audit(g.user["username"], "2fa-disabled")
                msg(i18n.make_t(g.lang)("saved"))
            else:
                msg("wrong password", "err")
        elif a == "apikey" and g.user["role"] == "reseller":
            newkey = "rk_" + secrets.token_urlsafe(32)
            db.x("UPDATE users SET api_key_hash=? WHERE id=?", (hashlib.sha256(newkey.encode()).hexdigest(), g.user["id"]))
        if not newkey and a != "totp_start":
            return redirect(url_for("settings"))
    s = {k: db.get_setting(k, d) for k, d in (("rate_limit", "300"), ("trust_proxy", "0"), ("hsts", "0"), ("auto_delete_days", "0"),
                                              ("public_url", ""), ("single_user", "off"), ("su_ips", "3"), ("su_window", "600"),
                                              ("su_penalty", "10,60,360"), ("test_days", "1"), ("test_gb", "1"), ("test_hours", "0"), ("test_mb", "0"), ("default_lang", "fa"),
                                              ("usage_mode", "download"))}
    pend = session.get("totp_pending")
    return render_template("settings.html", s=s, newkey=newkey, totp_on=bool(g.user["totp_secret"]), pend=pend,
                           pend_qr=qr_svg(totp.uri(pend, g.user["username"])) if pend else "", base=public_base())


# ---------------------------------------------------------------- stepped speed limit
@app.route("/speed-limit", methods=["GET", "POST"])
@admin_required
def speed_limit():
    if request.method == "POST":
        f = request.form
        tiers = [{"gb": f.get("gb%d" % k, ""), "mbit": f.get("mbit%d" % k, "")} for k in range(6)
                 if f.get("gb%d" % k, "").strip() or f.get("mbit%d" % k, "").strip()]
        try:
            st = fairuse.save(bool(f.get("enabled")), f.get("mode", "monthly"), [
                {"gb": i18n.latin(x["gb"]), "mbit": i18n.latin(x["mbit"])} for x in tiers])
            fairuse.tick(force=True)
            db.audit(g.user["username"], "speed-limit", json.dumps(st))
            msg(i18n.make_t(g.lang)("saved"))
        except ValueError as e:
            msg(str(e), "err")
        return redirect(url_for("speed_limit"))
    st = fairuse.settings()
    rows = list(st["tiers"]) + [{"gb": "", "mbit": ""}] * (6 - len(st["tiers"]))
    return render_template("speed.html", st=st, rows=rows, fu=fairuse.status())


# ---------------------------------------------------------------- live data for pages (no full reload)
def _bps(v):
    v = float(v or 0)
    if v >= 1e9:
        return "%.2f Gbit/s" % (v / 1e9)
    if v >= 1e6:
        return "%.1f Mbit/s" % (v / 1e6)
    return "%d Kbit/s" % (v / 1e3)


def _speed_txt(r, t):
    if not r or t - r[2] > 60 or (r[0] < 8000 and r[1] < 8000):
        return ""
    return "↓ %s ↑ %s" % (_bps(r[0]), _bps(r[1]))

@app.route("/api/live")
@login_required
def api_live():
    t = core.now()
    ids = [int(x) for x in request.args.get("ids", "").split(",") if x.isdigit()][:500]
    out = {}
    if ids:
        sql = "SELECT * FROM peers WHERE id IN (%s)" % ",".join("?" * len(ids))
        args = list(ids)
        if g.user["role"] != "admin":
            sql += " AND owner_id=?"
            args.append(g.user["id"])
        lim = fairuse.limited_ids()
        for p in db.q(sql, args):
            st = core.peer_state(p, t)
            out[p["id"]] = {"online": bool(p["last_handshake"] and t - p["last_handshake"] < 180), "state": st,
                            "state_t": i18n.make_t(g.lang)(st), "used": i18n.fmt_bytes(core.used(p)),
                            "seen": i18n.fmt_date(p["last_handshake"], g.lang, True) if p["last_handshake"] else i18n.make_t(g.lang)("never"),
                            "limit": lim.get(p["id"]), "speed": _speed_txt(core._peer_rate.get(p["id"]), t),
                            # server side: tx = sent to the user (download), rx = upload
                            "down": i18n.fmt_bytes(p["used_tx"]), "up": i18n.fmt_bytes(p["used_rx"])}
    res = {"peers": out, "ts": t}
    if request.args.get("stats"):
        owner = None if g.user["role"] == "admin" else g.user["id"]
        st = core.stats(owner)
        res["stats"] = {k: st.get(k, 0) for k in ("total", "online", "active", "expired", "quota")}
        res["stats"]["traffic"] = i18n.fmt_bytes(st.get("traffic", 0))
        if g.user["role"] == "admin":
            r = core.net_rates()
            res["rates"] = {k: {"down": _bps(v[0]), "up": _bps(v[1])} for k, v in r.items()}
            res["ifaces"] = {i["id"]: core.iface_up(i) for i in db.all_ifaces()}
            res["limited"] = len(fairuse.status()["limited"])
    return jsonify(res)


@app.route("/peers/delete-expired", methods=["POST"])
@login_required
def delete_expired_route():
    if g.user["role"] != "admin" and not g.user["can_delete"]:
        abort(403)
    iid = request.form.get("interface_id")
    n = core.delete_expired(int(iid) if iid and iid.isdigit() else None, None if g.user["role"] == "admin" else g.user["id"])
    db.audit(g.user["username"], "delete-expired", str(n))
    msg("deleted: %d" % n)
    return redirect(request.referrer or url_for("peers"))


# ---------------------------------------------------------------- JSON API for bots
def api_auth(f):
    @functools.wraps(f)
    def w(*a, **k):
        key = (request.headers.get("Authorization", "").replace("Bearer ", "") or request.headers.get("X-API-Key", "")).strip()
        h = hashlib.sha256(key.encode()).hexdigest() if key else ""
        user = None
        row = db.q("SELECT * FROM api_keys WHERE key_hash=?", (h,), one=True) if key else None
        if row:
            db.x("UPDATE api_keys SET last_used=? WHERE id=?", (core.now(), row["id"]))
            user = db.q("SELECT * FROM users WHERE role='admin' AND active=1 ORDER BY id LIMIT 1", one=True)
        elif key:
            user = db.q("SELECT * FROM users WHERE api_key_hash=? AND role='reseller' AND active=1", (h,), one=True)
        if not user:
            return jsonify(ok=False, error="unauthorized"), 401
        g.api_user = user
        try:
            return f(*a, **k)
        except (ValueError, KeyError) as e:
            return jsonify(ok=False, error=str(e)), 400
    return w


def _scope_ok(p):
    return g.api_user["role"] == "admin" or p["owner_id"] == g.api_user["id"]


def find_peer(ref):
    ref = str(ref)
    p = None
    if ref.isdigit():
        p = db.q("SELECT * FROM peers WHERE id=?", (int(ref),), one=True)
    if not p:
        p = db.q("SELECT * FROM peers WHERE token=? OR public_key=? OR name=?", (ref, ref, ref), one=True)
    if not p or not _scope_ok(p):
        raise ValueError("peer not found")
    return p


def peer_json(p, with_config=False):
    p = peer_view(dict(p))
    iface = db.get_iface(p["interface_id"])
    d = dict(id=p["id"], name=p["name"], note=p["note"], interface=iface["name"], ip=p["ip"], state=p["state"],
             enabled=bool(p["enabled"]), created=p["created"], expire_at=p["expire_at"], days_left=p["days_left"],
             start_on_connect=bool(p["start_on_connect"]), duration_days=p["duration_days"], quota_bytes=p["quota_bytes"],
             used_bytes=p["used"], used_rx=p["used_rx"], used_tx=p["used_tx"], online=p["online"],
             last_handshake=p["last_handshake"], last_endpoint=p["last_endpoint"], endpoint=engine.endpoint_for(iface, p),
             type=engine.cfg_type_of(iface, p), token=p["token"], sub_url=public_base() + "/s/" + p["token"], config_url=public_base() + "/c/" + p["token"], qr_url=public_base() + "/c/" + p["token"] + "/qr")
    if with_config:
        d["config"] = engine.render_client_conf(iface, p)
    return d


@app.route("/api/v1/peers", methods=["POST"])
@api_auth
def api_create():
    j = request.get_json(force=True, silent=True) or {}
    u = g.api_user
    iface = None
    if j.get("interface"):
        iface = db.get_iface_by_name(str(j["interface"])) or (db.get_iface(int(j["interface"])) if str(j["interface"]).isdigit() else None)
    iface = iface or (allowed_ifaces(u) or [None])[0]
    if not iface:
        raise ValueError("no interface")
    form = {"interface_id": iface["id"], "name": str(j.get("name") or "user"), "days": j.get("days") or 0, "gb": j.get("gb") or 0,
            "hours": j.get("hours") or 0, "mb": j.get("mb") or 0,
            "plan_id": j.get("plan_id") or 0, "count": j.get("count") or 1, "note": str(j.get("note", "")),
            "endpoint_override": str(j.get("endpoint", "")), "cfg_type": str(j.get("type", "")),
            "start_on_connect": "1" if j.get("start_on_connect") else "", "test": "1" if j.get("test") else ""}
    ps = make_peers(u, form)
    out = [peer_json(db.q("SELECT * FROM peers WHERE id=?", (p["id"],), one=True), True) for p in ps]
    bal = db.q("SELECT balance FROM users WHERE id=?", (u["id"],), one=True)["balance"]
    return jsonify(ok=True, peer=out[0], peers=out, balance=bal)


@app.route("/api/v1/peers", methods=["GET"])
@api_auth
def api_list():
    qs, iface = request.args.get("q", ""), request.args.get("interface", "")
    sql, args = "SELECT * FROM peers WHERE 1=1", []
    if g.api_user["role"] != "admin":
        sql += " AND owner_id=?"
        args.append(g.api_user["id"])
    if qs:
        sql += " AND (name LIKE ? OR ip LIKE ?)"
        args += ["%" + qs + "%"] * 2
    if iface:
        i = db.get_iface_by_name(iface)
        sql += " AND interface_id=?"
        args.append(i["id"] if i else -1)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    args += [min(int(request.args.get("limit", 100)), 1000), int(request.args.get("offset", 0))]
    rows = [peer_json(p) for p in db.q(sql, args)]
    st = request.args.get("state")
    if st == "expiring":
        d = int(request.args.get("days", 3))
        rows = [r for r in rows if r["days_left"] is not None and 0 <= r["days_left"] <= d and r["state"] == "active"]
    elif st:
        rows = [r for r in rows if r["state"] == st]
    return jsonify(ok=True, peers=rows)


@app.route("/api/v1/peers/<ref>", methods=["GET"])
@api_auth
def api_get(ref):
    return jsonify(ok=True, peer=peer_json(find_peer(ref), True))


@app.route("/api/v1/peers/<ref>", methods=["DELETE"])
@api_auth
def api_delete(ref):
    if g.api_user["role"] != "admin" and not g.api_user["can_delete"]:
        raise ValueError("not allowed")
    core.delete_peer(find_peer(ref)["id"])
    return jsonify(ok=True)


@app.route("/api/v1/peers/<ref>/<action>", methods=["POST"])
@api_auth
def api_action(ref, action):
    p = find_peer(ref)
    j = request.get_json(force=True, silent=True) or {}
    u = g.api_user
    adm = u["role"] == "admin"
    if action in ("renew", "add_volume", "endpoint") and not adm and not (u["can_renew"] if action == "renew" else False):
        raise ValueError("not allowed")
    if action in ("enable", "disable"):
        db.x("UPDATE peers SET enabled=? WHERE id=?", (1 if action == "enable" else 0, p["id"]))
        core.sync_iface(p["interface_id"])
    elif action == "renew":
        days = int(j.get("days") or 0)
        gb = float(j["gb"]) if j.get("gb") not in (None, "") else None
        if j.get("plan_id"):
            plan = db.q("SELECT * FROM plans WHERE id=?", (int(j["plan_id"]),), one=True) or (_ for _ in ()).throw(ValueError("plan not found"))
            days, gb = plan["days"], plan["gb"]
        if not adm:
            cost = plan["reseller_price"] if j.get("plan_id") else (core.price_for(u, days, gb or 0) if days and (u["price_month"] or u["price_gb"]) else None)
            if cost is None:
                raise ValueError("send plan_id or days (price list must be set)")
            charge(u, cost, "renew %s" % p["name"])
        core.renew_peer(p["id"], days, gb, bool(j.get("reset_usage", True)) if adm else True)
        db.audit(u["username"], "api-renew", p["name"], p["id"])
    elif action == "add_volume":
        gb = float(j.get("gb") or 0)
        db.x("UPDATE peers SET quota_bytes=quota_bytes+? WHERE id=?", (core._quota(gb), p["id"]))
        core.sync_iface(p["interface_id"])
    elif action == "reset":
        db.x("UPDATE peers SET used_rx=0, used_tx=0 WHERE id=?", (p["id"],))
        core.sync_iface(p["interface_id"])
    elif action == "endpoint":
        db.x("UPDATE peers SET endpoint_override=? WHERE id=?", (str(j.get("endpoint", "")).strip(), p["id"]))
    elif action == "regen":
        core.regen_peer_keys(p["id"])
    elif action == "type":
        t = str(j.get("type", ""))
        if t not in engine.CFG_TYPES:
            raise ValueError("unknown type; use one of: " + ", ".join(engine.CFG_TYPES))
        db.x("UPDATE peers SET cfg_type=? WHERE id=?", (t, p["id"]))
    elif action == "clearflag":
        db.x("UPDATE peers SET flagged=0, blocked_until=0, strikes=0 WHERE id=?", (p["id"],))
        core.sync_iface(p["interface_id"])
    else:
        raise ValueError("unknown action")
    return jsonify(ok=True, peer=peer_json(db.q("SELECT * FROM peers WHERE id=?", (p["id"],), one=True), True))


@app.route("/api/v1/groups", methods=["POST"])
@api_auth
def api_group_create():
    j, u = request.get_json(force=True, silent=True) or {}, g.api_user
    names = j.get("interfaces") or []
    ifs = [db.get_iface_by_name(str(n)) for n in names] if names else allowed_ifaces(u)
    ifs = [i for i in ifs if i and i["id"] in {x["id"] for x in allowed_ifaces(u)}]
    if not ifs:
        raise ValueError("no interfaces")
    plan = db.q("SELECT * FROM plans WHERE id=?", (int(j["plan_id"]),), one=True) if j.get("plan_id") else None
    days, gb = (plan["days"], plan["gb"]) if plan else (int(j.get("days") or 0), float(j.get("gb") or 0))
    charge(u, _group_cost(u, plan, days, gb), "group %s" % j.get("name", ""))
    sid = core.create_group(u["id"], [i["id"] for i in ifs], str(j.get("name") or "user")[:60], days, gb, str(j.get("note", "")), str(j.get("type", "")))
    return jsonify(ok=True, group=group_json(core.group_view(db.q("SELECT * FROM subs WHERE id=?", (sid,), one=True))))


def group_json(s):
    return dict(id=s["id"], name=s["name"], state=s["state"], expire_at=s["expire_at"], days_left=s["days_left"],
                quota_bytes=s["quota_bytes"], used_bytes=s["used"], sub_url=public_base() + "/g/" + s["token"],
                members=[peer_json(p, True) for p in s["members"]])


def _find_group(ref):
    s = db.q("SELECT * FROM subs WHERE id=? OR token=?", (int(ref) if str(ref).isdigit() else -1, str(ref)), one=True)
    if not s or (g.api_user["role"] != "admin" and s["owner_id"] != g.api_user["id"]):
        raise ValueError("group not found")
    return s


@app.route("/api/v1/groups/<ref>", methods=["GET"])
@api_auth
def api_group_get(ref):
    return jsonify(ok=True, group=group_json(core.group_view(_find_group(ref))))


@app.route("/api/v1/groups/<ref>", methods=["DELETE"])
@api_auth
def api_group_delete(ref):
    if g.api_user["role"] != "admin" and not g.api_user["can_delete"]:
        raise ValueError("not allowed")
    core.delete_group(_find_group(ref)["id"])
    return jsonify(ok=True)


@app.route("/api/v1/groups/<ref>/<action>", methods=["POST"])
@api_auth
def api_group_action(ref, action):
    s, j, u = _find_group(ref), request.get_json(force=True, silent=True) or {}, g.api_user
    if action in ("enable", "disable"):
        core.set_group_enabled(s["id"], action == "enable")
    elif action == "renew":
        if u["role"] != "admin" and not u["can_renew"]:
            raise ValueError("not allowed")
        plan = db.q("SELECT * FROM plans WHERE id=?", (int(j["plan_id"]),), one=True) if j.get("plan_id") else None
        days = plan["days"] if plan else int(j.get("days") or 0)
        gb = plan["gb"] if plan else (float(j["gb"]) if j.get("gb") not in (None, "") else None)
        charge(u, _group_cost(u, plan, days, gb or 0), "renew group %s" % s["name"])
        core.renew_group(s["id"], days, gb, True)
    else:
        raise ValueError("unknown action")
    return jsonify(ok=True, group=group_json(core.group_view(db.q("SELECT * FROM subs WHERE id=?", (s["id"],), one=True))))


@app.route("/api/v1/stats")
@api_auth
def api_stats():
    u = g.api_user
    return jsonify(ok=True, stats=core.stats(None if u["role"] == "admin" else u["id"]), balance=u["balance"], role=u["role"])


@app.route("/api/v1/interfaces")
@api_auth
def api_ifaces():
    return jsonify(ok=True, interfaces=[dict(id=i["id"], name=i["name"], port=i["listen_port"], node=(i["node"]["name"] if i.get("node") else "local"), endpoint=i["endpoint_host"], up=core.iface_up(i)) for i in allowed_ifaces(g.api_user)])


@app.route("/api/v1/plans")
@api_auth
def api_plans():
    return jsonify(ok=True, plans=db.q("SELECT * FROM plans WHERE active=1"))


if __name__ == "__main__":
    app.run("0.0.0.0", int(os.environ.get("PORT", 8090)))
