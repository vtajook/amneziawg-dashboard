import csv
import functools
import io
import sqlite3
import hashlib
import json
import os
import re
import secrets
import time

from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, request, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import core
import db
import engine
import i18n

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


# ---------------------------------------------------------------- helpers
def lang():
    return request.cookies.get("lang") or db.get_setting("default_lang", "fa")


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    u = db.q("SELECT * FROM users WHERE id=? AND active=1", (uid,), one=True)
    return u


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
                title=db.get_setting("panel_title", "Amnezia Dashboard"),
                fmt_bytes=i18n.fmt_bytes, fmt_date=lambda ts, tm=False: i18n.fmt_date(ts, g.lang, tm),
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
    p["used"] = p["used_rx"] + p["used_tx"]
    p["online"] = bool(p["last_handshake"] and t - p["last_handshake"] < 180)
    p["days_left"] = int((p["expire_at"] - t) / 86400) if p["expire_at"] else None
    return p


def own_peer(pid):
    p = db.q("SELECT * FROM peers WHERE id=?", (pid,), one=True)
    if not p or (g.user["role"] != "admin" and p["owner_id"] != g.user["id"]):
        abort(404)
    return p


def charge(user, plan, note):
    """Deduct reseller price for plan. Raises ValueError when not allowed."""
    if user["role"] == "admin":
        return
    price = plan["reseller_price"] if plan else 0
    if user["balance"] < price:
        raise ValueError("insufficient balance")
    if price:
        db.ledger_add(user["id"], -price, note)


def make_peers(user, form):
    iface = db.get_iface(int(form["interface_id"]))
    if not iface:
        raise ValueError("interface not found")
    plan = None
    days, gb = int(form.get("days") or 0), float(form.get("gb") or 0)
    pid = int(form.get("plan_id") or 0)
    if pid:
        plan = db.q("SELECT * FROM plans WHERE id=? AND active=1", (pid,), one=True)
        if not plan:
            raise ValueError("plan not found")
        days, gb = plan["days"], plan["gb"]
    elif user["role"] != "admin":
        raise ValueError("plan required")
    count = max(1, min(int(form.get("count") or 1), 200))
    name = (form.get("name") or "user").strip()[:60]
    if user["role"] != "admin":
        have = db.q("SELECT COUNT(*) c FROM peers WHERE owner_id=?", (user["id"],), one=True)["c"]
        if user["max_peers"] and have + count > user["max_peers"]:
            raise ValueError("account limit reached")
        if user["balance"] < (plan["reseller_price"] if plan else 0) * count:
            raise ValueError("insufficient balance")
    names = [name] if count == 1 else ["%s-%d" % (name, i + 1) for i in range(count)]
    peers = core.create_peers(iface["id"], names, user["id"], days, gb, bool(form.get("start_on_connect")),
                              form.get("note", ""), form.get("endpoint_override", "").strip(), plan["id"] if plan else 0,
                              cfg_type=form.get("cfg_type", ""))
    for _ in peers:
        charge(user, plan, "new account %s" % name)
    db.audit(user["username"], "create", "%s x%d" % (name, count))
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
        ip = request.headers.get("CF-Connecting-IP") or request.remote_addr
        rec = [x for x in _fails.get(ip, []) if x > time.time() - 300]
        if len(rec) >= 5:
            abort(429)
        u = db.q("SELECT * FROM users WHERE username=? AND active=1", (request.form.get("username", ""),), one=True)
        if u and check_password_hash(u["pw_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"] = u["id"]
            session["csrf"] = secrets.token_hex(16)
            session.permanent = True
            return redirect(url_for("index"))
        rec.append(time.time())
        _fails[ip] = rec
        msg("Invalid username or password", "err")
    return render_template("login.html")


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
        i["up"] = engine.is_up(i["name"])
    return render_template("index.html", st=core.stats(owner), ifaces=ifs, srv=core.server_info())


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
    page = max(1, int(request.args.get("page", 1) or 1))
    per = 50
    pages = max(1, (len(rows) + per - 1) // per)
    plans = db.q("SELECT * FROM plans WHERE active=1 ORDER BY id")
    return render_template("peers.html", cfg_types=list(engine.CFG_TYPES), rows=rows[(page - 1) * per:page * per], total=len(rows), page=page, pages=pages,
                           ifaces=db.all_ifaces(), plans=plans, qs=qs, state=state, iid=iid)


@app.route("/peers/<int:pid>")
@login_required
def peer_page(pid):
    p = peer_view(own_peer(pid))
    iface = db.get_iface(p["interface_id"])
    conf = engine.render_client_conf(iface, p)
    return render_template("peer.html", cfg_types=list(engine.CFG_TYPES), cur_type=engine.cfg_type_of(iface, p), p=p, iface=iface, conf=conf, qr=qr_svg(conf),
                           link=public_base() + "/c/" + p["token"], ep=engine.endpoint_for(iface, p),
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
            db.audit(g.user["username"], "delete", p["name"])
            core.delete_peer(pid)
            return redirect(url_for("peers"))
        elif a == "renew":
            if not adm and not g.user["can_renew"]:
                abort(403)
            plan = None
            if f.get("plan_id"):
                plan = db.q("SELECT * FROM plans WHERE id=?", (int(f["plan_id"]),), one=True)
                charge(g.user, plan, "renew %s" % p["name"])
                core.renew_peer(pid, plan["days"], plan["gb"], True)
            elif adm:
                core.renew_peer(pid, int(f.get("days") or 0), float(f["gb"]) if f.get("gb", "") != "" else None, bool(f.get("reset")))
            else:
                abort(403)
        elif a == "reset":
            db.x("UPDATE peers SET used_rx=0, used_tx=0 WHERE id=?", (pid,))
            core.sync_iface(p["interface_id"])
        elif a == "clearflag":
            db.x("UPDATE peers SET flagged=0 WHERE id=?", (pid,))
            core.sync_iface(p["interface_id"])
        elif a == "regen":
            core.regen_peer_keys(pid)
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


@app.route("/backup")
@admin_required
def backup():
    path = os.path.join(db.DATA_DIR, "backup-%d.db" % core.now())
    src, dst = db.conn(), sqlite3.connect(path)
    src.backup(dst)
    dst.close()
    src.close()
    data = open(path, "rb").read()
    os.remove(path)
    db.audit(g.user["username"], "backup", "")
    return Response(data, mimetype="application/octet-stream", headers={"Content-Disposition": "attachment; filename=amnezia-dashboard-backup.db"})


@app.route("/audit")
@admin_required
def audit_page():
    return render_template("audit.html", rows=db.q("SELECT * FROM audit ORDER BY id DESC LIMIT 200"))


@app.route("/c/<token>")
def conf_download(token):
    p = db.q("SELECT * FROM peers WHERE token=?", (token,), one=True)
    if not p:
        abort(404)
    conf = engine.render_client_conf(db.get_iface(p["interface_id"]), p)
    if not conf:
        abort(404)
    return Response(conf, mimetype="text/plain", headers={"Content-Disposition": 'attachment; filename="%s.conf"' % re.sub(r"[^\w.-]", "_", p["name"])})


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
        i["up"] = engine.is_up(i["name"])
        i["peers"] = db.q("SELECT COUNT(*) c FROM peers WHERE interface_id=?", (i["id"],), one=True)["c"]
    out_if, ip = engine.detect_network()
    return render_template("interfaces.html", cfg_types=list(engine.CFG_TYPES), ifaces=ifs, importable=importable, defaults=dict(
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
                db.x("""UPDATE interfaces SET address=?, listen_port=?, endpoint_host=?, endpoint_port=?, dns=?, mtu=?,
                        out_iface=?, pub_ip=?, extra_ports=?, sig_preset=?, sig_value=? WHERE id=?""",
                     (f["address"], int(f["listen_port"]), f["endpoint_host"].strip(), int(f["endpoint_port"] or f["listen_port"]),
                      f["dns"].strip(), int(f["mtu"] or 1380), f["out_iface"].strip(), f["pub_ip"].strip(),
                      f.get("extra_ports", "").strip(), f.get("sig_preset", "standard"), f.get("sig_value", "").strip(), iid))
                core.sync_iface(iid)
                ok, m = engine.restart(i["name"])  # PostUp rules / port / address need a restart
                msg("saved; restart: " + (m or "ok"), "ok" if ok else "err")
            elif a == "regen":
                prof = f.get("profile", i["profile"])
                db.x("UPDATE interfaces SET params=?, profile=? WHERE id=?", (json.dumps(engine.gen_params(prof)), prof, iid))
                core.sync_iface(iid)
                ok, m = engine.restart(i["name"])
                msg("regenerated; restart: " + (m or "ok"), "ok" if ok else "err")
            elif a == "start":
                db.x("UPDATE interfaces SET enabled=1 WHERE id=?", (iid,))
                core.sync_iface(iid)
                ok, m = engine.up(i["name"])
                msg(m or "started", "ok" if ok else "err")
            elif a == "stop":
                db.x("UPDATE interfaces SET enabled=0 WHERE id=?", (iid,))
                ok, m = engine.down(i["name"])
                msg(m or "stopped", "ok" if ok else "err")
            elif a == "delete":
                core.delete_interface(iid)
                return redirect(url_for("interfaces"))
        except Exception as e:
            msg(str(e), "err")
        return redirect(url_for("interface_page", iid=iid))
    i["up"] = engine.is_up(i["name"])
    return render_template("interface.html", cfg_types=list(engine.CFG_TYPES), i=i, log=engine.journal(i["name"]), params=engine.params_lines(i["params"]))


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
    if request.method == "POST":
        f, a = request.form, request.form.get("a")
        try:
            if a == "add":
                db.x("INSERT INTO users(username,pw_hash,role,balance,max_peers,can_delete,can_renew,created) VALUES(?,?,?,?,?,?,?,?)",
                     (f["username"].strip(), generate_password_hash(f["password"]), "reseller", 0, int(f.get("max_peers") or 0),
                      1 if f.get("can_delete") else 0, 1 if f.get("can_renew") else 0, core.now()))
            elif a == "topup":
                core_user = int(f["id"])
                db.ledger_add(core_user, int(f["amount"]), f.get("note") or "topup")
            elif a == "toggle":
                db.x("UPDATE users SET active=1-active WHERE id=? AND role='reseller'", (int(f["id"]),))
            elif a == "passwd":
                db.x("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(f["password"]), int(f["id"])))
            elif a == "perms":
                db.x("UPDATE users SET max_peers=?, can_delete=?, can_renew=? WHERE id=?",
                     (int(f.get("max_peers") or 0), 1 if f.get("can_delete") else 0, 1 if f.get("can_renew") else 0, int(f["id"])))
        except Exception as e:
            msg(str(e), "err")
        return redirect(url_for("resellers"))
    rows = db.q("SELECT * FROM users WHERE role='reseller' ORDER BY id")
    for r in rows:
        r["peers"] = db.q("SELECT COUNT(*) c FROM peers WHERE owner_id=?", (r["id"],), one=True)["c"]
    led = db.q("SELECT l.*, u.username FROM ledger l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 60")
    return render_template("resellers.html", rows=rows, ledger=led)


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
    if request.method == "POST":
        f, a = request.form, request.form.get("a")
        if a == "password":
            if len(f.get("password", "")) < 6:
                msg("password too short", "err")
            else:
                db.x("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(f["password"]), g.user["id"]))
                msg(i18n.make_t(g.lang)("saved"))
        elif a == "general" and g.user["role"] == "admin":
            for k in ("panel_title", "public_url", "single_user", "su_ips", "su_window", "default_lang", "auto_delete_days"):
                if k in f:
                    db.set_setting(k, f[k].strip())
            msg(i18n.make_t(g.lang)("saved"))
        return redirect(url_for("settings"))
    s = {k: db.get_setting(k, d) for k, d in (("auto_delete_days", "0"), ("public_url", ""), ("single_user", "off"), ("su_ips", "3"), ("su_window", "600"), ("default_lang", "fa"))}
    return render_template("settings.html", s=s)


# ---------------------------------------------------------------- JSON API for bots
def api_auth(f):
    @functools.wraps(f)
    def w(*a, **k):
        key = (request.headers.get("Authorization", "").replace("Bearer ", "") or request.headers.get("X-API-Key", "")).strip()
        row = db.q("SELECT * FROM api_keys WHERE key_hash=?", (hashlib.sha256(key.encode()).hexdigest(),), one=True) if key else None
        if not row:
            return jsonify(ok=False, error="unauthorized"), 401
        db.x("UPDATE api_keys SET last_used=? WHERE id=?", (core.now(), row["id"]))
        try:
            return f(*a, **k)
        except (ValueError, KeyError) as e:
            return jsonify(ok=False, error=str(e)), 400
    return w


def find_peer(ref):
    ref = str(ref)
    p = None
    if ref.isdigit():
        p = db.q("SELECT * FROM peers WHERE id=?", (int(ref),), one=True)
    if not p:
        p = db.q("SELECT * FROM peers WHERE token=? OR public_key=? OR name=?", (ref, ref, ref), one=True)
    if not p:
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
             type=engine.cfg_type_of(iface, p), token=p["token"], config_url=public_base() + "/c/" + p["token"], qr_url=public_base() + "/c/" + p["token"] + "/qr")
    if with_config:
        d["config"] = engine.render_client_conf(iface, p)
    return d


@app.route("/api/v1/peers", methods=["POST"])
@api_auth
def api_create():
    j = request.get_json(force=True, silent=True) or {}
    iface = None
    if j.get("interface"):
        iface = db.get_iface_by_name(str(j["interface"])) or (db.get_iface(int(j["interface"])) if str(j["interface"]).isdigit() else None)
    iface = iface or (db.all_ifaces() or [None])[0]
    if not iface:
        raise ValueError("no interface")
    days, gb = int(j.get("days") or 0), float(j.get("gb") or 0)
    if j.get("plan_id"):
        plan = db.q("SELECT * FROM plans WHERE id=?", (int(j["plan_id"]),), one=True) or (_ for _ in ()).throw(ValueError("plan not found"))
        days, gb = plan["days"], plan["gb"]
    count = max(1, min(int(j.get("count") or 1), 200))
    name = str(j.get("name") or "user")[:60]
    names = [name] if count == 1 else ["%s-%d" % (name, i + 1) for i in range(count)]
    ps = core.create_peers(iface["id"], names, 1, days, gb, bool(j.get("start_on_connect")), str(j.get("note", "")),
                           str(j.get("endpoint", "")).strip(), int(j.get("plan_id") or 0),
                           cfg_type=str(j.get("type", "")))
    out = [peer_json(db.q("SELECT * FROM peers WHERE id=?", (p["id"],), one=True), True) for p in ps]
    return jsonify(ok=True, peer=out[0], peers=out) if count > 1 else jsonify(ok=True, peer=out[0])


@app.route("/api/v1/peers", methods=["GET"])
@api_auth
def api_list():
    qs, iface = request.args.get("q", ""), request.args.get("interface", "")
    sql, args = "SELECT * FROM peers WHERE 1=1", []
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
    core.delete_peer(find_peer(ref)["id"])
    return jsonify(ok=True)


@app.route("/api/v1/peers/<ref>/<action>", methods=["POST"])
@api_auth
def api_action(ref, action):
    p = find_peer(ref)
    j = request.get_json(force=True, silent=True) or {}
    if action in ("enable", "disable"):
        db.x("UPDATE peers SET enabled=? WHERE id=?", (1 if action == "enable" else 0, p["id"]))
        core.sync_iface(p["interface_id"])
    elif action == "renew":
        days = int(j.get("days") or 0)
        gb = float(j["gb"]) if j.get("gb") not in (None, "") else None
        if j.get("plan_id"):
            plan = db.q("SELECT * FROM plans WHERE id=?", (int(j["plan_id"]),), one=True) or (_ for _ in ()).throw(ValueError("plan not found"))
            days, gb = plan["days"], plan["gb"]
        core.renew_peer(p["id"], days, gb, bool(j.get("reset_usage", True)))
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
        db.x("UPDATE peers SET flagged=0 WHERE id=?", (p["id"],))
        core.sync_iface(p["interface_id"])
    else:
        raise ValueError("unknown action")
    return jsonify(ok=True, peer=peer_json(db.q("SELECT * FROM peers WHERE id=?", (p["id"],), one=True), True))


@app.route("/api/v1/stats")
@api_auth
def api_stats():
    return jsonify(ok=True, stats=core.stats())


@app.route("/api/v1/interfaces")
@api_auth
def api_ifaces():
    return jsonify(ok=True, interfaces=[dict(id=i["id"], name=i["name"], port=i["listen_port"], endpoint=i["endpoint_host"], up=engine.is_up(i["name"])) for i in db.all_ifaces()])


@app.route("/api/v1/plans")
@api_auth
def api_plans():
    return jsonify(ok=True, plans=db.q("SELECT * FROM plans WHERE active=1"))


if __name__ == "__main__":
    app.run("0.0.0.0", int(os.environ.get("PORT", 8090)))
