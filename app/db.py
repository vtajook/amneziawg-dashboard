import json
import os
import sqlite3
import time

DATA_DIR = os.environ.get("AD_DATA", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
DB_PATH = os.path.join(DATA_DIR, "panel.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw_hash TEXT, role TEXT DEFAULT 'reseller',
  balance INTEGER DEFAULT 0, max_peers INTEGER DEFAULT 0, can_delete INTEGER DEFAULT 0,
  can_renew INTEGER DEFAULT 1, active INTEGER DEFAULT 1, created INTEGER,
  price_month INTEGER DEFAULT 0, price_gb INTEGER DEFAULT 0, price_extra_month INTEGER DEFAULT 0,
  allowed_ifaces TEXT DEFAULT '', api_key_hash TEXT DEFAULT '', max_tests INTEGER DEFAULT 3, totp_secret TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS interfaces(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE, listen_port INTEGER, address TEXT, endpoint_host TEXT,
  endpoint_port INTEGER, dns TEXT, mtu INTEGER, out_iface TEXT, pub_ip TEXT, extra_ports TEXT,
  private_key TEXT, public_key TEXT, profile TEXT, params TEXT, sig_preset TEXT, sig_value TEXT,
  enabled INTEGER DEFAULT 1, node_id INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS plans(
  id INTEGER PRIMARY KEY, name TEXT, days INTEGER, gb REAL, price INTEGER DEFAULT 0,
  reseller_price INTEGER DEFAULT 0, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS peers(
  id INTEGER PRIMARY KEY, interface_id INTEGER, name TEXT, note TEXT DEFAULT '', owner_id INTEGER,
  ip TEXT, private_key TEXT, public_key TEXT UNIQUE, psk TEXT, token TEXT UNIQUE,
  enabled INTEGER DEFAULT 1, created INTEGER, expire_at INTEGER DEFAULT 0, duration_days INTEGER DEFAULT 0,
  start_on_connect INTEGER DEFAULT 0, quota_bytes INTEGER DEFAULT 0, used_rx INTEGER DEFAULT 0,
  used_tx INTEGER DEFAULT 0, last_rx INTEGER DEFAULT 0, last_tx INTEGER DEFAULT 0,
  last_handshake INTEGER DEFAULT 0, last_endpoint TEXT DEFAULT '', endpoint_override TEXT DEFAULT '',
  flagged INTEGER DEFAULT 0, plan_id INTEGER DEFAULT 0, cfg_type TEXT DEFAULT '', blocked_until INTEGER DEFAULT 0,
  strikes INTEGER DEFAULT 0, is_test INTEGER DEFAULT 0, sub_id INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_peers_if ON peers(interface_id);
CREATE INDEX IF NOT EXISTS idx_peers_owner ON peers(owner_id);
CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY, name TEXT, key_hash TEXT UNIQUE, created INTEGER, last_used INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY, name TEXT, url TEXT, token TEXT, fingerprint TEXT DEFAULT '', enabled INTEGER DEFAULT 1, created INTEGER);
CREATE TABLE IF NOT EXISTS subs(id INTEGER PRIMARY KEY, token TEXT UNIQUE, name TEXT, owner_id INTEGER, quota_bytes INTEGER DEFAULT 0, expire_at INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, created INTEGER);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER, user TEXT, action TEXT, detail TEXT, peer_id INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS traffic_daily(day TEXT, iface_id INTEGER, rx INTEGER DEFAULT 0, tx INTEGER DEFAULT 0, PRIMARY KEY(day, iface_id));
CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, user_id INTEGER, amount INTEGER, balance_after INTEGER, note TEXT, ts INTEGER);
"""


def conn():
    os.makedirs(DATA_DIR, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=30000")
    return c


def init():
    c = conn()
    c.executescript(SCHEMA)
    for stmt in ("ALTER TABLE peers ADD COLUMN cfg_type TEXT DEFAULT ''",
                 "ALTER TABLE interfaces ADD COLUMN node_id INTEGER DEFAULT 0",
                 "ALTER TABLE peers ADD COLUMN blocked_until INTEGER DEFAULT 0", "ALTER TABLE peers ADD COLUMN strikes INTEGER DEFAULT 0",
                 "ALTER TABLE peers ADD COLUMN is_test INTEGER DEFAULT 0", "ALTER TABLE peers ADD COLUMN sub_id INTEGER DEFAULT 0", "ALTER TABLE audit ADD COLUMN peer_id INTEGER DEFAULT 0",
                 "ALTER TABLE users ADD COLUMN price_month INTEGER DEFAULT 0", "ALTER TABLE users ADD COLUMN price_gb INTEGER DEFAULT 0",
                 "ALTER TABLE users ADD COLUMN price_extra_month INTEGER DEFAULT 0", "ALTER TABLE users ADD COLUMN allowed_ifaces TEXT DEFAULT ''",
                 "ALTER TABLE users ADD COLUMN api_key_hash TEXT DEFAULT ''", "ALTER TABLE users ADD COLUMN max_tests INTEGER DEFAULT 3",
                 "ALTER TABLE users ADD COLUMN totp_secret TEXT DEFAULT ''",
                 "ALTER TABLE peers ADD COLUMN fu_anchor INTEGER DEFAULT 0", "ALTER TABLE peers ADD COLUMN fu_idx INTEGER DEFAULT -1",
                 "ALTER TABLE peers ADD COLUMN fu_base INTEGER DEFAULT 0"):
        try:
            c.execute(stmt)
        except sqlite3.OperationalError:
            pass
    c.commit()
    c.close()


def q(sql, args=(), one=False):
    c = conn()
    try:
        rows = [dict(r) for r in c.execute(sql, args).fetchall()]
    finally:
        c.close()
    return (rows[0] if rows else None) if one else rows


def x(sql, args=()):
    c = conn()
    try:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid
    finally:
        c.close()


def xmany(sql, rows):
    c = conn()
    try:
        c.executemany(sql, rows)
        c.commit()
    finally:
        c.close()


def get_setting(key, default=None):
    r = q("SELECT value FROM settings WHERE key=?", (key,), one=True)
    return r["value"] if r else default


def set_setting(key, value):
    x("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def iface_row(r):
    if r:
        r["params"] = json.loads(r["params"] or "{}")
        r["node"] = q("SELECT * FROM nodes WHERE id=?", (r["node_id"],), one=True) if r.get("node_id") else None
    return r


def get_iface(i):
    return iface_row(q("SELECT * FROM interfaces WHERE id=?", (i,), one=True))


def get_iface_by_name(n):
    return iface_row(q("SELECT * FROM interfaces WHERE name=?", (n,), one=True))


def all_ifaces():
    return [iface_row(r) for r in q("SELECT * FROM interfaces ORDER BY id")]


def ledger_add(user_id, amount, note):
    u = q("SELECT balance FROM users WHERE id=?", (user_id,), one=True)
    nb = (u["balance"] if u else 0) + amount
    x("UPDATE users SET balance=? WHERE id=?", (nb, user_id))
    x("INSERT INTO ledger(user_id,amount,balance_after,note,ts) VALUES(?,?,?,?,?)", (user_id, amount, nb, note, int(time.time())))
    return nb


def audit(user, action, detail="", peer_id=0):
    x("INSERT INTO audit(ts,user,action,detail,peer_id) VALUES(?,?,?,?,?)", (int(time.time()), user, action, str(detail)[:300], peer_id))
