"""Backups (local + Telegram), restore, Telegram helpers."""
import gzip
import json
import os
import shutil
import sqlite3
import time
import urllib.request
import uuid

import db

BACKUP_DIR = os.path.join(db.DATA_DIR, "backups")
_last = {"ts": 0}


def tg_ready():
    return bool(db.get_setting("tg_token") and db.get_setting("tg_chat"))


def tg_send(text):
    if not tg_ready():
        return False
    try:
        data = json.dumps({"chat_id": db.get_setting("tg_chat"), "text": text[:4000]}).encode()
        req = urllib.request.Request("https://api.telegram.org/bot%s/sendMessage" % db.get_setting("tg_token"), data,
                                     {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=20).read()
        return True
    except Exception as e:
        print("tg_send:", e, flush=True)
        return False


def tg_send_file(path, caption=""):
    if not tg_ready():
        return False
    try:
        b = uuid.uuid4().hex
        body = b""
        for k, v in (("chat_id", db.get_setting("tg_chat")), ("caption", caption[:900])):
            body += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n" % (b, k, v)).encode()
        body += ("--%s\r\nContent-Disposition: form-data; name=\"document\"; filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                 % (b, os.path.basename(path))).encode() + open(path, "rb").read() + ("\r\n--%s--\r\n" % b).encode()
        req = urllib.request.Request("https://api.telegram.org/bot%s/sendDocument" % db.get_setting("tg_token"), body,
                                     {"Content-Type": "multipart/form-data; boundary=" + b})
        urllib.request.urlopen(req, timeout=120).read()
        return True
    except Exception as e:
        print("tg_send_file:", e, flush=True)
        return False


def make_backup(reason="manual"):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    name = "amnezia-%s.db.gz" % time.strftime("%Y%m%d-%H%M%S")
    tmp = os.path.join(BACKUP_DIR, name[:-3])
    src, dst = db.conn(), sqlite3.connect(tmp)
    src.backup(dst)
    dst.close()
    src.close()
    path = os.path.join(BACKUP_DIR, name)
    with open(tmp, "rb") as f, gzip.open(path, "wb") as g:
        shutil.copyfileobj(f, g)
    os.remove(tmp)
    prune()
    return path


def list_backups():
    if not os.path.isdir(BACKUP_DIR):
        return []
    out = []
    for n in sorted(os.listdir(BACKUP_DIR), reverse=True):
        if n.endswith(".db.gz"):
            p = os.path.join(BACKUP_DIR, n)
            out.append({"name": n, "size": os.path.getsize(p), "ts": int(os.path.getmtime(p))})
    return out


def prune():
    keep = int(db.get_setting("backup_keep", "10") or 10)
    for b in list_backups()[keep:]:
        try:
            os.remove(os.path.join(BACKUP_DIR, b["name"]))
        except OSError:
            pass


def preview(path):
    """Open a (gz) backup read-only and return counts, or raise."""
    raw = path
    if path.endswith(".gz"):
        raw = path[:-3] + ".preview"
        with gzip.open(path, "rb") as f, open(raw, "wb") as g:
            shutil.copyfileobj(f, g)
    try:
        c = sqlite3.connect(raw)
        info = {t: c.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0] for t in ("peers", "interfaces", "users", "plans")}
        c.close()
    finally:
        if raw != path:
            os.remove(raw)
    return info


def restore(path):
    make_backup("pre-restore")
    raw = path
    if path.endswith(".gz"):
        raw = path[:-3] + ".restore"
        with gzip.open(path, "rb") as f, open(raw, "wb") as g:
            shutil.copyfileobj(f, g)
    shutil.copyfile(raw, db.DB_PATH)
    if raw != path:
        os.remove(raw)
    for ext in ("-wal", "-shm"):
        try:
            os.remove(db.DB_PATH + ext)
        except OSError:
            pass
    db.init()


def scheduled_tick():
    hours = int(db.get_setting("backup_interval_h", "0") or 0)
    if not hours:
        return
    last = int(db.get_setting("backup_last", "0") or 0)
    if time.time() - last < hours * 3600:
        return
    db.set_setting("backup_last", int(time.time()))
    p = make_backup("auto")
    if db.get_setting("backup_tg", "1") == "1":
        tg_send_file(p, "Amnezia Dashboard backup " + time.strftime("%Y-%m-%d %H:%M"))
