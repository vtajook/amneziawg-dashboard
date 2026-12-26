"""CLI: python manage.py init | passwd USER [PASSWORD] | set KEY VALUE | info"""
import secrets
import sys
import time

from werkzeug.security import generate_password_hash

import db


def setpw(user, pw):
    row = db.q("SELECT id FROM users WHERE username=?", (user,), one=True)
    if row:
        db.x("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(pw), row["id"]))
    else:
        db.x("INSERT INTO users(username,pw_hash,role,created) VALUES(?,?,?,?)", (user, generate_password_hash(pw), "admin", int(time.time())))


if __name__ == "__main__":
    db.init()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "info"
    if cmd == "init":
        if db.q("SELECT id FROM users WHERE role='admin'", one=True):
            print("admin exists")
        else:
            pw = secrets.token_urlsafe(9)
            setpw("admin", pw)
            print("USERNAME=admin\nPASSWORD=" + pw)
    elif cmd == "passwd":
        user = sys.argv[2] if len(sys.argv) > 2 else "admin"
        pw = sys.argv[3] if len(sys.argv) > 3 else secrets.token_urlsafe(9)
        setpw(user, pw)
        print("USERNAME=%s\nPASSWORD=%s" % (user, pw))
    elif cmd == "set" and len(sys.argv) > 3:
        db.set_setting(sys.argv[2], sys.argv[3])
        print("ok")
    else:
        print([u["username"] for u in db.q("SELECT username FROM users")])
