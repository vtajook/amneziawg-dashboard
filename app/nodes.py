"""Remote node client. Talks to agent/node_agent.py over HTTPS with a pinned certificate and HMAC auth."""
import hashlib
import hmac
import http.client
import json
import ssl
import time
from urllib.parse import urlsplit


def rpc(node, op, timeout=20, **args):
    u = urlsplit(node["url"] if "://" in node["url"] else "https://" + node["url"])
    body = json.dumps({"op": op, "args": args}).encode()
    ts = str(int(time.time()))
    sig = hmac.new(node["token"].encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        conn.connect()
        if u.scheme == "https":
            fp = hashlib.sha256(conn.sock.getpeercert(True)).hexdigest()
            want = (node.get("fingerprint") or "").replace(":", "").strip().lower()
            if not want or fp != want:
                raise RuntimeError("certificate fingerprint mismatch (node reports %s)" % fp)
        conn.request("POST", "/rpc", body, {"Content-Type": "application/json", "X-Ts": ts, "X-Sig": sig})
        r = conn.getresponse()
        data = json.loads(r.read() or b"{}")
        if r.status != 200 or not data.get("ok"):
            raise RuntimeError(data.get("error") or "HTTP %d" % r.status)
        return data.get("result")
    except (OSError, ValueError) as e:
        raise RuntimeError("node unreachable: %s" % e)
    finally:
        conn.close()
