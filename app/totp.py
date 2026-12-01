"""TOTP (RFC 6238) with stdlib only."""
import base64
import hashlib
import hmac
import secrets
import struct
import time


def new_secret():
    return base64.b32encode(secrets.token_bytes(10)).decode().rstrip("=")


def code(secret, t=None, step=30):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    c = struct.pack(">Q", int((t or time.time()) // step))
    h = hmac.new(key, c, hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** 6)


def verify(secret, token):
    token = (token or "").strip().replace(" ", "")
    if not token.isdigit():
        return False
    now = time.time()
    return any(hmac.compare_digest(code(secret, now + d * 30), token) for d in (-1, 0, 1))


def uri(secret, user, issuer="Amnezia Dashboard"):
    return "otpauth://totp/%s:%s?secret=%s&issuer=%s" % (issuer.replace(" ", "%20"), user, secret, issuer.replace(" ", "%20"))
