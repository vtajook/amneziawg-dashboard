"""AmneziaWG engine layer: keys, obfuscation params, config rendering, awg/systemd control.

Set AWG_DRY_RUN=1 to run the panel without awg binaries (for development/tests).
"""
import base64
import ipaddress
import os
import random
import re
import secrets
import subprocess
import threading

DRY = os.environ.get("AWG_DRY_RUN") == "1"
CONF_DIR = os.environ.get("AWG_CONF_DIR", "/etc/amnezia/amneziawg")
_locks = {}
_glock = threading.Lock()


def iface_lock(name):
    with _glock:
        return _locks.setdefault(name, threading.RLock())


# ---------------------------------------------------------------- keys (pure python X25519)
_P = 2 ** 255 - 19


def _clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def _x25519(k, u):
    k = int.from_bytes(_clamp(k), "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % _P
        AA = A * A % _P
        B = (x2 - z2) % _P
        BB = B * B % _P
        E = (AA - BB) % _P
        C = (x3 + z3) % _P
        D = (x3 - z3) % _P
        DA = D * A % _P
        CB = C * B % _P
        x3 = pow(DA + CB, 2, _P)
        z3 = x1 * pow(DA - CB, 2, _P) % _P
        x2 = AA * BB % _P
        z2 = E * (AA + 121665 * E) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def gen_private():
    return base64.b64encode(_clamp(secrets.token_bytes(32))).decode()


def pub_from_private(priv_b64):
    return base64.b64encode(_x25519(base64.b64decode(priv_b64), (9).to_bytes(32, "little"))).decode()


def gen_psk():
    return base64.b64encode(secrets.token_bytes(32)).decode()


# ---------------------------------------------------------------- obfuscation params
PROFILES = ("classic", "v31")


def gen_params(profile="v31"):
    r = random.SystemRandom()
    p = {"Jc": r.randint(4, 8), "Jmin": r.randint(40, 80), "Jmax": r.randint(600, 1000)}
    while True:
        s1, s2 = r.randint(15, 120), r.randint(15, 120)
        if s1 + 56 != s2:
            break
    p["S1"], p["S2"] = s1, s2
    if profile == "v31":
        # header protection needs every S >= 12 (nonce size), else the engine/app refuses the config
        p["S3"], p["S4"] = r.randint(16, 40), r.randint(12, 24)
    hs = set()
    while len(hs) < 4:
        hs.add(r.randint(5, 2 ** 31 - 1))
    hs = list(hs)
    r.shuffle(hs)
    for i, h in enumerate(hs, 1):
        p["H%d" % i] = h
    if profile == "v31":
        p["HeaderProtectionKey"] = base64.b64encode(secrets.token_bytes(32)).decode()
        p["ContentPaddingAddition"] = "10-50"
        p["RekeyAfterTime"] = "100-150"
        p["RekeyTimeout"] = "4-7"
        p["RejectAfterTime"] = "180-240"
        p["KeepaliveTimeout"] = "8-20"
        p["MaxHandshakeAttempts"] = "12-18"
        p["RandomTrailers"] = "on"
        p["DisableCookies"] = "off"
    return p


PARAM_ORDER = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
               "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout",
               "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers",
               "DisableCookies"]


HP_MIN_PAD = 12   # amneziawg-go: "S%d must be at least 12 to use header protection"


def fix_params(params):
    """Repair params the engine would reject. Returns True if something changed."""
    changed = False
    if params.get("HeaderProtectionKey"):
        r = random.SystemRandom()
        for k in ("S1", "S2", "S3", "S4"):
            try:
                v = int(params.get(k, 0))
            except (TypeError, ValueError):
                v = 0
            if v < HP_MIN_PAD:
                params[k] = r.randint(HP_MIN_PAD, 24)
                changed = True
        if int(params["S1"]) + 56 == int(params["S2"]):
            params["S2"] = int(params["S2"]) + 1
            changed = True
    try:
        if int(params.get("Jmin", 0)) > int(params.get("Jmax", 0)):
            params["Jmin"], params["Jmax"] = params["Jmax"], params["Jmin"]
            changed = True
    except (TypeError, ValueError):
        pass
    return changed


def params_lines(params):
    return ["%s = %s" % (k, params[k]) for k in PARAM_ORDER if k in params and str(params[k]) != ""]


def dns_signature(domain="google.com"):
    """I1 packet that looks like a DNS A query (useful on UDP/53)."""
    q = b"".join(bytes([len(x)]) + x.encode() for x in domain.strip(".").split(".")) + b"\x00"
    return "<r 2><b 0x01000001000000000000><b 0x%s><b 0x00010001>" % q.hex()


# Config types shown to users: simple names, signature is client-side only.
CFG_TYPES = {
    "standard": {"sig": "", "port": None},
    "dns": {"sig": None, "port": None},
    "quic": {"sig": "<b 0xc00000000108><r 8><b 0x00><b 0x00><r 1170>", "port": None},
    "stun": {"sig": "<b 0x000100002112a442><r 12>", "port": None},
}


def cfg_type_of(iface, peer):
    t = (peer.get("cfg_type") or iface.get("sig_preset") or "standard")
    return t if t in CFG_TYPES else "standard"


def signature_line(iface, cfg_type="standard"):
    if iface["profile"] != "v31" or cfg_type not in CFG_TYPES:
        return ""
    sig = CFG_TYPES[cfg_type]["sig"]
    if cfg_type == "dns":
        sig = dns_signature(iface.get("sig_value") or "google.com")
    return ("I1 = " + sig) if sig else ""


def allowed_ports(iface):
    ports = {int(iface["listen_port"])}
    ports |= {int(x) for x in (iface.get("extra_ports") or "").split(",") if x.strip().isdigit()}
    return ports


# ---------------------------------------------------------------- network helpers
def detect_network():
    """Return (out_iface, public_ip_guess)."""
    try:
        out = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=5).stdout
        dev = re.search(r"dev (\S+)", out)
        src = re.search(r"src (\S+)", out)
        return (dev.group(1) if dev else "eth0"), (src.group(1) if src else "")
    except Exception:
        return "eth0", ""


def host_ips(cidr):
    net = ipaddress.ip_interface(cidr).network
    return net.hosts()


def alloc_ip(cidr, used):
    server = ipaddress.ip_interface(cidr).ip
    for h in host_ips(cidr):
        # skip x.x.x.0 / x.x.x.255 inside big subnets: some client apps treat them as network/broadcast
        if h.version == 4 and (int(h) & 0xff) in (0, 255):
            continue
        if h != server and str(h) not in used:
            return str(h)
    raise RuntimeError("no free IP in %s" % cidr)


def validate_resize(old_cidr, new_cidr):
    o, n = ipaddress.ip_interface(old_cidr), ipaddress.ip_interface(new_cidr)
    if o.ip != n.ip:
        raise ValueError("server address must stay the same")
    if not o.network.subnet_of(n.network):
        raise ValueError("new subnet must contain the old one")
    return True


# ---------------------------------------------------------------- config rendering
def _rules(iface, op):
    out = iface["out_iface"] or "eth0"
    net = str(ipaddress.ip_interface(iface["address"]).network)
    cmds = [
        # -I: put the accept rules first, before ufw/docker chains that would drop forwarded traffic
        "iptables -%s FORWARD -i %%i -j ACCEPT" % ("I" if op == "A" else op),
        "iptables -%s FORWARD -o %%i -j ACCEPT" % ("I" if op == "A" else op),
        "iptables -t nat -%s POSTROUTING -s %s -o %s -j MASQUERADE" % (op, net, out),
        # TCP inside the tunnel uses a segment size that fits the tunnel MTU (no stalls on big downloads)
        "iptables -t mangle -%s FORWARD -i %%i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" % op,
        "iptables -t mangle -%s FORWARD -o %%i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" % op,
    ]
    # Endpoint on a second IP of this server (e.g. main IP filtered, clients use .208): DNAT it to the main IP.
    # conntrack then sends every reply back FROM the IP the client used; without this the reply leaves
    # from the main IP and the app stays on "connecting" (rx 0).
    eh = (iface.get("endpoint_host") or "").strip()
    if (iface.get("pub_ip") and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", eh) and eh != iface["pub_ip"]):
        cmds.append("iptables -t nat -%s PREROUTING -d %s -p udp --dport %s -j DNAT --to-destination %s:%s"
                    % ("I" if op == "A" else op, eh, iface.get("endpoint_port") or iface["listen_port"], iface["pub_ip"], iface["listen_port"]))
        if op == "A":   # old un-NATed UDP flows would keep bypassing the rule until they time out
            cmds.append("conntrack -D -p udp -d %s 2>/dev/null || true" % eh)
    for pt in [x.strip() for x in (iface.get("extra_ports") or "").split(",") if x.strip().isdigit()]:
        if iface.get("pub_ip"):
            cmds.append("iptables -t nat -%s PREROUTING -d %s -p udp --dport %s -j DNAT --to-destination %s:%s"
                        % (op, iface["pub_ip"], pt, iface["pub_ip"], iface["listen_port"]))
        else:
            cmds.append("iptables -t nat -%s PREROUTING -p udp --dport %s -j REDIRECT --to-ports %s"
                        % (op, pt, iface["listen_port"]))
    return cmds


def render_server_conf(iface, peers):
    L = ["# Managed by Amnezia Dashboard - do not edit by hand", "[Interface]",
         "Address = %s" % iface["address"], "ListenPort = %s" % iface["listen_port"],
         "PrivateKey = %s" % iface["private_key"]]
    L += params_lines(iface["params"])
    L.append("PostUp = " + "; ".join(_rules(iface, "A")))
    L.append("PostDown = " + "; ".join(c + " || true" for c in _rules(iface, "D")))
    for p in peers:
        L += ["", "[Peer]", "# %s" % re.sub(r"[\r\n]", " ", p["name"]), "PublicKey = %s" % p["public_key"]]
        if p["psk"]:
            L.append("PresharedKey = %s" % p["psk"])
        L.append("AllowedIPs = %s/32" % p["ip"])
    return "\n".join(L) + "\n"


def endpoint_for(iface, peer):
    ov = (peer.get("endpoint_override") or "").strip()
    host = iface["endpoint_host"] or iface["pub_ip"] or "SERVER_IP"
    port = iface["endpoint_port"] or iface["listen_port"]
    # the config type only changes the disguise (I1); the port is always the one set on the interface
    if ov:
        if ov.startswith(":"):
            port = ov[1:]
        elif ":" in ov:
            host, port = ov.rsplit(":", 1)
        else:
            host = ov
    return "%s:%s" % (host, port)


def render_client_conf(iface, peer):
    if not peer["private_key"]:
        return None
    L = ["[Interface]", "PrivateKey = %s" % peer["private_key"], "Address = %s/32" % peer["ip"]]
    if iface["dns"]:
        L.append("DNS = %s" % iface["dns"])
    if iface["mtu"]:
        L.append("MTU = %s" % iface["mtu"])
    L.append("")
    L += params_lines(iface["params"])
    sig = signature_line(iface, cfg_type_of(iface, peer))
    if sig:
        L += ["", sig]
    L += ["", "[Peer]", "PublicKey = %s" % iface["public_key"]]
    if peer["psk"]:
        L.append("PresharedKey = %s" % peer["psk"])
    L += ["Endpoint = %s" % endpoint_for(iface, peer), "AllowedIPs = 0.0.0.0/0", "PersistentKeepalive = 25"]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- process control (local or remote node)
def _run(cmd, **kw):
    if DRY:
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 60), **kw)


def _node(iface):
    return iface.get("node") if iface else None


def _rpc(iface, op, **args):
    import nodes
    return nodes.rpc(_node(iface), op, **args)


def conf_path(name):
    return os.path.join(CONF_DIR, name + ".conf")


def write_conf(iface, peers):
    text = render_server_conf(iface, peers)
    if _node(iface):
        _rpc(iface, "write_conf", name=iface["name"], text=text)
        return
    os.makedirs(CONF_DIR, exist_ok=True)
    path = conf_path(iface["name"])
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def is_up(iface):
    try:
        if _node(iface):
            return bool(_rpc(iface, "is_up", timeout=8, name=iface["name"]))
    except RuntimeError:
        return False
    if DRY:
        return os.path.exists(conf_path(iface["name"]))
    return _run(["awg", "show", iface["name"]]).returncode == 0


def _svc(iface, action):
    name = iface["name"]
    try:
        if _node(iface):
            r = _rpc(iface, action, name=name)
            return r["ok"], r["msg"]
    except RuntimeError as e:
        return False, str(e)
    verb = {"up": ["enable", "--now"], "down": ["disable", "--now"], "restart": ["restart"]}[action]
    r = _run(["systemctl"] + verb + ["awg-quick@" + name], timeout=90)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def up(iface):
    return _svc(iface, "up")


def down(iface):
    return _svc(iface, "down")


def restart(iface):
    return _svc(iface, "restart")


def journal(iface, n=25):
    try:
        if _node(iface):
            return _rpc(iface, "journal", name=iface["name"], n=n)
    except RuntimeError as e:
        return str(e)
    if DRY:
        return ""
    return _run(["journalctl", "-u", "awg-quick@" + iface["name"], "-n", str(n), "--no-pager"]).stdout


def syncconf(iface):
    try:
        if _node(iface):
            r = _rpc(iface, "syncconf", name=iface["name"])
            return r["ok"], r["msg"]
    except RuntimeError as e:
        return False, str(e)
    if DRY:
        return True, ""
    r = _run(["bash", "-c", 'awg syncconf "$0" <(awg-quick strip "$0")', iface["name"]])
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def apply(iface, peers):
    """Write config for the interface and hot-apply it if running."""
    with iface_lock((iface.get("node_id") or 0, iface["name"])):
        try:
            write_conf(iface, peers)
        except RuntimeError as e:
            return False, str(e)
        if is_up(iface):
            return syncconf(iface)
        return True, "not running"


def dump(iface):
    """Return {pubkey: dict(rx, tx, handshake, endpoint)}."""
    res = {}
    try:
        if _node(iface):
            out = _rpc(iface, "dump", timeout=15, name=iface["name"])
        elif DRY:
            return res
        else:
            r = _run(["awg", "show", iface["name"], "dump"])
            out = r.stdout if r.returncode == 0 else ""
    except RuntimeError:
        return res
    for line in out.strip().splitlines()[1:]:
        f = line.split("\t")
        if len(f) < 8:
            continue
        ep = f[3] if f[3] != "(none)" else ""
        res[f[0]] = {"endpoint": ep, "handshake": int(f[5] or 0), "rx": int(f[6] or 0), "tx": int(f[7] or 0)}
    return res


def parse_conf(path):
    """Parse an existing awg conf (for import). Returns (interface dict, [peer dicts])."""
    iface, peers, cur, comment = {}, [], None, ""
    with open(path) as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            if line.startswith("#"):
                text = line.lstrip("# ").strip()
                if cur is not None and cur is not iface and not cur.get("name"):
                    cur["name"] = text
                else:
                    comment = text
                continue
            if line.lower() == "[interface]":
                cur = iface
                comment = ""
                continue
            if line.lower() == "[peer]":
                cur = {"name": comment}
                peers.append(cur)
                comment = ""
                continue
            if "=" in line and cur is not None:
                k, v = line.split("=", 1)
                cur[k.strip()] = v.strip()
    return iface, peers
