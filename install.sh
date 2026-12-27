#!/usr/bin/env bash
# Amnezia Dashboard installer (Ubuntu/Debian). Usage:
#   bash <(curl -Ls https://raw.githubusercontent.com/vtajook/amneziawg-dashboard/main/install.sh)            (menu)
#   ... install.sh --panel [--domain panel.example.com] [--port 8090] [--user admin] [--pass PASSWORD]
#   ... install.sh --node                                                          (node, prints address/token/fingerprint)
#   ... install.sh --update | --node --update | --tune | --rebuild-engine
set -euo pipefail
# never stop silently: say which step failed
trap 'rc=$?; echo; echo "!! install stopped (exit $rc) at line $LINENO: $BASH_COMMAND" >&2; [ -f /tmp/awg-build.log ] && { echo "--- last build output:"; tail -25 /tmp/awg-build.log; } >&2' ERR

REPO="${AD_REPO:-https://github.com/vtajook/amneziawg-dashboard.git}"
DIR=/opt/amnezia-dashboard
rm -f /tmp/awg-build.log

# Always run the newest installer: the raw.githubusercontent copy can be minutes old (CDN cache),
# so fetch the repository with git and re-run its install.sh if it differs from this one.
if [ -z "${AD_REEXEC:-}" ] && [ "$(id -u)" = 0 ] && command -v git >/dev/null 2>&1; then
  mkdir -p "$DIR"
  if [ -d "$DIR/.repo/.git" ]; then
    git -C "$DIR/.repo" fetch -q --depth 1 origin main >/dev/null 2>&1 && git -C "$DIR/.repo" reset -q --hard FETCH_HEAD >/dev/null 2>&1 || true
  else
    rm -rf "$DIR/.repo"; git clone -q --depth 1 "$REPO" "$DIR/.repo" >/dev/null 2>&1 || true
  fi
  if [ -f "$DIR/.repo/install.sh" ] && [ -r "$0" ] && ! cmp -s "$0" "$DIR/.repo/install.sh"; then
    AD_REEXEC=1 exec bash "$DIR/.repo/install.sh" "$@"
  fi
fi
PORT="${AD_PORT:-8090}"
ENGINE_ONLY=0; REBUILD=0; UPDATE=0; NODE=0; NODE_PORT=8787; NODE_TOKEN=""; DOMAIN=""; ADMIN_USER=""; ADMIN_PASS=""; TUNE_ONLY=0; PANEL=0
ARGC=$#
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift ;;
    --panel) PANEL=1 ;;
    --domain) DOMAIN="$2"; shift ;;
    --user) ADMIN_USER="$2"; shift ;;
    --pass) ADMIN_PASS="$2"; shift ;;
    --tune) TUNE_ONLY=1 ;;
    --rebuild-engine) REBUILD=1 ;;
    --update) UPDATE=1 ;;
    --node) NODE=1 ;;
    --node-port) NODE_PORT="$2"; shift ;;
    --token) NODE_TOKEN="$2"; shift ;;
    *) echo "unknown option $1"; exit 1 ;;
  esac; shift
done

[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }

# ---------------------------------------------------------------- menu (no options given)
if [ "$ARGC" = 0 ] && [ -r /dev/tty ]; then
  echo
  echo "  Amnezia Dashboard"
  echo "  1) Install panel"
  echo "  2) Install node (automatic: prints address, token and fingerprint)"
  echo "  3) Update panel"
  echo "  4) Update node"
  echo "  5) Network tuning only"
  echo "  6) Update AmneziaWG engine to the latest version"
  read -rp "  Choose [1-6]: " CH </dev/tty
  case "$CH" in
    1) PANEL=1
       while :; do
         read -rp "  Domain for HTTPS (empty = no HTTPS, use IP): " DOMAIN </dev/tty
         DOMAIN="$(printf '%s' "$DOMAIN" | LC_ALL=C tr -cd 'A-Za-z0-9.-' | tr 'A-Z' 'a-z')"   # drops spaces, line breaks and invisible RTL marks
         [ -z "$DOMAIN" ] && break
         grep -Eq '^([a-z0-9-]+\.)+[a-z]{2,}$' <<<"$DOMAIN" && break
         echo "  not a domain name, try again (example: panel.example.com)"
       done
       DEFP=8090; [ -n "$DOMAIN" ] && DEFP=443
       while :; do
         read -rp "  Panel port [$DEFP]: " P </dev/tty; P="$(printf '%s' "$P" | LC_ALL=C tr -cd '0-9')"; PORT="${P:-$DEFP}"
         case "$PORT" in *[!0-9]*|'') echo "  the port must be a number" ;; *) [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] && break; echo "  port 1-65535" ;; esac
       done
       read -rp "  Admin username [admin]: " ADMIN_USER </dev/tty; ADMIN_USER="${ADMIN_USER:-admin}"
       read -rsp "  Admin password (empty = random): " ADMIN_PASS </dev/tty; echo ;;
    2) NODE=1 ;;
    3) UPDATE=1 ;;
    4) NODE=1; UPDATE=1 ;;
    5) TUNE_ONLY=1 ;;
    6) REBUILD=1; ENGINE_ONLY=1 ;;
    *) echo "nothing chosen"; exit 1 ;;
  esac
fi
[ -n "$DOMAIN" ] && [ "${AD_PORT:-}" = "" ] && [ "$PORT" = 8090 ] && [ "$ARGC" != 0 ] && PORT=443
command -v apt-get >/dev/null || { echo "Only Debian/Ubuntu is supported"; exit 1; }
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
export DEBIAN_FRONTEND=noninteractive
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo /nonexistent)"

say "Installing packages"
apt-get update -y
apt-get install -y git make gcc curl wget ca-certificates iproute2 iptables ipset python3 python3-venv python3-pip ethtool openssl tcpdump conntrack

# ---------------------------------------------------------------- engine (AmneziaWG userspace)
if [ "$REBUILD" = 1 ] || ! command -v amneziawg-go >/dev/null; then
  say "Installing amneziawg-go"
  case "$(uname -m)" in x86_64) EA=amd64 ;; aarch64) EA=arm64 ;; *) EA="" ;; esac
  EB="https://github.com/vtajook/amneziawg-dashboard/releases/download/engine-latest"
  if [ -n "$EA" ] && [ "${AD_BUILD_ENGINE:-0}" != 1 ] \
     && curl -fsSL --retry 3 --connect-timeout 20 -o /tmp/amneziawg-go "$EB/amneziawg-go-linux-$EA" \
     && curl -fsSL --retry 3 --connect-timeout 20 -o /tmp/awg-sums "$EB/SHA256SUMS" \
     && (cd /tmp && grep " amneziawg-go-linux-$EA\$" awg-sums | sed "s/amneziawg-go-linux-$EA/amneziawg-go/" | sha256sum -c --quiet -); then
    install -m 755 /tmp/amneziawg-go /usr/local/bin/amneziawg-go
    echo "  prebuilt engine from GitHub ($(curl -fsSL "$EB/REVISION" 2>/dev/null || echo latest))"
    ENGINE_DONE=1
  else
    echo "  no prebuilt engine, building from source"
    ENGINE_DONE=0
  fi
fi
if [ "${ENGINE_DONE:-1}" = 0 ]; then
  GOOK=0
  if command -v go >/dev/null; then
    gv="$(go version | sed -E 's/.*go1\.([0-9]+).*/\1/')"; [ "${gv:-0}" -ge 21 ] && GOOK=1
  fi
  if [ "$GOOK" = 0 ]; then
    case "$(uname -m)" in x86_64) GA=amd64 ;; aarch64) GA=arm64 ;; *) echo "unsupported arch"; exit 1 ;; esac
    GOV="$( (curl -fsSL --max-time 15 'https://go.dev/VERSION?m=text' || true) 2>/dev/null | head -1)"; case "$GOV" in go1.*) ;; *) GOV=go1.24.4 ;; esac
    GOT=0
    # Google blocks some server ranges (403/404): mirrors first-class, Ubuntu's Go as the last resort
    for U in "https://go.dev/dl/$GOV.linux-$GA.tar.gz" "https://dl.google.com/go/$GOV.linux-$GA.tar.gz" \
             "https://mirrors.aliyun.com/golang/$GOV.linux-$GA.tar.gz" "https://mirrors.ustc.edu.cn/golang/$GOV.linux-$GA.tar.gz" \
             "https://golang.google.cn/dl/$GOV.linux-$GA.tar.gz"; do
      echo "  downloading $U"
      if curl -fL --retry 3 --connect-timeout 20 --max-time 600 -o /tmp/go.tgz "$U" && tar -tzf /tmp/go.tgz >/dev/null 2>&1; then GOT=1; break; fi
    done
    if [ "$GOT" = 0 ]; then
      echo "  could not download Go, trying the Ubuntu package"
      apt-get install -y golang-go >/dev/null 2>&1 || true
      command -v go >/dev/null || { echo "!! Go is needed to build the engine and could not be installed (no access to go.dev / dl.google.com)"; exit 1; }
    else
      rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz
    fi
  fi
  # module/toolchain downloads: try the public mirrors on ANY error ("|"), not only 404 (","),
  # because proxy.golang.org answers 403 to blocked ranges; checksums via the mirror too
  export PATH="/usr/local/go/bin:$PATH" GOTOOLCHAIN=auto \
         GOPROXY="https://goproxy.cn|https://goproxy.io|https://proxy.golang.org|direct" \
         GOSUMDB="sum.golang.org https://goproxy.cn/sumdb/sum.golang.org"
  echo "  $(go version)"
  rm -rf /usr/local/src/amneziawg-go
  git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-go /usr/local/src/amneziawg-go
  echo "  compiling (1-3 minutes)..."
  make -C /usr/local/src/amneziawg-go >/tmp/awg-build.log 2>&1
  install -m 755 /usr/local/src/amneziawg-go/amneziawg-go /usr/local/bin/amneziawg-go
fi
if [ "$REBUILD" = 1 ] || ! command -v awg >/dev/null || ! command -v awg-quick >/dev/null; then
  say "Building amneziawg-tools (awg, awg-quick)"
  rm -rf /usr/local/src/amneziawg-tools
  git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools /usr/local/src/amneziawg-tools
  make -C /usr/local/src/amneziawg-tools/src >/tmp/awg-build.log 2>&1
  make -C /usr/local/src/amneziawg-tools/src install WITH_WGQUICK=yes WITH_SYSTEMDUNITS=no >>/tmp/awg-build.log 2>&1
fi
AWGQ="$(command -v awg-quick)"; AWG="$(command -v awg)"

# ---------------------------------------------------------------- kernel engine (fastest: runs inside the kernel like WireGuard)
# AD_ENGINE=userspace skips it. If the module cannot be built, or cannot run the obfuscation
# settings the panel uses, awg-quick falls back to amneziawg-go by itself.
kernel_selftest() {
  rm -f /etc/modprobe.d/amneziawg-off.conf
  local e; e="$(modprobe amneziawg 2>&1)" || { echo "selftest: modprobe failed: $(echo "$e" | tail -n1) | $(dmesg 2>/dev/null | grep -i amneziawg | tail -n1)" >>/tmp/awg-kmod.log; return 1; }
  ip link del awgselftest 2>/dev/null || true
  ip link add awgselftest type amneziawg 2>>/tmp/awg-kmod.log || { echo "selftest: ip link add failed" >>/tmp/awg-kmod.log; return 1; }
  K="$(awg genkey)"; HK="$(head -c 32 /dev/urandom | base64)"
  cat > /tmp/awgselftest.conf <<CONF
[Interface]
PrivateKey = $K
ListenPort = 51999
Jc = 5
Jmin = 50
Jmax = 800
S1 = 40
S2 = 70
S3 = 16
S4 = 16
H1 = 123456
H2 = 234567
H3 = 345678
H4 = 456789
HeaderProtectionKey = $HK
ContentPaddingAddition = 10-50
RekeyAfterTime = 100-150
RekeyTimeout = 4-7
RejectAfterTime = 180-240
KeepaliveTimeout = 8-20
MaxHandshakeAttempts = 12-18
RandomTrailers = on
DisableCookies = off
I1 = <b 0x000100002112a442><r 12>
CONF
  local ok=0
  awg setconf awgselftest /tmp/awgselftest.conf >>/tmp/awg-kmod.log 2>&1 && ok=1
  [ "$ok" = 1 ] || echo "selftest: the kernel module refused the panel's obfuscation settings (see above)" >>/tmp/awg-kmod.log
  ip link del awgselftest 2>/dev/null || true
  rm -f /tmp/awgselftest.conf
  [ "$ok" = 1 ]
}
# Secure Boot: the kernel only loads modules signed by a key enrolled in the machine (MOK).
# We make one key here (DKMS signs the module with it); enrolling it needs one confirmation on the console at boot.
MOKDIR=/var/lib/shim-signed/mok
sb_on() { mokutil --sb-state 2>/dev/null | grep -qi "SecureBoot enabled"; }
mok_key() {
  [ -f "$MOKDIR/MOK.der" ] && [ -f "$MOKDIR/MOK.priv" ] && return 0
  mkdir -p "$MOKDIR"
  openssl req -new -x509 -newkey rsa:2048 -nodes -days 36500 -outform DER -subj "/CN=Amnezia Dashboard module signing/" \
    -addext "extendedKeyUsage=codeSigning" -keyout "$MOKDIR/MOK.priv" -out "$MOKDIR/MOK.der" >/dev/null 2>&1
  chmod 600 "$MOKDIR/MOK.priv"
}
mok_enrolled() { mokutil --test-key "$MOKDIR/MOK.der" 2>&1 | grep -qi "already enrolled"; }
sign_kmod() {   # DKMS on Ubuntu signs by itself; this covers builds without DKMS
  local f sf; f="$(modinfo -n amneziawg 2>/dev/null)"; sf="/usr/src/linux-headers-$(uname -r)/scripts/sign-file"
  [ -n "$f" ] && [ "${f##*.}" = ko ] && [ -x "$sf" ] && "$sf" sha512 "$MOKDIR/MOK.priv" "$MOKDIR/MOK.der" "$f" 2>>/tmp/awg-kmod.log || true
}
if sb_on; then apt-get install -y mokutil >/dev/null 2>&1 || true; mok_key || true; fi

if [ "${AD_ENGINE:-auto}" != userspace ] && { [ "$REBUILD" = 1 ] || ! modinfo amneziawg >/dev/null 2>&1; }; then
  say "Building the AmneziaWG kernel module (fast engine)"
  rm -f /etc/modprobe.d/amneziawg-off.conf
  apt-get install -y "linux-headers-$(uname -r)" build-essential dkms >/dev/null 2>&1 || apt-get install -y "linux-headers-$(uname -r)" build-essential >/dev/null 2>&1 || true
  rm -rf /usr/local/src/amneziawg-kmod
  if git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-linux-kernel-module /usr/local/src/amneziawg-kmod >/dev/null 2>&1; then
    KM=/usr/local/src/amneziawg-kmod/src
    if command -v dkms >/dev/null; then      # rebuilt automatically after kernel updates
      dkms remove -m amneziawg -v 1.0.0 --all >/dev/null 2>&1 || true
      rm -rf /usr/src/amneziawg-1.0.0
      { make -C "$KM" dkms-install && dkms add -m amneziawg -v 1.0.0 && dkms build -m amneziawg -v 1.0.0 && dkms install -m amneziawg -v 1.0.0 --force; } >/tmp/awg-kmod.log 2>&1 \
        || { make -C "$KM" >>/tmp/awg-kmod.log 2>&1 && make -C "$KM" install >>/tmp/awg-kmod.log 2>&1; } || true
    else
      { make -C "$KM" && make -C "$KM" install; } >/tmp/awg-kmod.log 2>&1 || true
    fi
    sb_on && sign_kmod
    depmod -a 2>/dev/null || true
  fi
fi
ENGINE=userspace
if [ "${AD_ENGINE:-auto}" != userspace ] && modinfo amneziawg >/dev/null 2>&1; then
  if kernel_selftest; then
    ENGINE=kernel
    echo amneziawg > /etc/modules-load.d/amneziawg.conf
  else
    echo "Kernel module not usable here, using amneziawg-go (userspace). Why: $(grep '^selftest:' /tmp/awg-kmod.log | tail -1 | cut -d: -f2-)"
    if sb_on && [ -f "$MOKDIR/MOK.der" ] && ! mok_enrolled; then
      MOKPW=12345678
      printf '%s\n%s\n' "$MOKPW" "$MOKPW" | mokutil --import "$MOKDIR/MOK.der" >/dev/null 2>&1 || true
      echo
      echo "  Secure Boot is on: the module's signing key is queued for enrolment (one time only)."
      echo "  1) reboot, and open the server's VNC console"
      echo "  2) blue screen: Enroll MOK -> Continue -> Yes -> password $MOKPW -> Reboot"
      echo "     (if nobody presses a key within 10 s it just boots normally; nothing breaks)"
      echo "  3) run this installer again and choose 6"
    fi
    rmmod amneziawg 2>/dev/null || true
    echo "blacklist amneziawg" > /etc/modprobe.d/amneziawg-off.conf
    rm -f /etc/modules-load.d/amneziawg.conf
  fi
fi
say "Engine: $ENGINE"
mkdir -p /etc/amnezia; echo "$ENGINE" > /etc/amnezia/engine
if [ "$ENGINE" = kernel ] && [ "$ENGINE_ONLY" != 1 ] && pgrep -x amneziawg-go >/dev/null 2>&1; then
  # running interfaces still use the slow engine: restart them on the kernel module
  for u in $(systemctl list-units --plain --no-legend 'awg-quick@*' | awk '{print $1}'); do systemctl restart "$u" && echo "switched $u to the kernel engine"; done
fi
if [ "$ENGINE_ONLY" = 1 ]; then
  say "Engine updated: $ENGINE ($(amneziawg-go --version 2>&1 | head -1))"
  for u in $(systemctl list-units --plain --no-legend 'awg-quick@*' | awk '{print $1}'); do systemctl restart "$u"; echo "restarted $u"; done
  exit 0
fi
mkdir -p /etc/amnezia/amneziawg
cat > /etc/systemd/system/awg-quick@.service <<EOF
[Unit]
Description=AmneziaWG (userspace) via awg-quick for %I
After=network-online.target nss-lookup.target
Wants=network-online.target nss-lookup.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go
Environment=PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin
ExecStart=$AWGQ up /etc/amnezia/amneziawg/%i.conf
ExecStop=$AWGQ down /etc/amnezia/amneziawg/%i.conf

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

get_src() {  # sets SRC to a directory that contains app/, agent/, requirements.txt, install.sh
  if [ -f "$SRC_DIR/app/app.py" ] && [ "$SRC_DIR" != "$DIR" ]; then SRC="$SRC_DIR"; return; fi
  mkdir -p "$DIR"
  if [ -d "$DIR/.repo/.git" ]; then git -C "$DIR/.repo" fetch -q --depth 1 origin main && git -C "$DIR/.repo" reset -q --hard FETCH_HEAD
  else rm -rf "$DIR/.repo"; git clone --depth 1 "$REPO" "$DIR/.repo"; fi
  SRC="$DIR/.repo"
}

run_tune() {   # sysctls, conntrack, BBR, RPS (cron), log size limits
  say "Network tuning"
  if [ -f "$SRC/scripts/awg-net-tune.sh" ]; then
    install -m 755 "$SRC/scripts/awg-net-tune.sh" /usr/local/sbin/awg-net-tune.sh
    /usr/local/sbin/awg-net-tune.sh || true
  fi
}

if [ "$TUNE_ONLY" = 1 ]; then get_src; run_tune; exit 0; fi

# ---------------------------------------------------------------- node mode (agent only, no panel)
if [ "$NODE" = 1 ]; then
  say "Installing node agent"
  get_src
  ND=/opt/amnezia-node; mkdir -p "$ND"
  cp "$SRC/agent/node_agent.py" "$ND/node_agent.py"
  if [ -z "$NODE_TOKEN" ] && [ -f /etc/systemd/system/amnezia-node.service ]; then
    NODE_TOKEN="$(sed -n 's/^Environment=AGENT_TOKEN=//p' /etc/systemd/system/amnezia-node.service | head -1)"
    OLDP="$(sed -n 's/^Environment=AGENT_PORT=//p' /etc/systemd/system/amnezia-node.service | head -1)"; [ -n "$OLDP" ] && NODE_PORT="$OLDP"
  fi
  [ -n "$NODE_TOKEN" ] || NODE_TOKEN="$(openssl rand -hex 24)"
  [ -f "$ND/cert.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$ND/key.pem" -out "$ND/cert.pem" -days 3650 -subj "/CN=amnezia-node" >/dev/null 2>&1
  chmod 600 "$ND/key.pem"
  cat > /etc/systemd/system/amnezia-node.service <<EOF
[Unit]
Description=Amnezia Dashboard node agent
After=network-online.target

[Service]
Environment=AGENT_TOKEN=$NODE_TOKEN
Environment=AGENT_PORT=$NODE_PORT
Environment=AGENT_CERT=$ND/cert.pem
Environment=AGENT_KEY=$ND/key.pem
ExecStart=/usr/bin/python3 $ND/node_agent.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload; systemctl enable --now amnezia-node; systemctl restart amnezia-node
  run_tune
  if command -v ufw >/dev/null && grep -q active <<<"$(ufw status 2>/dev/null)"; then ufw allow "$NODE_PORT/tcp" >/dev/null || true; ufw allow 443/udp >/dev/null || true; fi
  IP="$(curl -4s --max-time 5 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"
  FP="$(openssl x509 -in "$ND/cert.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
  say "Node ready. Add it in the panel: Nodes -> Add node"
  echo "Address:     $IP:$NODE_PORT"
  echo "Token:       $NODE_TOKEN"
  echo "Fingerprint: $FP"
  exit 0
fi

# ---------------------------------------------------------------- panel code
say "Installing panel to $DIR"
mkdir -p "$DIR/data" "$DIR/backups"
if [ "$UPDATE" = 1 ] && [ -d "$DIR/app" ]; then
  tar -czf "$DIR/backups/app-$(date +%Y%m%d-%H%M%S).tgz" -C "$DIR" app requirements.txt VERSION 2>/dev/null || true
  ls -1t "$DIR"/backups/app-*.tgz 2>/dev/null | tail -n +6 | xargs -r rm -f
fi
get_src
cp -r "$SRC/app" "$SRC/requirements.txt" "$DIR/"
mkdir -p "$DIR/scripts"; cp -r "$SRC/scripts/." "$DIR/scripts/" 2>/dev/null || true
run_tune
[ -f "$SRC/VERSION" ] && cp "$SRC/VERSION" "$DIR/VERSION"
cp "$SRC/install.sh" "$DIR/install.sh.new" && mv "$DIR/install.sh.new" "$DIR/install.sh"
if [ -d "$SRC/.git" ]; then git -C "$SRC" rev-parse HEAD > "$DIR/COMMIT" 2>/dev/null || true; fi
python3 -m venv "$DIR/venv"
"$DIR/venv/bin/pip" install -q --upgrade pip
"$DIR/venv/bin/pip" install -q -r "$DIR/requirements.txt"

[ -f /etc/amnezia-dashboard.env ] || echo "PORT=$PORT" > /etc/amnezia-dashboard.env
[ "$UPDATE" = 1 ] || sed -i "s/^PORT=.*/PORT=$PORT/" /etc/amnezia-dashboard.env
grep -q '^TLS_ARGS=' /etc/amnezia-dashboard.env || echo 'TLS_ARGS=' >> /etc/amnezia-dashboard.env
port_user() { { ss -ltnpH "sport = :$1" 2>/dev/null | grep -v gunicorn | sed -n 's/.*users:((\("[^"]*"\).*/\1/p' | head -1; } || true; }
if [ "$UPDATE" = 0 ]; then
  U="$(port_user "$PORT")"
  if [ -n "$U" ]; then
    echo "!! TCP port $PORT is already used by $U. Run the installer again and choose another panel port (e.g. 8443)."
    exit 1
  fi
fi
if [ -n "$DOMAIN" ] && [ "$UPDATE" = 0 ]; then
  say "HTTPS certificate for $DOMAIN"
  U="$(port_user 80)"
  if [ -n "$U" ]; then
    echo "!! Port 80 is used by $U; Let's Encrypt needs it free for a moment. Stop it, or install without a domain."
    exit 1
  fi
  apt-get install -y certbot >/dev/null
  systemctl stop amnezia-dashboard 2>/dev/null || true
  if command -v ufw >/dev/null && grep -q active <<<"$(ufw status 2>/dev/null)"; then ufw allow 80/tcp >/dev/null || true; fi
  if certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email -d "$DOMAIN" --keep-until-expiring; then
    LE=/etc/letsencrypt/live/$DOMAIN
    sed -i "s#^TLS_ARGS=.*#TLS_ARGS=--certfile $LE/fullchain.pem --keyfile $LE/privkey.pem#" /etc/amnezia-dashboard.env
    mkdir -p /etc/letsencrypt/renewal-hooks/deploy /etc/letsencrypt/renewal-hooks/pre /etc/letsencrypt/renewal-hooks/post
    printf '#!/bin/sh\nsystemctl restart amnezia-dashboard\n' > /etc/letsencrypt/renewal-hooks/deploy/amnezia-dashboard.sh
    chmod +x /etc/letsencrypt/renewal-hooks/deploy/amnezia-dashboard.sh
    if [ "$PORT" = 80 ]; then   # standalone renewal needs port 80 free
      printf '#!/bin/sh\nsystemctl stop amnezia-dashboard\n' > /etc/letsencrypt/renewal-hooks/pre/amnezia-dashboard.sh
      printf '#!/bin/sh\nsystemctl start amnezia-dashboard\n' > /etc/letsencrypt/renewal-hooks/post/amnezia-dashboard.sh
      chmod +x /etc/letsencrypt/renewal-hooks/pre/amnezia-dashboard.sh /etc/letsencrypt/renewal-hooks/post/amnezia-dashboard.sh
    fi
    PUBLIC_URL="https://$DOMAIN$([ "$PORT" = 443 ] || echo ":$PORT")"
  else
    echo "Could not get a certificate (is $DOMAIN pointing to this server and port 80 open?). Continuing with plain HTTP."
  fi
fi
# read PORT only (TLS_ARGS has spaces; sourcing the file would try to run the certificate path)
P_ENV="$(sed -n 's/^PORT=//p' /etc/amnezia-dashboard.env | tail -n1)"; PORT="${P_ENV:-$PORT}"

cat > /etc/systemd/system/amnezia-dashboard.service <<EOF
[Unit]
Description=Amnezia Dashboard
After=network-online.target

[Service]
WorkingDirectory=$DIR/app
EnvironmentFile=/etc/amnezia-dashboard.env
Environment=AD_DATA=$DIR/data
ExecStart=$DIR/venv/bin/gunicorn -w 1 --threads 16 --timeout 120 -b 0.0.0.0:\${PORT} \$TLS_ARGS app:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/bin/amnezia-dashboard <<'EOF'
#!/usr/bin/env bash
DIR=/opt/amnezia-dashboard
case "${1:-help}" in
  status)  systemctl status amnezia-dashboard --no-pager ;;
  restart) systemctl restart amnezia-dashboard ;;
  logs)    journalctl -u amnezia-dashboard -n 80 --no-pager ;;
  passwd)  cd $DIR/app && AD_DATA=$DIR/data $DIR/venv/bin/python manage.py passwd "${2:-admin}" ${3:-} ;;
  update)  bash $DIR/install.sh --update ;;
  backup)  cp $DIR/data/panel.db "${2:-/root/amnezia-dashboard-backup.db}" && echo saved ;;
  restore) systemctl stop amnezia-dashboard && cp "$2" $DIR/data/panel.db && systemctl start amnezia-dashboard && echo restored ;;
  uninstall) systemctl disable --now amnezia-dashboard; rm -f /etc/systemd/system/amnezia-dashboard.service /usr/local/bin/amnezia-dashboard; systemctl daemon-reload; echo "Panel removed. Data kept in $DIR/data, interfaces untouched." ;;
  *) echo "usage: amnezia-dashboard status|restart|logs|passwd [user] [pass]|update|backup [file]|restore file|uninstall" ;;
esac
EOF
chmod +x /usr/local/bin/amnezia-dashboard

if command -v ufw >/dev/null && grep -q active <<<"$(ufw status 2>/dev/null)"; then
  ufw allow "$PORT/tcp" >/dev/null || true
  for p in 443 53 3478; do ufw allow "$p/udp" >/dev/null || true; done
fi

CREDS=""
if [ "$UPDATE" = 0 ]; then
  if [ -n "$ADMIN_USER" ] || [ -n "$ADMIN_PASS" ]; then
    CREDS="$(cd "$DIR/app" && AD_DATA="$DIR/data" "$DIR/venv/bin/python" manage.py passwd "${ADMIN_USER:-admin}" ${ADMIN_PASS:+"$ADMIN_PASS"})"
  else
    CREDS="$(cd "$DIR/app" && AD_DATA="$DIR/data" "$DIR/venv/bin/python" manage.py init)"
  fi
  [ -n "${PUBLIC_URL:-}" ] && (cd "$DIR/app" && AD_DATA="$DIR/data" "$DIR/venv/bin/python" manage.py set public_url "$PUBLIC_URL" >/dev/null)
fi
systemctl daemon-reload
systemctl enable --now amnezia-dashboard
systemctl restart amnezia-dashboard
SCHEME=http; grep -q '^TLS_ARGS=--certfile' /etc/amnezia-dashboard.env && SCHEME=https
ok=0; for _ in $(seq 1 25); do sleep 1; if curl -kfs -o /dev/null "$SCHEME://127.0.0.1:$PORT/login"; then ok=1; break; fi; done
if [ "$ok" = 0 ] && [ "$UPDATE" = 0 ]; then
  echo "!! The panel did not answer on port $PORT. Last log lines:"
  journalctl -u amnezia-dashboard -n 25 --no-pager 2>/dev/null || true
fi
if [ "$ok" = 0 ] && [ "$UPDATE" = 1 ]; then
  LAST="$(ls -1t "$DIR"/backups/app-*.tgz 2>/dev/null | head -n1 || true)"
  if [ -n "$LAST" ]; then echo "Health check failed, rolling back to $LAST"; rm -rf "$DIR/app"; tar -xzf "$LAST" -C "$DIR"; systemctl restart amnezia-dashboard; fi
fi
IP="$(curl -4s --max-time 5 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"

say "Done"
if [ -n "${PUBLIC_URL:-}" ]; then echo "Panel:    $PUBLIC_URL"; else echo "Panel:    $SCHEME://$IP:$PORT"; fi
[ -n "$CREDS" ] && echo "$CREDS"
echo "Manage:   amnezia-dashboard status|logs|passwd|update|backup|uninstall"
echo "Next:     open the panel -> Interfaces -> New interface (or import an existing one)."
