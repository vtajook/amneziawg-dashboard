#!/usr/bin/env bash
# Amnezia Dashboard installer (Ubuntu/Debian). Usage:
#   bash <(curl -Ls https://raw.githubusercontent.com/vtajook/amneziawg-dashboard/main/install.sh) [--port 8090] [--rebuild-engine] [--update]
set -euo pipefail

REPO="${AD_REPO:-https://github.com/vtajook/amneziawg-dashboard.git}"
DIR=/opt/amnezia-dashboard
PORT="${AD_PORT:-8090}"
REBUILD=0; UPDATE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift ;;
    --rebuild-engine) REBUILD=1 ;;
    --update) UPDATE=1 ;;
    *) echo "unknown option $1"; exit 1 ;;
  esac; shift
done

[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
command -v apt-get >/dev/null || { echo "Only Debian/Ubuntu is supported"; exit 1; }
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
export DEBIAN_FRONTEND=noninteractive
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo /nonexistent)"

say "Installing packages"
apt-get update -y
apt-get install -y git make gcc curl wget ca-certificates iproute2 iptables python3 python3-venv python3-pip

# ---------------------------------------------------------------- engine (AmneziaWG userspace)
if [ "$REBUILD" = 1 ] || ! command -v amneziawg-go >/dev/null; then
  say "Building amneziawg-go"
  GOOK=0
  if command -v go >/dev/null; then
    gv="$(go version | sed -E 's/.*go1\.([0-9]+).*/\1/')"; [ "${gv:-0}" -ge 21 ] && GOOK=1
  fi
  if [ "$GOOK" = 0 ]; then
    case "$(uname -m)" in x86_64) GA=amd64 ;; aarch64) GA=arm64 ;; *) echo "unsupported arch"; exit 1 ;; esac
    wget -qO /tmp/go.tgz "https://go.dev/dl/go1.23.4.linux-$GA.tar.gz"
    rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz
  fi
  export PATH="$PATH:/usr/local/go/bin" GOTOOLCHAIN=auto
  rm -rf /usr/local/src/amneziawg-go
  git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-go /usr/local/src/amneziawg-go
  make -C /usr/local/src/amneziawg-go
  install -m 755 /usr/local/src/amneziawg-go/amneziawg-go /usr/local/bin/amneziawg-go
fi
if [ "$REBUILD" = 1 ] || ! command -v awg >/dev/null || ! command -v awg-quick >/dev/null; then
  say "Building amneziawg-tools (awg, awg-quick)"
  rm -rf /usr/local/src/amneziawg-tools
  git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools /usr/local/src/amneziawg-tools
  make -C /usr/local/src/amneziawg-tools/src
  make -C /usr/local/src/amneziawg-tools/src install WITH_WGQUICK=yes WITH_SYSTEMDUNITS=no
fi
AWGQ="$(command -v awg-quick)"; AWG="$(command -v awg)"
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
cat > /etc/sysctl.d/98-amnezia-dashboard.conf <<EOF
net.ipv4.ip_forward=1
net.core.rmem_max=26214400
net.core.wmem_max=26214400
net.core.rmem_default=1048576
net.core.wmem_default=1048576
net.netfilter.nf_conntrack_max=262144
EOF
sysctl --system >/dev/null 2>&1 || true
systemctl daemon-reload

# ---------------------------------------------------------------- panel code
say "Installing panel to $DIR"
mkdir -p "$DIR/data"
if [ -f "$SRC_DIR/app/app.py" ] && [ "$SRC_DIR" != "$DIR" ]; then
  cp -r "$SRC_DIR/app" "$SRC_DIR/requirements.txt" "$DIR/"
  cp "$SRC_DIR/install.sh" "$DIR/install.sh.new" && mv "$DIR/install.sh.new" "$DIR/install.sh"
else
  if [ -d "$DIR/.repo/.git" ]; then git -C "$DIR/.repo" pull --ff-only
  else rm -rf "$DIR/.repo"; git clone --depth 1 "$REPO" "$DIR/.repo"; fi
  cp -r "$DIR/.repo/app" "$DIR/.repo/requirements.txt" "$DIR/"
  cp "$DIR/.repo/install.sh" "$DIR/install.sh.new" && mv "$DIR/install.sh.new" "$DIR/install.sh"
fi
python3 -m venv "$DIR/venv"
"$DIR/venv/bin/pip" install -q --upgrade pip
"$DIR/venv/bin/pip" install -q -r "$DIR/requirements.txt"

[ -f /etc/amnezia-dashboard.env ] || echo "PORT=$PORT" > /etc/amnezia-dashboard.env
[ "$UPDATE" = 1 ] || sed -i "s/^PORT=.*/PORT=$PORT/" /etc/amnezia-dashboard.env
. /etc/amnezia-dashboard.env

cat > /etc/systemd/system/amnezia-dashboard.service <<EOF
[Unit]
Description=Amnezia Dashboard
After=network-online.target

[Service]
WorkingDirectory=$DIR/app
EnvironmentFile=/etc/amnezia-dashboard.env
Environment=AD_DATA=$DIR/data
ExecStart=$DIR/venv/bin/gunicorn -w 1 --threads 8 --timeout 120 -b 0.0.0.0:\${PORT} app:app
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

if command -v ufw >/dev/null && ufw status | grep -q active; then
  ufw allow "$PORT/tcp" >/dev/null || true
  for p in 443 53 3478; do ufw allow "$p/udp" >/dev/null || true; done
fi

CREDS=""
if [ "$UPDATE" = 0 ]; then CREDS="$(cd "$DIR/app" && AD_DATA="$DIR/data" "$DIR/venv/bin/python" manage.py init)"; fi
systemctl daemon-reload
systemctl enable --now amnezia-dashboard
systemctl restart amnezia-dashboard
IP="$(curl -4s --max-time 5 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"

say "Done"
echo "Panel:    http://$IP:$PORT"
[ -n "$CREDS" ] && echo "$CREDS"
echo "Manage:   amnezia-dashboard status|logs|passwd|update|backup|uninstall"
echo "Next:     open the panel -> Interfaces -> New interface (or import an existing one)."
