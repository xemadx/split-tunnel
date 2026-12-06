#!/usr/bin/env bash
set -euo pipefail

REPO="${SPLIT_TUNNEL_REPO:-xemadx/split-tunnel}"
VERSION="${SPLIT_TUNNEL_VERSION:-latest}"

fail() { echo "Split Tunnel: $*" >&2; exit 1; }
info() { echo -e "\033[1;36m[Split Tunnel]\033[0m $*"; }

case "$(uname -s):$(uname -m)" in
  Linux:x86_64) arch=amd64 ;;
  Linux:aarch64|Linux:arm64) arch=arm64 ;;
  Linux:i386|Linux:i686) arch=386 ;;
  *) fail "Use a Linux AMD64, ARM64, or 386 host." ;;
esac

for tool in curl sha256sum tar awk; do
  command -v "$tool" >/dev/null || fail "Missing $tool"
done

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

if [[ "$VERSION" == "latest" ]]; then
  base="https://github.com/$REPO/releases/latest/download"
else
  base="https://github.com/$REPO/releases/download/$VERSION"
fi

asset="split-tunnel-linux-$arch.tar.gz"
for file in SHA256SUMS "$asset"; do
  curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 2 "$base/$file" -o "$tmp/$file"
done

(cd "$tmp" && awk -v file="$asset" '$2==file' SHA256SUMS | sha256sum -c - >/dev/null)
tar -xzf "$tmp/$asset" -C "$tmp"
bin="$tmp/split-tunnel"
[[ -x "$bin" ]] || fail "Binary missing in archive."

ensure_cert() {
  local domain="$1"
  local cert="/etc/letsencrypt/live/$domain/fullchain.pem"
  local key="/etc/letsencrypt/live/$domain/privkey.pem"
  if [[ -s "$cert" && -s "$key" ]]; then
    info "Found existing Let's Encrypt certificate for $domain"
    CERT_PATH="$cert"
    KEY_PATH="$key"
    return 0
  fi

  echo ""
  echo "No Let's Encrypt certificate found at $cert."
  echo "  [1] Issue TLS certificate automatically with Certbot (port 80 must be free & DNS pointed here)"
  echo "  [2] Enter custom certificate file paths manually"
  read -r -p "Choose [1/2]: " cert_choice </dev/tty
  if [[ "$cert_choice" == "1" ]]; then
    if ! command -v certbot >/dev/null 2>&1; then
      info "Installing certbot..."
      apt-get update -qq && apt-get install -y -qq certbot
    fi
    certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email -d "$domain" </dev/tty
    [[ -s "$cert" && -s "$key" ]] || fail "Certbot failed to issue certificate for $domain"
    CERT_PATH="$cert"
    KEY_PATH="$key"
  else
    read -r -p "Fullchain PEM path: " CERT_PATH </dev/tty
    read -r -p "Private key PEM path: " KEY_PATH </dev/tty
  fi
}

do_install() {
  local node_arg="$1"
  local cert_arg="$2"
  local key_arg="$3"

  [[ $(id -u) == 0 ]] || fail "Run install with sudo."
  local node cert key
  node=$(realpath -- "$node_arg")
  cert=$(realpath -s -- "$cert_arg")
  key=$(realpath -s -- "$key_arg")

  for input in "$node"/{node.json,link-ca.pem,link-cert.pem,link-key.pem} "$cert" "$key"; do
    [[ -s $input ]] || fail "Missing $input"
  done
  case "$cert$key" in *[!a-zA-Z0-9_./+-]*) fail "Use simple absolute certificate paths." ;; esac
  for tool in python3 systemctl install openssl getent useradd groupadd flock; do
    command -v "$tool" >/dev/null || fail "Missing $tool"
  done

  exec 9>/run/split-tunnel-install.lock
  flock -n 9 || fail "Another setup is running."

  local role
  role=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["Role"])' "$node/node.json")
  [[ $role == exit || $role == upload ]] || fail "Invalid node role."

  for target in /etc/split-tunnel /usr/local/bin/split-tunnel /usr/local/lib/split-tunnel /etc/systemd/system/split-tunnel{,-core}.service; do
    [[ ! -e $target && ! -L $target ]] || fail "Already present: $target."
  done

  openssl x509 -checkend 0 -in "$cert" -noout || fail "Certificate is expired."
  "$bin" version >/dev/null

  local stage xray
  stage=$(mktemp -d)
  xray=/usr/local/lib/split-tunnel/xray
  if [[ $role == exit ]]; then
    if existing_xray=$(command -v xray || true) && [[ -n "$existing_xray" ]]; then
      install -m 0755 "$existing_xray" "$stage/xray"
    else
      local xasset xhash
      case "$(uname -m)" in
        x86_64) xasset=Xray-linux-64.zip; xhash=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
        aarch64|arm64) xasset=Xray-linux-arm64-v8a.zip; xhash=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
        *) fail "No official Xray binary mapping for $(uname -m). Install xray manually first." ;;
      esac
      info "Fetching official Xray v26.11.9 for exit node..."
      curl --fail --location --retry 2 --max-time 180 -sS "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$xasset" -o "$stage/core.zip"
      (cd "$stage" && printf '%s  core.zip\n' "$xhash" | sha256sum -c -)
      python3 - "$stage" <<'PY'
import pathlib, shutil, sys, zipfile
d = pathlib.Path(sys.argv[1])
with zipfile.ZipFile(d / "core.zip") as src, src.open("xray") as exe, (d / "xray").open("xb") as out:
    shutil.copyfileobj(exe, out)
PY
      chmod 0755 "$stage/xray"
    fi
    "$stage/xray" run -test -c "$node/core.json" >/dev/null
  fi

  getent group splittunnel >/dev/null || groupadd --system splittunnel
  id splittunnel >/dev/null 2>&1 || useradd --system --gid splittunnel --no-create-home --shell /usr/sbin/nologin splittunnel

  local fd_limit systemd_version
  fd_limit=$(cat /proc/sys/fs/nr_open)
  cat > "$stage/common" <<UNIT
User=splittunnel
Group=splittunnel
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
LimitNOFILE=$fd_limit
UNIT

  {
    echo '[Unit]'
    echo 'Description=Split Tunnel XHTTP streaming relay'
    echo 'After=network-online.target'
    echo 'Wants=network-online.target'
    if [[ $role == exit ]]; then
      echo 'Wants=split-tunnel-core.service'
      echo 'After=split-tunnel-core.service'
    fi
    echo '[Service]'
    cat "$stage/common"
    echo 'AmbientCapabilities=CAP_NET_BIND_SERVICE'
    echo 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE'
    systemd_version=$(systemctl --version | awk 'NR==1{print $2}')
    if ((systemd_version >= 247)); then
      echo "LoadCredential=public.pem:$cert"
      echo "LoadCredential=public.key:$key"
      echo 'Environment=CP_TLS_DIR=%d'
    else
      echo "ExecStartPre=+/usr/bin/install -o root -g splittunnel -m 0640 $cert /etc/split-tunnel/public.pem"
      echo "ExecStartPre=+/usr/bin/install -o root -g splittunnel -m 0640 $key /etc/split-tunnel/public.key"
    fi
    echo 'ExecStart=/usr/local/bin/split-tunnel serve'
    echo '[Install]'
    echo 'WantedBy=multi-user.target'
  } > "$stage/split-tunnel.service"

  if [[ $role == exit ]]; then
    {
      echo '[Unit]'
      echo 'Description=Split Tunnel local XHTTP core'
      echo 'After=network-online.target'
      echo '[Service]'
      cat "$stage/common"
      echo 'CapabilityBoundingSet='
      echo "ExecStart=$xray run -c /etc/split-tunnel/core.json"
      echo '[Install]'
      echo 'WantedBy=multi-user.target'
    } > "$stage/split-tunnel-core.service"
  fi

  if [[ -f "$stage/xray" ]]; then
    install -d -m 0755 /usr/local/lib/split-tunnel
    install -m 0755 "$stage/xray" "$xray"
  fi
  install -d -o root -g splittunnel -m 2750 /etc/split-tunnel
  for f in node.json link-cert.pem link-key.pem link-ca.pem; do
    install -o root -g splittunnel -m 0640 "$node/$f" "/etc/split-tunnel/$f"
  done
  if [[ $role == exit ]]; then
    install -o root -g splittunnel -m 0640 "$node/core.json" /etc/split-tunnel/core.json
  fi
  install -m 0755 "$bin" /usr/local/bin/split-tunnel
  install -m 0644 "$stage"/*.service /etc/systemd/system/
  rm -rf -- "$stage"

  systemctl daemon-reload
  if [[ $role == exit ]]; then systemctl enable --now split-tunnel-core; fi
  systemctl enable --now split-tunnel
  info "Split Tunnel ($role) is running! Management menu: sudo split-tunnel"
}

run_wizard() {
  [[ $(id -u) == 0 ]] || fail "Run wizard with sudo."
  echo ""
  echo "=========================================="
  echo "  Split Tunnel - Easy Guided Installer"
  echo "=========================================="
  echo "  [1] Foreign Server (Exit Node) - Start here first"
  echo "  [2] Iran Server (Upload Node) - After copying upload/ folder"
  echo "=========================================="
  read -r -p "Which server is this? [1/2]: " srv_choice </dev/tty

  if [[ "$srv_choice" == "1" ]]; then
    local up_ep down_ep down_host bh_ep
    read -r -p "Iran server domain:port (e.g. up.example.org:443): " up_ep </dev/tty
    read -r -p "Foreign server domain:port (e.g. down.example.org:443): " down_ep </dev/tty
    down_host="${down_ep%:*}"
    read -r -p "Backhaul domain:port [Enter for $down_host:9443]: " bh_ep </dev/tty
    [[ -n "$bh_ep" ]] || bh_ep="$down_host:9443"

    local deploy_dir="./cp-deployment"
    [[ ! -e "$deploy_dir" ]] || deploy_dir="./cp-deployment-$(date +%Y%m%d%H%M%S)"
    "$bin" init --upload "$up_ep" --download "$down_ep" --download-name "$down_host" --backhaul "$bh_ep" --out "$deploy_dir"

    ensure_cert "$down_host"
    do_install "$deploy_dir/exit" "$CERT_PATH" "$KEY_PATH"

    echo ""
    info "First user VLESS link:"
    /usr/local/bin/split-tunnel user link first-user || true
    echo ""
    info "NEXT STEP: Copy '$deploy_dir/upload' to your Iran server:"
    echo "  scp -r $deploy_dir/upload root@YOUR_IRAN_IP:/root/upload"
    echo "Then run this exact same installer on the Iran server and choose [2]!"
  elif [[ "$srv_choice" == "2" ]]; then
    local up_dir="./upload"
    if [[ ! -d "$up_dir" && -d "/root/upload" ]]; then
      up_dir="/root/upload"
    fi
    read -r -p "Path to upload/ folder [$up_dir]: " input_dir </dev/tty
    [[ -n "$input_dir" ]] && up_dir="$input_dir"
    [[ -f "$up_dir/node.json" ]] || fail "node.json not found inside $up_dir"

    local up_host
    up_host=$(python3 -c 'import json,sys;u=json.load(open(sys.argv[1]))["Upload"];print(u.rsplit(":",1)[0])' "$up_dir/node.json")
    ensure_cert "$up_host"
    do_install "$up_dir" "$CERT_PATH" "$KEY_PATH"
    info "Iran upload relay is now connected to your Foreign exit server!"
  else
    fail "Choose 1 or 2."
  fi
}

case "${1:-wizard}" in
  wizard)
    run_wizard
    ;;
  verify)
    "$bin" version
    ;;
  init)
    shift
    "$bin" init "$@" </dev/tty
    ;;
  install)
    [[ $# == 4 ]] || fail "Usage: sudo bash install.sh install ROLE_FOLDER FULLCHAIN_PEM PRIVATE_KEY"
    do_install "$2" "$3" "$4"
    ;;
  upgrade)
    [[ $(id -u) == 0 ]] || fail "Run upgrade with sudo."
    [[ -f /usr/local/bin/split-tunnel && -f /etc/split-tunnel/node.json ]] || fail "Standard installation required."
    install -m 0755 "$bin" /usr/local/bin/split-tunnel.new
    mv -f /usr/local/bin/split-tunnel.new /usr/local/bin/split-tunnel
    systemctl restart split-tunnel
    /usr/local/bin/split-tunnel version
    ;;
  *)
    echo "Use wizard (default), verify, init, install ROLE_FOLDER FULLCHAIN PRIVATE_KEY, or upgrade."
    exit 2
    ;;
esac
