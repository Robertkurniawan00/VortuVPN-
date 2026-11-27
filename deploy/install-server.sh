#!/usr/bin/env bash
set -euo pipefail

# VortuVPN Self-Hosted Server Installer (Linux x86_64 / arm64)
# Installs vortuvpn-server as a systemd service with kernel/TUN forwarding & NAT.

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo bash install-server.sh)"
  exit 1
fi

for dep in ip sysctl iptables systemctl; do
  if ! command -v "${dep}" >/dev/null 2>&1; then
    echo "Error: required dependency '${dep}' is not installed."
    exit 1
  fi
done

INSTALL_DIR="/opt/vortuvpn"
CONFIG_DIR="/etc/vortuvpn"
BIN_PATH="${INSTALL_DIR}/vortuvpn-server"
LISTEN_PORT="${VORTUVPN_PORT:-51820}"
TUN_CIDR="${VORTUVPN_CIDR:-10.66.66.1/24}"
TUN_IFACE="${VORTUVPN_IFACE:-vortuvpn0}"

mkdir -p "${INSTALL_DIR}" "${CONFIG_DIR}"

if [[ ! -f "./vortuvpn-server" ]]; then
  echo "Error: ./vortuvpn-server binary not found in current directory."
  echo "Build it inside engine/: cd engine && GOOS=linux GOARCH=amd64 go build -o ../vortuvpn-server ./cmd/vortuvpn-server"
  exit 1
fi

install -m 0755 ./vortuvpn-server "${BIN_PATH}"

# Detect primary egress interface robustly (works for both "default via gw dev eth0" and "default dev eth0")
WAN_IFACE=$(ip route show default | sed -n 's/.*dev \([^ ]*\).*/\1/p' | head -n1 || true)
if [[ -z "${WAN_IFACE}" ]]; then
  echo "Warning: Could not detect default WAN interface. Set NAT manually."
  WAN_IFACE="eth0"
fi

# Enable IPv4 forwarding permanently
cat >/etc/sysctl.d/99-vortuvpn.conf <<EOF
net.ipv4.ip_forward = 1
net.core.rmem_max = 26214400
net.core.wmem_max = 26214400
EOF
sysctl --system >/dev/null

# Initialize server configuration if not present
if [[ ! -f "${CONFIG_DIR}/server.json" ]]; then
  "${BIN_PATH}" init \
    --config "${CONFIG_DIR}/server.json" \
    --iface "${TUN_IFACE}" \
    --cidr "${TUN_CIDR}" \
    --port "${LISTEN_PORT}" \
    --wan "${WAN_IFACE}"
  CFG_NOTE="initialized UDP port ${LISTEN_PORT}, WAN ${WAN_IFACE}, TUN ${TUN_IFACE}"
else
  CFG_NOTE="kept existing ${CONFIG_DIR}/server.json"
fi

# Write systemd unit
cat >/etc/systemd/system/vortuvpn-server.service <<EOF
[Unit]
Description=VortuVPN High-Speed WireGuard Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} serve --config ${CONFIG_DIR}/server.json
Restart=always
RestartSec=2
LimitNOFILE=1048576
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable vortuvpn-server.service
systemctl restart vortuvpn-server.service

echo ""
echo "VortuVPN Server is active (${CFG_NOTE})."
echo "Generate a client .conf anytime with:"
echo "  sudo ${BIN_PATH} add-peer --config ${CONFIG_DIR}/server.json --name laptop --endpoint YOUR_PUBLIC_IP:${LISTEN_PORT}"
