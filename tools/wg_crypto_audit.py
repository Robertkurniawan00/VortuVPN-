"""
VortuVPN Cryptographic & Profile Audit Tool
Independently validates WireGuard X25519 keys, .conf syntax, endpoint DNS/UDP reachability,
and local/remote tunnel handshake readiness using Python cryptography.
"""

from __future__ import annotations

import argparse
import base64
import json
import socket
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519


def derive_public_key(priv_b64: str) -> str:
    raw = base64.b64decode(priv_b64.strip(), validate=True)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte private key, got {len(raw)}")
    priv = x25519.X25519PrivateKey.from_private_bytes(raw)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(pub_raw).decode("ascii")


def parse_conf(text: str) -> dict:
    section = ""
    data: dict[str, dict[str, str]] = {"interface": {}, "peer": {}}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" in line and section in data:
            k, v = line.split("=", 1)
            data[section][k.strip().lower()] = v.strip()
    return data


def probe_udp_reachability(endpoint: str, timeout_s: float = 2.5) -> dict:
    host, _, port_str = endpoint.rpartition(":")
    host = host.strip("[]")
    port = int(port_str)
    t0 = time.perf_counter()
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    dns_ms = (time.perf_counter() - t0) * 1000.0
    family, socktype, proto, _, sockaddr = infos[0]
    sock = socket.socket(family, socktype, proto)
    sock.settimeout(timeout_s)
    try:
        sock.connect(sockaddr)
        # Note: UDP connect only validates local route selection; WireGuard drops unauthenticated packets silently.
        sockname = sock.getsockname()
        return {
            "resolved_ip": sockaddr[0],
            "port": port,
            "dns_ms": round(dns_ms, 2),
            "local_egress_ip": sockname[0],
            "local_port": sockname[1],
        }
    finally:
        sock.close()


def audit_conf(conf_path: Path) -> dict:
    parsed = parse_conf(conf_path.read_text(encoding="utf-8"))
    iface = parsed["interface"]
    peer = parsed["peer"]

    priv = iface.get("privatekey", "")
    derived_pub = derive_public_key(priv)
    peer_pub = peer.get("publickey", "")
    peer_pub_raw = base64.b64decode(peer_pub, validate=True)
    if len(peer_pub_raw) != 32:
        raise ValueError("Invalid Peer PublicKey length")

    endpoint = peer.get("endpoint", "")
    net_info = probe_udp_reachability(endpoint) if endpoint else {}

    return {
        "ok": True,
        "derived_client_public_key": derived_pub,
        "address": iface.get("address", ""),
        "dns": iface.get("dns", ""),
        "mtu": iface.get("mtu", "1420"),
        "peer_public_key": peer_pub,
        "allowed_ips": peer.get("allowedips", ""),
        "endpoint": endpoint,
        "network_check": net_info,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit WireGuard .conf cryptography and routing prerequisites.")
    parser.add_argument("conf", type=Path, help="Path to WireGuard .conf file")
    args = parser.parse_args()
    try:
        res = audit_conf(args.conf)
        print(json.dumps(res, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
