"""
VortuVPN Cloudflare WARP WireGuard Profile Provisioner
Generates a real Curve25519 keypair and registers a free WireGuard device
via Cloudflare's WARP client registration endpoint to produce a standard
WireGuard .conf profile for immediate real-speed internet tunnel testing.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

WARP_REG_URL = "https://api.cloudflareclient.com/v0a2158/reg"
DEFAULT_WARP_ENDPOINT = "162.159.192.1:2408"


def generate_wg_keypair() -> tuple[str, str]:
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_bytes).decode("ascii"),
        base64.b64encode(pub_bytes).decode("ascii"),
    )


def provision_warp_profile(output_path: Path | None = None) -> dict:
    priv_b64, pub_b64 = generate_wg_keypair()
    tos = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    payload = {
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "serial_number": "",
        "locale": "en_US",
    }
    headers = {
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": "a-6.10-2158",
        "Content-Type": "application/json; charset=UTF-8",
    }
    resp = requests.post(WARP_REG_URL, json=payload, headers=headers, timeout=15)
    resp.raise_for_status()
    data = resp.json()

    cfg = data["config"]
    peer = cfg["peers"][0]
    iface = cfg["interface"]
    v4_addr = iface["addresses"]["v4"]
    v6_addr = iface["addresses"]["v6"]
    peer_pub = peer["public_key"]
    endpoint_v4 = peer.get("endpoint", {}).get("v4") or DEFAULT_WARP_ENDPOINT
    if ":" not in endpoint_v4:
        endpoint_v4 = f"{endpoint_v4}:2408"
    elif endpoint_v4.endswith(":0"):
        endpoint_v4 = endpoint_v4[:-2] + ":2408"

    conf_text = (
        "[Interface]\n"
        f"PrivateKey = {priv_b64}\n"
        f"Address = {v4_addr}/32\n"
        "DNS = 1.1.1.1, 1.0.0.1\n"
        "MTU = 1380\n\n"
        "[Peer]\n"
        f"PublicKey = {peer_pub}\n"
        "AllowedIPs = 0.0.0.0/0\n"
        f"Endpoint = {endpoint_v4}\n"
        "PersistentKeepalive = 25\n"
    )

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(conf_text, encoding="utf-8")

    return {
        "device_id": data.get("id"),
        "private_key": priv_b64,
        "public_key": pub_b64,
        "address_v4": f"{v4_addr}/32",
        "address_v6": f"{v6_addr}/128",
        "peer_public_key": peer_pub,
        "endpoint": endpoint_v4,
        "conf": conf_text,
    }


FLEET_ENDPOINTS = [
    "162.159.192.1:2408",
    "162.159.193.1:2408",
    "162.159.193.5:500",
    "162.159.193.10:4500",
    "162.159.195.1:1701",
    "188.114.96.1:2408",
    "188.114.97.1:500",
    "188.114.98.1:4500",
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision a real Cloudflare WARP WireGuard profile.")
    parser.add_argument("-o", "--output", type=Path, help="Optional path to save .conf file")
    parser.add_argument("--json", action="store_true", help="Print JSON payload instead of raw .conf")
    parser.add_argument("--fleet", action="store_true", help="Include 8 multi-edge WARP endpoints in output")
    args = parser.parse_args()

    try:
        result = provision_warp_profile(args.output if not args.fleet else None)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1

    if args.fleet:
        fleet_confs = [
            result["conf"].replace(f"Endpoint = {result['endpoint']}", f"Endpoint = {ep}")
            for ep in FLEET_ENDPOINTS
        ]
        if args.output is not None:
            out_dir = args.output if args.output.suffix == "" else args.output.parent
            stem = args.output.stem or "warp"
            out_dir.mkdir(parents=True, exist_ok=True)
            for idx, conf in enumerate(fleet_confs, start=1):
                (out_dir / f"{stem}_{idx}.conf").write_text(conf, encoding="utf-8")
        if args.json:
            print(json.dumps({"ok": True, "endpoints": FLEET_ENDPOINTS, **result}, indent=2))
        else:
            print("\n".join(fleet_confs))
        return 0

    if args.json:
        print(json.dumps({"ok": True, **result}, indent=2))
    else:
        print(result["conf"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
