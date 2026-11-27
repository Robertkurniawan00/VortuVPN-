"""
VortuVPN Real Network Speed & Latency Benchmark
Measures HTTP throughput against Cloudflare Speedtest endpoints and inspects public egress trace.
"""

from __future__ import annotations

import argparse
import json
import socket
import statistics
import time
from concurrent.futures import ThreadPoolExecutor

import requests

TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
DOWN_URL = "https://speed.cloudflare.com/__down?bytes={bytes}"
UP_URL = "https://speed.cloudflare.com/__up"


def fetch_trace() -> dict[str, str]:
    resp = requests.get(TRACE_URL, timeout=8)
    resp.raise_for_status()
    out: dict[str, str] = {}
    for line in resp.text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def measure_tcp_rtt(host: str = "1.1.1.1", port: int = 443, samples: int = 5) -> dict:
    rtts = []
    for _ in range(samples):
        try:
            t0 = time.perf_counter()
            with socket.create_connection((host, port), timeout=5):
                rtts.append((time.perf_counter() - t0) * 1000.0)
        except OSError:
            pass
        time.sleep(0.05)
    if not rtts:
        return {"min_ms": None, "avg_ms": None, "jitter_ms": None}
    return {
        "min_ms": round(min(rtts), 2),
        "avg_ms": round(statistics.mean(rtts), 2),
        "jitter_ms": round(statistics.stdev(rtts), 2) if len(rtts) > 1 else 0.0,
    }


def measure_download_mbps(chunk_bytes: int = 10_000_000, streams: int = 4) -> float:
    def _pull() -> int:
        r = requests.get(DOWN_URL.format(bytes=chunk_bytes), timeout=20)
        r.raise_for_status()
        return len(r.content)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=streams) as pool:
        total = sum(pool.map(lambda _: _pull(), range(streams)))
    elapsed = max(time.perf_counter() - t0, 1e-6)
    return round((total * 8) / (elapsed * 1_000_000), 2)


def measure_upload_mbps(payload_bytes: int = 4_000_000, streams: int = 2) -> float:
    payload = b"\x55" * payload_bytes

    def _push() -> int:
        r = requests.post(UP_URL, data=payload, timeout=20)
        r.raise_for_status()
        return len(payload)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=streams) as pool:
        total = sum(pool.map(lambda _: _push(), range(streams)))
    elapsed = max(time.perf_counter() - t0, 1e-6)
    return round((total * 8) / (elapsed * 1_000_000), 2)


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure real network throughput and trace egress IP.")
    parser.add_argument("--quick", action="store_true", help="Use smaller payload for quick verification")
    args = parser.parse_args()

    trace = fetch_trace()
    rtt = measure_tcp_rtt()
    down = measure_download_mbps(4_000_000 if args.quick else 12_000_000, streams=3 if args.quick else 4)
    up = measure_upload_mbps(2_000_000 if args.quick else 5_000_000, streams=2)

    print(
        json.dumps(
            {
                "egress_ip": trace.get("ip", ""),
                "colo": trace.get("colo", ""),
                "loc": trace.get("loc", ""),
                "warp": trace.get("warp", ""),
                "latency": rtt,
                "download_mbps": down,
                "upload_mbps": up,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
