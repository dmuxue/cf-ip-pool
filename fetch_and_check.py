#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fetch Cloudflare IP candidate feeds, deduplicate public IPv4s, and verify 443 CF trace reachability."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.request

BAD_PREFIXES = ("198.41.",)
MAX_FEED_BYTES = 2 * 1024 * 1024
FETCH_TIMEOUT = 15
CHECK_TIMEOUT = 3.5

CLASSIC_ENDPOINTS = [
    "104.16.0.1", "104.17.0.1", "104.18.0.1", "104.19.0.1", "104.20.0.1",
    "104.21.0.1", "104.24.0.1", "104.25.0.1", "104.26.0.1", "104.27.0.1",
    "172.64.0.1", "172.66.0.1", "172.67.0.1", "188.114.96.1", "188.114.97.1",
    "108.162.198.88", "103.22.200.1", "103.21.244.1", "172.64.229.1",
]

LINE_IP_RE = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)(?::(\d+))?(?:\s|#|,|$)")
PORT443_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+):443\b")

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def is_valid_public_ipv4(ip_str):
    if ip_str.startswith(BAD_PREFIXES):
        return False
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_link_local
        or addr.is_unspecified
    )


def extract_ipv4s(text):
    """Extract valid public IPv4 addresses (port 443 or bare IP) from a feed."""
    ips = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = LINE_IP_RE.match(line)
        if m:
            ip, port = m.group(1), m.group(2)
            if (port is None or port == "443") and is_valid_public_ipv4(ip):
                ips.add(ip)
            continue
        for ip in PORT443_RE.findall(line):
            if is_valid_public_ipv4(ip):
                ips.add(ip)
    return ips


def fetch_feed(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with opener.open(req, timeout=FETCH_TIMEOUT) as resp:
        raw = resp.read(MAX_FEED_BYTES + 1)
    if len(raw) > MAX_FEED_BYTES:
        raise ValueError(f"feed exceeds {MAX_FEED_BYTES} bytes")
    return extract_ipv4s(raw.decode("utf-8", errors="ignore"))


def check_cf_443(ip):
    """Verify TCP+TLS on port 443 and Cloudflare /cdn-cgi/trace response."""
    try:
        with socket.create_connection((ip, 443), timeout=CHECK_TIMEOUT) as sock:
            sock.settimeout(CHECK_TIMEOUT)
            with SSL_CTX.wrap_socket(sock, server_hostname="speed.cloudflare.com") as ssock:
                ssock.sendall(
                    b"GET /cdn-cgi/trace HTTP/1.1\r\n"
                    b"Host: speed.cloudflare.com\r\n"
                    b"User-Agent: curl/8.0\r\n"
                    b"Connection: close\r\n\r\n"
                )
                chunks = []
                while True:
                    data = ssock.recv(2048)
                    if not data:
                        break
                    chunks.append(data)
                    if sum(len(c) for c in chunks) > 8192:
                        break
                body = b"".join(chunks).decode("utf-8", errors="ignore")
                return ("colo=" in body and "fl=" in body)
    except Exception:
        return False


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(base_dir, "sources.txt"), "r", encoding="utf-8") as f:
        urls = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]

    raw_ips = set(CLASSIC_ENDPOINTS)
    failed_sources = []
    ok_sources = 0

    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = {pool.submit(fetch_feed, u): u for u in urls}
        for fut in as_completed(futs):
            url = futs[fut]
            try:
                ips = fut.result()
                raw_ips.update(ips)
                ok_sources += 1
                print(f"[OK] {url} -> {len(ips)} IPs")
            except Exception as exc:
                failed_sources.append({"url": url, "error": str(exc)})
                print(f"[WARN] {url} -> {exc}")

    candidates = sorted(ip for ip in raw_ips if is_valid_public_ipv4(ip))
    print(f"Unique public IPv4 candidates: {len(candidates)} (sources ok={ok_sources}/{len(urls)})")

    alive = []
    with ThreadPoolExecutor(max_workers=64) as pool:
        futs = {pool.submit(check_cf_443, ip): ip for ip in candidates}
        for fut in as_completed(futs):
            ip = futs[fut]
            if fut.result():
                alive.append(ip)

    alive.sort(key=lambda s: tuple(int(p) for p in s.split(".")))
    print(f"Verified CF 443 reachable IPs: {len(alive)}/{len(candidates)}")

    if not alive:
        raise SystemExit("ERROR: 0 reachable CF IPs found, aborting overwrite")

    with open(os.path.join(base_dir, "pool.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(alive) + "\n")

    meta = {
        "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sources_total": len(urls),
        "sources_ok": ok_sources,
        "sources_failed": failed_sources,
        "unique_candidates": len(candidates),
        "verified_alive": len(alive),
    }
    with open(os.path.join(base_dir, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
