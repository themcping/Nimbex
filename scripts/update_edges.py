#!/usr/bin/env python3
"""
Refresh internal/transport/edges_data.json at build time from Google's official
IP range feeds (goog.json minus cloud.json) while preserving curated GFE IPs and SNIs.
Safe for CI: exits 0 and preserves existing embedded data if network fetch fails.
"""

import datetime
import ipaddress
import json
import os
import sys
import urllib.request

GOOG_URL = "https://www.gstatic.com/ipranges/goog.json"
CLOUD_URL = "https://www.gstatic.com/ipranges/cloud.json"
TARGET_PATH = os.path.join("internal", "transport", "edges_data.json")


def fetch_json(url, timeout=12):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Nimbex-Build/1.0 (+https://github.com/nimbex/nimbex)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    if not os.path.exists(TARGET_PATH):
        print(f"Target file not found: {TARGET_PATH}", file=sys.stderr)
        return 0

    with open(TARGET_PATH, "r", encoding="utf-8") as f:
        current = json.load(f)

    try:
        goog_data = fetch_json(GOOG_URL)
        cloud_data = fetch_json(CLOUD_URL)
    except Exception as exc:
        print(f"[update_edges] Fetch skipped (using committed built-in list): {exc}")
        return 0

    cloud_nets = set()
    for p in cloud_data.get("prefixes", []):
        v4 = p.get("ipv4Prefix")
        if v4:
            cloud_nets.add(v4)

    gfe_cidrs = []
    extra_ips = []
    for p in goog_data.get("prefixes", []):
        v4 = p.get("ipv4Prefix")
        if not v4 or v4 in cloud_nets:
            continue
        try:
            net = ipaddress.IPv4Network(v4, strict=False)
        except ValueError:
            continue
        # Focus on Google's main GFE blocks (skip tiny /24s or DNS 8.8.x.x)
        first_octet = int(str(net.network_address).split(".")[0])
        if first_octet == 8 or net.prefixlen > 22:
            continue
        gfe_cidrs.append(str(net))
        if len(extra_ips) < 24 and net.num_addresses >= 64:
            # Pick a representative host (.14 or .46) inside the GFE prefix
            sample_ip = str(net.network_address + 14)
            extra_ips.append(sample_ip)

    # Merge while preserving curated IPs first (deterministic, deduplicated)
    merged_ips = []
    seen = set()
    for ip in current.get("edge_ips", []) + extra_ips:
        if ip not in seen:
            seen.add(ip)
            merged_ips.append(ip)

    merged_cidrs = []
    seen_c = set()
    for c in current.get("cidrs", []) + gfe_cidrs[:40]:
        if c not in seen_c:
            seen_c.add(c)
            merged_cidrs.append(c)

    current["updated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    current["source"] = "gstatic-goog-minus-cloud+curated"
    current["edge_ips"] = merged_ips[:60]
    current["cidrs"] = merged_cidrs[:50]

    with open(TARGET_PATH, "w", encoding="utf-8") as f:
        json.dump(current, f, indent=2)
        f.write("\n")

    print(
        f"[update_edges] Updated {TARGET_PATH}: "
        f"{len(current['snis'])} SNIs, {len(current['edge_ips'])} Edge IPs, {len(current['cidrs'])} CIDRs"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
