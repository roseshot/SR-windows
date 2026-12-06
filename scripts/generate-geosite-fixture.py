#!/usr/bin/env python3
"""Generate a deterministic, synthetic GeoSite database for CI memory tests.

Uses the GeoSiteList/GeoSite/Domain protobuf wire format, without a dependency
on a compiler or a downloaded database. All domain names are under .invalid.
"""
import argparse
import hashlib
import json
from pathlib import Path


def varint(value):
    output = bytearray()
    while value >= 128:
        output.append((value & 127) | 128)
        value >>= 7
    output.append(value)
    return bytes(output)


def field(number, data):
    return varint(number * 8 + 2) + varint(len(data)) + data


def category(code, count, kind):
    entry = bytearray(field(1, code.encode("ascii")))
    for index in range(count):
        host = f"d{index:06d}.{code.lower()}.invalid".encode("ascii")
        domain = varint(8) + varint(kind) + field(2, host)
        entry.extend(field(2, domain))
    return field(1, entry)


def geoip_fixture(destination):
    # Synthetic disjoint /24 ranges; no IP is contacted by the idle test.
    entry = bytearray(field(1, b"CN"))
    for index in range(10000):
        value = (0x01000000 + index * 512).to_bytes(4, "big")
        cidr = field(1, value) + varint(16) + varint(24)
        entry.extend(field(2, cidr))
    encoded = field(1, entry)
    destination.write_bytes(encoded)
    return {
        "geoip_bytes": len(encoded),
        "geoip_sha256": hashlib.sha256(encoded).hexdigest(),
        "geoip_cn_cidrs": 10000,
    }


def generate(destination, metadata):
    categories = [
        ("DIRECT", 10000, 2),
        ("PROXY", 10000, 3),
        *[(f"UNUSED{index}", 10000, 2) for index in range(8)],
    ]
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    size = 0
    with destination.open("wb") as stream:
        for code, count, kind in categories:
            encoded = category(code, count, kind)
            stream.write(encoded)
            digest.update(encoded)
            size += len(encoded)
    report = {
        "fixture": "synthetic, reserved .invalid names; not production GeoSite",
        "database_bytes": size,
        "sha256": digest.hexdigest(),
        "total_domains": sum(count for _, count, _ in categories),
        "selected_direct_suffix_rules": 10000,
        "selected_proxy_exact_rules": 10000,
        "unselected_domains": 80000,
        "selected_categories": ["geosite:direct", "geosite:proxy"],
    }
    report.update(geoip_fixture(destination.with_name('geoip-only-cn-private.dat')))
    metadata.parent.mkdir(parents=True, exist_ok=True)
    metadata.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    args = parser.parse_args()
    generate(args.destination, args.metadata)
