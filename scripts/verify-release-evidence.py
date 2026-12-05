#!/usr/bin/env python3
"""Validate controlled Windows release evidence; not a production acceptance claim."""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path

BUDGET = 32_000_000
PHASES = (
    "release-idle",
    "release-core-idle",
    "release-geosite-idle",
    "release-geosite-geoip-idle",
    "release-direct-tcp",
    "release-proxy-tcp-udp",
    "release-proxy-2022-tcp-udp-combined",
    "release-ml-named-feedback",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(root, commit):
    require((root / "BUILD.txt").read_text(encoding="utf-8-sig").strip() == commit,
            "Evidence belongs to a different commit")
    upstream = load(root / "UPSTREAM.json")
    require(bool(upstream.get("patched_tree")) and bool(upstream.get("lock_sha256")),
            "Missing verified upstream receipt")
    identity = load(root / "client-build.json")
    require(identity["commit"] == commit, "Client build commit mismatch")
    require(identity["lock_sha256"].lower() == sha256(root / "Cargo.lock"),
            "Client lockfile hash mismatch")
    require(len(identity["executable_sha256"]) == 64, "Missing executable hash")
    results = {}
    for phase in PHASES:
        summary = load(root / f"{phase}.json")
        with (root / f"{phase}.csv").open(encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream))
        require(summary["phase"] == phase and summary["process"] == "sr-windows",
                f"Wrong phase or process: {phase}")
        require(len(rows) == summary["samples"] == 30 and summary["interval_ms"] == 1000,
                f"Wrong sampling settings: {phase}")
        elapsed = [int(row["elapsed_ms"]) for row in rows]
        require(all(a < b for a, b in zip(elapsed, elapsed[1:])) and elapsed[-1] - elapsed[0] >= 28000,
                f"Insufficient sampling duration: {phase}")
        private = sorted(int(row["private_bytes"]) for row in rows)
        require(private[0] > 0 and summary["budget_bytes"] == BUDGET,
                f"Invalid memory values: {phase}")
        maximum = private[-1]
        p95 = private[math.ceil(.95 * len(private)) - 1]
        require(summary["max_sampled_private_bytes"] == maximum
                and summary["p95_private_bytes"] == p95
                and summary["within_budget"] == (maximum <= BUDGET),
                f"Memory summary disagrees with CSV: {phase}")
        results[phase] = {"max_sampled_private_bytes": maximum, "p95_private_bytes": p95,
                          "within_budget": maximum <= BUDGET}
    direct = load(root / "release-direct-tcp-workload.json")
    require(direct["connections"] == 16 and direct["completed_exchanges"] > 0,
            "Missing direct TCP workload")
    for phase, method, combined in [
        ("release-proxy-tcp-udp", "aes-256-gcm", False),
        ("release-proxy-2022-tcp-udp-combined", "2022-blake3-aes-256-gcm", True),
    ]:
        report = load(root / f"{phase}-workload.json")
        require(report["method"] == method and report["tcp_connections"] == 16
                and report["udp_associations"] == 8 and report["tcp_exchanges"] > 0
                and report["udp_exchanges"] > 0 and report["server_stop_negative_control"] == "passed",
                f"Missing verified encrypted workload: {phase}")
        require(report["adaptive_enabled"] is True and report["exploration_enabled"] is False
                and report["system_proxy_enabled"] is False
                and report["dns_relay_enabled"] is combined
                and report["direct_geoip_enabled"] is combined
                and report["geosite_selected_rules"] == (20000 if combined else 0)
                and report["geoip_cn_cidrs"] == (10000 if combined else 0),
                f"Incorrect feature combination: {phase}")
    feedback = load(root / "release-ml-named-feedback-workload.json")
    require(feedback["warmup_unique_names"] == 2304
            and feedback["completed_unique_names"] == 2304 + feedback["sampled_named_tunnels"]
            and feedback["sampled_named_tunnels"] >= 8 and feedback["concurrent_workers"] == 8
            and feedback["remote_unique_names"] >= feedback["completed_unique_names"]
            and feedback["direct_dns_queries"] == 0
            and feedback["adaptive_enabled"] is True and feedback["exploration_configured"] is True
            and feedback["server_stop_negative_control"] == "passed"
            and feedback["system_proxy_enabled"] is False,
            "Missing verified named feedback workload")
    dns = load(root / "dns-source-validation.json")
    require(dns["status"] == "passed" and dns["cross_source_queries"] == 0 and len(dns["cases"]) == 16,
            "Missing exclusive DNS validation")
    for case in dns["cases"]:
        source = case["source"]
        require(source in ("direct", "remote"), "Unknown DNS source")
        other = "remote" if source == "direct" else "direct"
        require(case[f"{source}_queries"] > 0 and case[f"{other}_queries"] == 0,
                "Cross-source or absent DNS query")
    passed = all(row["within_budget"] for row in results.values())
    return {"commit": commit, "budget_bytes": BUDGET, "phases": results,
            "cross_source_queries": 0, "dns_cases": len(dns["cases"]),
            "synthetic_budget_passed": passed,
            "scope": "controlled synthetic steady-state only; not production acceptance"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("memory-results"))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--enforce", action="store_true")
    args = parser.parse_args()
    report = validate(args.directory, args.commit)
    rendered = json.dumps(report, indent=2) + "\n"
    (args.directory / "release-acceptance.json").write_text(rendered, encoding="utf-8")
    print(rendered)
    if not report["synthetic_budget_passed"]:
        if args.enforce:
            raise SystemExit("Synthetic release memory budget exceeded")
        print("WARNING: synthetic memory budget exceeded; release gate would fail")
