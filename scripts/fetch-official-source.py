#!/usr/bin/env python3
"""Verify the official client dependency and obtain its license and test peer source.

Normal client builds resolve the pinned Cargo git dependencies directly.
No standalone upstream products are built, tested, or distributed by this script.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OFFICIAL = "https://github.com/shadowsocks/shadowsocks-rust.git"


def git(path, *args):
    return subprocess.check_output(
        ["git", "-C", str(path), *args], text=True, encoding="utf-8"
    ).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    parser.add_argument("--commit")
    parser.add_argument("--candidate-client", action="store_true")
    args = parser.parse_args()
    selection = json.loads((ROOT / "upstream/shadowsocks-rust.json").read_text(encoding="utf-8"))
    if selection["repository"] != OFFICIAL:
        raise ValueError("Only the official repository is allowed")
    tag = args.tag or selection["tag"]
    expected = args.commit or (selection["commit"] if tag == selection["tag"] else None)
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Expected an official stable tag")
    if expected is not None and not re.fullmatch(r"[0-9a-f]{40}", expected):
        raise ValueError("Invalid expected revision")
    manifest = ROOT / "Cargo.toml"
    original = manifest.read_text(encoding="utf-8")
    dependency = f'git = "{OFFICIAL}", rev = "{selection["commit"]}"'
    if original.count(dependency) != 2:
        raise ValueError("Manifest and official revision selector disagree")
    tracked = git(ROOT, "ls-files").splitlines()
    if any(path.startswith("patches/") or path == "scripts/prepare-core.py" for path in tracked):
        raise ValueError("Silvroute V1 must not contain upstream source patches")
    if re.search(r"(?m)^\[patch\.", original) or "local-routing-extension" in original:
        raise ValueError("Upstream source overrides and custom upstream features are forbidden")
    lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    source_id = f'git+{OFFICIAL}?rev={selection["commit"]}#{selection["commit"]}'
    for name in ("shadowsocks", "shadowsocks-service"):
        entries = [
            block for block in lock.split("[[package]]")
            if f'name = "{name}"\n' in block
        ]
        if len(entries) != 1 or f'source = "{source_id}"' not in entries[0]:
            raise ValueError(f"Lockfile does not select unmodified official {name}")
    source = ROOT / "official-upstream"
    if source.exists():
        raise ValueError("Use a fresh official source checkout")
    source.mkdir()
    git(source, "init", "--quiet")
    git(source, "config", "core.autocrlf", "false")
    git(source, "remote", "add", "origin", OFFICIAL)
    git(source, "fetch", "--quiet", "--depth", "1", "origin", f"refs/tags/{tag}:refs/tags/{tag}")
    commit = git(source, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    if expected is not None and commit != expected:
        raise ValueError("Official tag does not match its expected commit")
    git(source, "checkout", "--quiet", "--detach", commit)
    if git(source, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Official checkout is not clean")
    receipt = {
        "repository": OFFICIAL,
        "tag": tag,
        "commit": commit,
        "tree": git(source, "rev-parse", "HEAD^{tree}"),
        "cargo_lock_sha256": hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest(),
    }
    output = ROOT / "official-receipt"
    output.mkdir(exist_ok=True)
    data = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode("utf-8")
    (output / "UPSTREAM.json").write_bytes(data)
    if args.candidate_client:
        if not args.tag or not args.commit:
            raise ValueError("Candidate builds require an explicit verified tag and commit")
        # Only Silvroute's disposable CI manifest is changed, never upstream.
        manifest.write_text(original.replace(dependency, f'git = "{OFFICIAL}", rev = "{commit}"'), encoding="utf-8")
    print(data.decode("utf-8"), end="")


if __name__ == "__main__":
    main()
