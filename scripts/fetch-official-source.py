#!/usr/bin/env python3
"""Verify the official client dependency and obtain its license and test peer source.

Normal client builds resolve the pinned Cargo git dependencies directly.
No standalone upstream products are built, tested, or distributed by this script.
"""
import argparse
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
    manifest = ROOT / "Cargo.toml"
    original = manifest.read_text(encoding="utf-8")
    # Derive the revision from the committed Cargo dependency declarations.
    # No additional version selector or generated receipt is needed.
    revisions = [
        re.search(
            rf'^\s*{name}\s*=\s*\{{[^\n]*git = "{re.escape(OFFICIAL)}", rev = "([0-9a-f]{{40}})"',
            original, re.MULTILINE,
        )
        for name in ("shadowsocks", "shadowsocks-service")
    ]
    if not all(revisions) or revisions[0][1] != revisions[1][1]:
        raise ValueError("Both client dependencies must pin the same official revision")
    selected = revisions[0][1]
    dependency = f'git = "{OFFICIAL}", rev = "{selected}"'
    if original.count(dependency) != 2:
        raise ValueError("Unexpected official dependency declarations")
    if args.tag and not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag):
        raise ValueError("Expected an official stable tag")
    if args.commit and not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        raise ValueError("Invalid expected revision")
    if not args.tag and args.commit and args.commit != selected:
        raise ValueError("Selected revision must match Cargo.toml")
    if args.candidate_client and not (args.tag and args.commit):
        raise ValueError("Candidate builds require an explicit verified tag and commit")
    tracked = git(ROOT, "ls-files").splitlines()
    if any(path.startswith("patches/") or path == "scripts/prepare-core.py" for path in tracked):
        raise ValueError("Silvroute V1 must not contain upstream source patches")
    if re.search(r"(?m)^\[patch\.", original) or "local-routing-extension" in original:
        raise ValueError("Upstream source overrides and custom upstream features are forbidden")
    lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    source_id = f'git+{OFFICIAL}?rev={selected}#{selected}'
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
    if args.tag:
        git(source, "fetch", "--quiet", "--depth", "1", "origin",
            f"refs/tags/{args.tag}:refs/tags/{args.tag}")
        commit = git(source, "rev-parse", f"refs/tags/{args.tag}^{{commit}}")
        if args.commit and commit != args.commit:
            raise ValueError("Official tag does not match its expected commit")
    else:
        git(source, "fetch", "--quiet", "--depth", "1", "origin", selected)
        commit = git(source, "rev-parse", "FETCH_HEAD^{commit}")
        if commit != selected:
            raise ValueError("Official checkout does not match Cargo.toml")
    git(source, "checkout", "--quiet", "--detach", commit)
    if git(source, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Official checkout is not clean")
    if args.candidate_client:
        # Only the disposable client manifest changes, never upstream.
        manifest.write_text(original.replace(dependency, f'git = "{OFFICIAL}", rev = "{commit}"'), encoding="utf-8")
    print(f"Official dependency revision: {commit}")


if __name__ == "__main__":
    main()
