#!/usr/bin/env python3
"""Apply an independent patch series to the selected official upstream tag."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PATCH_DIR = ROOT / "patches" / "shadowsocks-rust"
SELECTOR = ROOT / "upstream" / "shadowsocks-rust.json"
LOCK = ROOT / "upstream" / "shadowsocks-rust.Cargo.lock"
DEST = ROOT / ".upstream" / "shadowsocks-rust"
OFFICIAL = "https://github.com/shadowsocks/shadowsocks-rust.git"


def git(directory, *args, capture=False):
    result = subprocess.run(
        ["git", "-C", str(directory), *args],
        check=True, text=True, stdout=subprocess.PIPE if capture else None,
    )
    return result.stdout.strip() if capture else None


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_receipt(path, receipt):
    # Canonical LF bytes on every platform, including Windows.
    path.write_bytes((json.dumps(receipt, indent=2) + "\n").encode("utf-8"))


def validate_patch(path):
    """Restrict patches to Rust source/tests and one opt-in feature declaration."""
    text = path.read_text(encoding="utf-8")
    paths = re.findall(r"^diff --git a/(\S+) b/(\S+)$", text, re.MULTILINE)
    if not paths or len(paths) != len(re.findall(r"^diff --git ", text, re.MULTILINE)):
        raise RuntimeError(f"Unsupported diff header in {path.name}")
    if path.name == "routing-feature.patch":
        changes = [line for line in text.splitlines()
                   if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))]
        if paths != [("crates/shadowsocks-service/Cargo.toml",) * 2] or changes != [
            "+# Opt-in routing policy and passive metadata extension for embedding clients.",
            '+local-routing-extension = ["local-dns"]',
        ]:
            raise RuntimeError("Only the opt-in feature declaration may change Cargo.toml")
        return
    for old, new in paths:
        if old != new or not re.fullmatch(
            r"(?:crates/[^/]+/)?(?:src|tests)/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+\.rs", new
        ):
            raise RuntimeError(f"Non-source patch path: {old} -> {new}")


def patch_series():
    names = (PATCH_DIR / "series").read_text(encoding="utf-8").splitlines()
    if not names or len(names) != len(set(names)):
        raise RuntimeError("Empty or duplicate patch series")
    if any(not re.fullmatch(r"[a-zA-Z0-9_-]+\.patch", name) for name in names):
        raise RuntimeError("Invalid patch name")
    if set(names) != {path.name for path in PATCH_DIR.glob("*.patch")}:
        raise RuntimeError("Patch series does not account for all patch files")
    for name in names:
        validate_patch(PATCH_DIR / name)
    return [{"file": name, "sha256": digest(PATCH_DIR / name)} for name in names]


def verify(directory, receipt):
    if git(directory, "rev-parse", "HEAD", capture=True) != receipt["commit"]:
        raise RuntimeError("Generated core HEAD changed")
    if git(directory, "write-tree", capture=True) != receipt["patched_tree"]:
        raise RuntimeError("Generated core index changed")
    if digest(directory / "Cargo.lock") != receipt["lock_sha256"]:
        raise RuntimeError("Generated core lockfile changed")
    git(directory, "diff", "--quiet", "--")
    if git(directory, "ls-files", "--others", "--exclude-standard", capture=True):
        raise RuntimeError("Unexpected untracked files in generated core")
    print(f"Verified {receipt['tag']} + patch series: {receipt['patched_tree']}")


def prepare(args):
    selected = read_json(SELECTOR)
    if selected["repository"] != OFFICIAL:
        raise RuntimeError("Only official Shadowsocks upstream is supported")
    replay = read_json(args.selection) if args.selection else None
    if replay and replay["repository"] != OFFICIAL:
        raise RuntimeError("Invalid prepared selection")
    tag = args.tag or (replay or selected)["tag"]
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise RuntimeError("Expected an official stable release tag (vX.Y.Z)")
    commit = None if args.tag else (replay or selected)["commit"]
    patches = patch_series()
    lock = args.lock or (None if args.tag else LOCK)
    if replay and (not args.lock or replay["patches"] != patches
                   or digest(lock) != replay["lock_sha256"]):
        raise RuntimeError("Prepared selection does not match patches or lockfile")
    if DEST.exists():
        if args.tag:
            raise RuntimeError("Candidate validation requires a fresh generated checkout")
        receipt = read_json(DEST / ".git" / "silvroute-build.json")
        if (receipt["tag"] != tag or receipt["commit"] != commit
                or receipt["patches"] != patches
                or receipt["lock_sha256"] != digest(lock)
                or (replay and receipt != replay)):
            raise RuntimeError("Build inputs changed; move or remove the generated checkout first")
        verify(DEST, receipt)
        return receipt

    DEST.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="prepare-", dir=DEST.parent))
    try:
        git(staging, "init", "--quiet")
        git(staging, "config", "core.autocrlf", "false")
        git(staging, "config", "core.eol", "lf")
        git(staging, "remote", "add", "origin", OFFICIAL)
        git(staging, "fetch", "--depth=1", "--no-tags", "origin", "refs/tags/" + tag)
        git(staging, "checkout", "--quiet", "--detach", "FETCH_HEAD")
        actual_commit = git(staging, "rev-parse", "HEAD", capture=True)
        if commit and commit != actual_commit:
            raise RuntimeError("Upstream tag moved or does not match selected commit")
        for patch in patches:
            path = PATCH_DIR / patch["file"]
            git(staging, "apply", "--check", "--index", "--whitespace=nowarn", str(path))
            git(staging, "apply", "--index", "--whitespace=nowarn", str(path))
        # Validate actual staged paths as well, not just textual diff headers.
        for changed in git(staging, "diff", "--cached", "--name-only", capture=True).splitlines():
            if changed != "crates/shadowsocks-service/Cargo.toml" and not re.fullmatch(
                r"(?:crates/[^/]+/)?(?:src|tests)/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+\.rs", changed
            ):
                raise RuntimeError(f"Unexpected staged patch path: {changed}")
        if lock:
            shutil.copyfile(lock, staging / "Cargo.lock")
        else:
            # Preserve the candidate's upstream lock where possible, resolving
            # only dependency changes required by the patched workspace.
            subprocess.run(["cargo", "update", "--workspace"], cwd=staging, check=True)
        git(staging, "add", "--", "Cargo.lock")
        receipt = {
            "repository": OFFICIAL, "tag": tag, "commit": actual_commit,
            "patches": patches,
            "lock_sha256": digest(staging / "Cargo.lock"),
            "patched_tree": git(staging, "write-tree", capture=True),
        }
        if replay and receipt != replay:
            raise RuntimeError("Prepared source differs from validation build inputs")
        verify(staging, receipt)
        write_receipt(staging / ".git" / "silvroute-build.json", receipt)
        os.rename(staging, DEST)
        return receipt
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--tag", help="Test a new stable upstream tag with the same patch series")
    mode.add_argument("--selection", type=Path, help="Replay a validated build receipt")
    parser.add_argument("--lock", type=Path, help="Core lockfile for a replay")
    parser.add_argument("--output", type=Path, help="Export build receipt and lockfile")
    args = parser.parse_args()
    if args.lock and not args.selection:
        parser.error("--lock requires --selection")
    receipt = prepare(args)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        write_receipt(args.output / "UPSTREAM.json", receipt)
        shutil.copyfile(DEST / "Cargo.lock", args.output / "Cargo.lock")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Core preparation failed: {error}") from error
