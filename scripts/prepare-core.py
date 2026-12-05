#!/usr/bin/env python3
"""Materialize the pinned upstream source and apply the repository-owned patch set."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PATCH_DIR = ROOT / "patches" / "shadowsocks-rust"
DEST = ROOT / ".upstream" / "shadowsocks-rust"
MANIFEST = json.loads((PATCH_DIR / "manifest.json").read_text(encoding="utf-8"))


def git(directory, *args, capture=False):
    result = subprocess.run(
        ["git", "-C", str(directory), *args],
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
    )
    return result.stdout.strip() if capture else None


def verify(directory):
    if git(directory, "rev-parse", "HEAD", capture=True) != MANIFEST["commit"]:
        raise RuntimeError("Upstream tag commit differs from the pinned commit")
    if git(directory, "write-tree", capture=True) != MANIFEST["patched_tree"]:
        raise RuntimeError("Patched index differs from the pinned tree")
    git(directory, "diff", "--quiet", "--")
    if git(directory, "ls-files", "--others", "--exclude-standard", capture=True):
        raise RuntimeError("Unexpected untracked files in the generated core")
    print(f"Verified {MANIFEST['tag']} + patches: {MANIFEST['patched_tree']}")


def main():
    if DEST.exists():
        if not (DEST / ".git").is_dir():
            raise RuntimeError(f"Not a generated Git checkout: {DEST}")
        verify(DEST)
        return

    DEST.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="prepare-", dir=DEST.parent))
    try:
        git(staging, "init", "--quiet")
        git(staging, "config", "core.autocrlf", "false")
        git(staging, "config", "core.eol", "lf")
        git(staging, "remote", "add", "origin", MANIFEST["repository"])
        git(staging, "fetch", "--depth=1", "--no-tags", "origin",
            "refs/tags/" + MANIFEST["tag"])
        git(staging, "checkout", "--quiet", "--detach", "FETCH_HEAD")
        if git(staging, "rev-parse", "HEAD", capture=True) != MANIFEST["commit"]:
            raise RuntimeError("Upstream tag has moved; review the new source before updating")
        for filename in MANIFEST["patches"]:
            path = PATCH_DIR / filename
            git(staging, "apply", "--check", "--index", "--whitespace=nowarn", str(path))
            git(staging, "apply", "--index", "--whitespace=nowarn", str(path))
        verify(staging)
        # Publish only a fully verified checkout. Do not overwrite an existing checkout.
        os.rename(staging, DEST)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Core preparation failed: {error}") from error
