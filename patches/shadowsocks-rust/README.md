# Shadowsocks upstream patch maintenance

The official source is pinned by tag and commit in manifest.json. The patch set is a
complete textual diff from that tag to the previously validated core snapshot; it
retains transport fixes, ACL reload, service changes and the opt-in routing extension.
It is not a separate Git fork dependency.

Run `python scripts/prepare-core.py` from the repository root before Cargo commands.
The script fetches only the official tag, verifies HEAD, applies every patch to the
index, and verifies the complete resulting Git tree. A moved tag, rejected patch,
modified checkout or unexpected tree fails the build. The generated .upstream/
directory is ignored and must not be committed.

For an intentional patch change, edit the generated checkout, stage the desired
changes, then regenerate the combined patch from the pinned upstream HEAD:

```sh
git -C .upstream/shadowsocks-rust add -- <changed-files>
git -C .upstream/shadowsocks-rust diff --cached --binary --full-index > patches/shadowsocks-rust/v1.25.0.patch
git -C .upstream/shadowsocks-rust write-tree
```

Update manifest.json patched_tree to the resulting tree hash. Save patch files with
UTF-8 and LF line endings (on Windows use Git Bash or another byte-preserving shell
for redirection). On upstream upgrades, create a fresh checkout of the new tag,
review/reapply the changes, and update the tag, commit, patch filenames, expected
tree and Cargo version requirements together. Recreate the generated checkout after
saving changes when switching versions. Never silently discard local changes.

Run the Windows validation and core compatibility jobs before tagging a release.
The patch does not change the core version; standalone service packages are built
from the same verified source tree as the client. The core retains its upstream MIT
license. SR Windows remains AGPL-3.0-only; preserve upstream and third-party notices.
