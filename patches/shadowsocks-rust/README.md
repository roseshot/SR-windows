# Shadowsocks upstream patch series

The source patches are independent of the upstream release selector. The ordered
`series` file lists patches by concern. Do not add version-specific filenames,
lockfile diffs, a permanent expected result tree, or a separate fork dependency.
The series is limited to additive routing extension modules, narrow opt-in hooks, embedding interfaces and regression tests. Silvroute owns its HTTP/SOCKS inbound implementation outside the patch series. The opt-in embedding constructor binds application listeners with the initialized per-listener routing context and exports the existing routed TCP tunnel operation. Do not modify upstream transport, crypto, service launchers, ACL storage or existing public API signatures. Independent bug fixes belong upstream, not in this patch series. Do not patch dependency versions, Cargo.lock, Dockerfile, documentation, systemd units or unrelated TUN features. The sole manifest exception is the two-line opt-in local-routing-extension feature declaration, required to compile and isolate the routing hooks. The preparation script checks this scope before applying patches.

## Build the selected version

Run `python scripts/prepare-core.py` from the repository root before Cargo commands.
The selected official tag and commit are in `upstream/shadowsocks-rust.json`.
The selected core Cargo.lock is in `upstream/shadowsocks-rust.Cargo.lock`, separate
from the patches. The current selection uses the official upstream lockfile without dependency-version overrides. The application has its own Cargo.lock. Each build verifies the
official tag, checks and applies every patch in order, and records the resulting
tree, patch SHA-256 values, upstream commit and core lock hash in a generated receipt.
The tree is a build result, not a fixed source requirement. A conflicting patch or
dirty/stale generated checkout fails closed.

## Validate a new release without editing the patches

From a fresh checkout with stable Rust installed:

```sh
python scripts/prepare-core.py --tag vX.Y.Z --output core-input
```

Replace vX.Y.Z with the actual stable upstream tag. Candidate preparation uses
the upstream lockfile and resolves required workspace dependency changes, rather
than reapplying an old lockfile diff. Platform Validation accepts an upstream_tag
input and checks the latest official stable release weekly. It distributes the
same candidate receipt and lockfile to Windows client, core compatibility and
Linux x64/ARM64 service validation. No release or automatic promotion occurs.

After all candidate checks pass, update only the tag and commit in the selector
using the receipt and copy the validated core-input/Cargo.lock to
upstream/shadowsocks-rust.Cargo.lock. Regenerate/review the application Cargo.lock
against the selected source. Commit these selection changes together; the
unchanged patch series is reused. The normal validation workflow tests the new
selection again. If a patch conflicts or an upstream fix supersedes it, review
that specific patch and update or remove it deliberately; never silently skip it.

For patch development, work in a fresh upstream checkout, keep changes grouped
by concern, and regenerate only the relevant patch with git diff --binary
--full-index. Exclude Cargo.lock from source patches. Update the series if files
are added or removed. The generated .upstream/ checkout must not be committed.
Move or remove it explicitly after saving local changes when inputs change.

The tagged Silvroute release requires the full selected-version validation workflow to pass before packaging. It then verifies and compares independently generated
build receipts from every platform before creating one draft with client,
patched service binaries, corresponding source, licenses and checksums. Linux packages contain the official, unmodified systemd unit templates.
The upstream package version and wire protocol are not rewritten by patches.
The core retains upstream MIT licensing; Silvroute is AGPL-3.0-only.
