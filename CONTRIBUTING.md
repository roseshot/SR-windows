# Contributing

Use English for repository content and commit messages.

## Code quality

- Prefer small, focused modules and clear names.
- Keep UI state transitions explicit and network I/O off the GUI thread.
- Validate external input before starting services. Never bind an unauthenticated proxy beyond loopback by default.
- Use rustdoc for module contracts and public interfaces. Use inline comments only for non-obvious reasoning, invariants, platform constraints, or safety requirements.
- Do not restate straightforward code in comments.
- Do not include real server credentials or share URLs in tests, logs, examples, or commits.
- Run `python scripts/prepare-core.py` before Cargo commands. Format Silvroute with `cargo fmt --package silvroute`, then run cargo clippy and cargo test before committing. See [patch maintenance](patches/shadowsocks-rust/README.md) for upstream changes. Verify the proxy lifecycle on Windows, Linux and macOS and native desktop integrations on the platforms where they are implemented before releasing.

## Commit messages

Use concise, imperative English summaries, preferably Conventional Commits, such as:

    feat: add local proxy lifecycle
    fix: reject conflicting listener ports
    docs: clarify system proxy setup
