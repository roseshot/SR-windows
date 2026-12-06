# Contributing

Use English for repository content and commit messages.

## Scope

Silvroute is a client-only project. Do not implement or modify servers, add standalone server tests or distribute server binaries or deployment files. Use an unmodified official peer only as a local fixture for client interoperability and performance testing.

## Code quality

- Prefer small, focused modules and clear names.
- Keep UI state transitions explicit and network I/O off the GUI thread.
- Validate external input before starting services. Never bind an unauthenticated proxy beyond loopback by default.
- Use rustdoc for module contracts and public interfaces. Use inline comments only for non-obvious reasoning, invariants, platform constraints, or safety requirements.
- Do not restate straightforward code in comments.
- Do not include real server credentials or share URLs in tests, logs, examples, or commits.
- Use the unmodified, exact official Shadowsocks dependencies in Cargo.toml and Cargo.lock. Do not patch, fork, vendor or override upstream source. All Silvroute policy, DNS, inbound and observation logic belongs in this repository. Format with `cargo fmt --package silvroute`, then run cargo clippy and cargo test. Verify the proxy lifecycle on Windows, Linux and macOS and native desktop integrations on the platforms where they are implemented before releasing.

## Commit messages

Use concise, imperative English summaries, preferably Conventional Commits, such as:

    feat: add local proxy lifecycle
    fix: reject conflicting listener ports
    docs: clarify system proxy setup
