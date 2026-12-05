# SR Windows

A native Windows client for [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust), built with [Iced](https://github.com/iced-rs/iced).

## Features

- In-process Shadowsocks local service; no external sslocal process.
- Iced with the tiny-skia software renderer; no WebView2, .NET, or Electron.
- Standard Shadowsocks AEAD and AEAD-2022 encryption methods.
- Manual server configuration and SIP002 share URL import (no external plugins).
- Loopback SOCKS5 (TCP/UDP) and HTTP (TCP) listeners.
- Windows system tray with show and quit actions.
- Explicit start, stop, and shutdown states.
- Multiple named proxies with stable IDs, editing, selection, duplication, removal, ordering, and batch SIP002 import.
- Portable YAML proxy list with version 1 migration and opt-in automatic saving.
- Credentials and share URLs are excluded from application debug output.

## Build

Requires Windows 10/11, the Rust MSVC toolchain (Rust 1.100 or later), and Visual Studio Build Tools with the Desktop development with C++ workload.

    cargo build --release --target x86_64-pc-windows-msvc

The executable is produced at:

    target/x86_64-pc-windows-msvc/release/sr-windows.exe

The MSVC C runtime is configured for static linking. Tokio and the GUI renderer are linked into the application; they do not require a separately installed runtime. Verify native DLL dependencies with dumpbin /DEPENDENTS and test the release on a clean Windows VM before distribution.

CI and release builds explicitly update and select the latest stable Rust toolchain. The manifest records the current minimum supported compiler version.

The [Windows Validation workflow](.github/workflows/windows-validation.yml) checks formatting, runs Clippy and tests, and verifies standalone executable linking in the debug profile. All Cargo compilation steps target x86_64-pc-windows-msvc to reuse debug dependencies within the same job. Optimized release compilation is reserved for version tags. No GitHub Actions artifacts are uploaded. Cargo.lock must be generated and committed before a versioned release.

## Releases

Version tags matching `v*` trigger the [Windows Release Packaging workflow](.github/workflows/windows-release-packaging.yml). It builds and tests the tagged source with the committed lockfile, then creates a draft GitHub Release with the executable and SHA-256 checksum directly attached. No GitHub Actions artifacts are used. Review the binary, verify the corresponding source and third-party license notices, and complete the required license materials before publishing the draft.

Published downloads will be available under [Releases](https://github.com/roseshot/SR-windows/releases).

## Usage

1. Enter a name, server address, password/key and encryption method, then select **Add**, or import whitespace-separated ss:// URLs.
2. Select a proxy, choose distinct local ports, and select **Start proxy**. Use **Apply edits** to commit editor changes. Switching while running stops and restarts the local service, interrupting existing connections.
3. Configure an application to use SOCKS5 at 127.0.0.1:1080 or HTTP at 127.0.0.1:1081, using your selected ports if different.
4. For the Windows system proxy, open the Windows proxy settings from the client and manually enable the HTTP proxy at the selected loopback address and port. Restore or disable that setting before stopping the client.
5. Close the window to hide it to the tray, or use **Quit** to stop the service and exit. If the tray cannot be created, closing the window quits.

Local readiness does not prove that the remote server is reachable or that its credentials are correct. Test with a trusted server, for example:

    curl.exe --proxy socks5h://127.0.0.1:1080 https://example.com
    curl.exe --proxy http://127.0.0.1:1081 https://example.com

## Proxy list and configuration

Select **Save configuration** to write config.yaml beside the executable and enable auto-save for committed list changes. Existing configuration is loaded at startup. **Delete saved configuration** removes the file and disables auto-save without clearing the in-memory list. Port edits are saved explicitly or on start. Unapplied editor changes are discarded when changing selection.

```yaml
version: 2
proxy:
  selected: 1
  socks_port: 1080
  http_port: 1081
proxies:
  - id: 1
    name: Example
    address: "example.org:8388"
    password: "your-password"
    method: aes-256-gcm
```

IDs are unique within the list; selection does not depend on order. All proxies share the local ports. Version 1 YAML migrates in memory on load and is written as version 2 on the next save. Unsupported versions, invalid selections, duplicate IDs and invalid configurations are rejected.

Passwords and server information are stored in plain text. Keep config.yaml private. Saves use atomic replacement; the executable directory must be writable. Older DPAPI files and registry values are not automatically imported or deleted.


## GeoIP and GeoSite routing

SR Windows can use the protobuf databases from [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) without another proxy core. Download [geoip.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat) and [geosite.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat) beside the executable. Verify the corresponding upstream SHA-256 files before using the data. Rule databases are not bundled or downloaded automatically.

Create an optional routing.yaml beside the executable:

```yaml
enabled: true
default: proxy
direct:
  - geoip:private
  - geoip:cn
  - geosite:cn
proxy: []
```

Only referenced databases are read. Categories are case-insensitive and GeoSite supports positive attribute selectors such as geosite:steam@cn. Domain rules support substring, suffix, exact matching and compatible regular expressions; IP rules support IPv4 and IPv6 CIDR. Missing or invalid data prevents startup when routing is enabled. With no policy or with enabled set to false, the existing proxy-all behavior is unchanged. Restart the local service to reload data or policy.

Routing uses the native shadowsocks ACL, not V2Ray's ordered router. Explicit proxy domains take precedence over direct domains; direct IP rules take precedence over proxy IP rules. Unmatched domains may be resolved locally for CIDR matching according to the upstream ACL strategy. Use disjoint categories where possible. Reject rules, inverse IP categories, negative attribute selectors, incompatible regexes and V2Ray's full routing configuration are not supported. This is split routing for the local proxy listeners, not system-wide routing or DNS leak prevention.

## Architecture

- src/app.rs: Iced message-driven UI and lifecycle state.
- src/config.rs: validation and translation into upstream service configuration.
- src/service.rs: dedicated Tokio runtime, cancellation, and lifecycle events.
- src/tray.rs: native Windows tray integration.
- src/proxy.rs: proxy identity, selection, ordering, and batch import.
- src/storage.rs: executable-relative YAML list persistence, validation, and migration.
- src/routing.rs: protobuf geodata decoding and native ACL compilation.

The UI owns the active worker and allows edits only while it is stopped. A dedicated runtime isolates networking from the GUI, and shutdown disposes of the runtime before another worker can start. Local listeners are loopback-only by design.

## Dependency maintenance

Dependabot checks Cargo and GitHub Actions dependencies every Tuesday at 05:00 UTC, grouping routine updates by ecosystem. All Dependabot updates are eligible for automatic squash merging once the required Validate Windows x64 check passes and the branch is up to date. See the [dependency maintenance policy](.github/dependency-policy.md) for repository settings and rulesets.

## Development

    cargo fmt --all
    cargo clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings
    cargo test --target x86_64-pc-windows-msvc --all-targets
    cargo build --target x86_64-pc-windows-msvc

Use English for source code, comments, documentation, and commit messages. Comments should explain invariants, ownership, safety constraints, and non-obvious decisions rather than restating the code. Never log passwords, keys, or share URLs.

## Scope

This is the initial client implementation. It does not yet automatically modify system proxy settings, manage subscriptions, measure proxy latency, export share URLs, provide traffic statistics, start on login, or support TUN. Those features require additional Windows integration and testing. System proxy settings are deliberately manual until safe restoration and crash recovery are implemented.

## License

SR Windows is licensed under the GNU Affero General Public License v3.0 only (AGPL-3.0-only). See [LICENSE](LICENSE). Upstream projects retain their respective licenses; their copyright and license notices must be preserved when distributing binaries.
