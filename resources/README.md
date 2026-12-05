# Routing resources

For manual installation, place the upstream [geoip.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat) and [geosite.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat) files in the resources directory beside the executable. Verify upstream SHA-256 checksums before use.

Use **Update rules** to download and verify both databases. Each complete download is staged in a set-* directory, then activated by atomically replacing the current marker. The marker is resource metadata, not application configuration. A failed update does not activate a partial set. To use manually installed files again, stop SR Windows and remove the current marker. Old set-* directories may be deleted while the application is stopped, except the active generation named in current.
