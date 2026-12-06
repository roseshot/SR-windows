# Routing resources

Current Silvroute listeners require only the upstream [geosite.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat) file when GeoSite selectors are enabled. With the opt-in Direct domain GeoIP option, also install [geoip.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat) from the same release; only CN is loaded. IP-only GeoIP remains TUN-only. Verify upstream SHA-256 checksums before manual installation.

Use **Update routing databases** to download and verify GeoSite and, if the option is enabled, GeoIP in one staged generation. Each complete download is staged in a set-* directory, then activated by atomically replacing the current marker. A failed update does not activate a partial set. To use manually installed files again, stop Silvroute and remove the current marker. Old set-* directories may be deleted while the application is stopped, except the active generation named in current.
