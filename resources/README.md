# Routing resources

Current SR Windows listeners require only the upstream [geosite.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat) file when GeoSite selectors are enabled. GeoIP is reserved for TUN and is not downloaded or loaded by the current listeners. Verify upstream SHA-256 checksums before manual installation.

Use **Update GeoSite** to download and verify the database. Each complete download is staged in a set-* directory, then activated by atomically replacing the current marker. Existing sets containing both databases remain compatible. A failed update does not activate a partial set. To use manually installed files again, stop SR Windows and remove the current marker. Old set-* directories may be deleted while the application is stopped, except the active generation named in current.
