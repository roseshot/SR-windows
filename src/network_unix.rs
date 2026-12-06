//! Unix operational interface snapshot. Exclude the owned TUN by index.
//! Do not hash volatile address lifetimes or kernel route counters.
use super::unordered_hash;
use std::{
    collections::hash_map::DefaultHasher,
    ffi::CStr,
    hash::{Hash, Hasher},
    ptr::null_mut,
};

struct Interfaces(*mut libc::ifaddrs);

impl Drop for Interfaces {
    fn drop(&mut self) {
        // SAFETY: this is the list returned by a successful getifaddrs call.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

pub(crate) fn snapshot_excluding(excluded: Option<u64>) -> Option<u64> {
    let mut head = null_mut();
    // SAFETY: head is a writable pointer; ownership transfers on success.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    let interfaces = Interfaces(head);
    let mut next = interfaces.0;
    let mut entries = Vec::new();
    // SAFETY: all list entries and address/name buffers remain live until
    // Interfaces drops. Check address family before reading a sockaddr.
    unsafe {
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            if entry.ifa_flags & libc::IFF_UP as u32 == 0
                || entry.ifa_flags & libc::IFF_RUNNING as u32 == 0
                || entry.ifa_flags & libc::IFF_LOOPBACK as u32 != 0
                || entry.ifa_addr.is_null()
                || entry.ifa_name.is_null()
            {
                continue;
            }
            let index = libc::if_nametoindex(entry.ifa_name);
            if index == 0 || excluded == Some(u64::from(index)) {
                continue;
            }
            let mut hash = DefaultHasher::new();
            index.hash(&mut hash);
            CStr::from_ptr(entry.ifa_name).to_bytes().hash(&mut hash);
            match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => {
                    libc::AF_INET.hash(&mut hash);
                    (*entry.ifa_addr.cast::<libc::sockaddr_in>())
                        .sin_addr
                        .s_addr
                        .hash(&mut hash);
                    if !entry.ifa_netmask.is_null()
                        && i32::from((*entry.ifa_netmask).sa_family) == libc::AF_INET
                    {
                        (*entry.ifa_netmask.cast::<libc::sockaddr_in>())
                            .sin_addr
                            .s_addr
                            .hash(&mut hash);
                    }
                }
                libc::AF_INET6 => {
                    libc::AF_INET6.hash(&mut hash);
                    (*entry.ifa_addr.cast::<libc::sockaddr_in6>())
                        .sin6_addr
                        .s6_addr
                        .hash(&mut hash);
                    if !entry.ifa_netmask.is_null()
                        && i32::from((*entry.ifa_netmask).sa_family) == libc::AF_INET6
                    {
                        (*entry.ifa_netmask.cast::<libc::sockaddr_in6>())
                            .sin6_addr
                            .s6_addr
                            .hash(&mut hash);
                    }
                }
                _ => continue,
            }
            entries.push(hash.finish());
        }
    }
    if entries.is_empty() {
        return None;
    }
    #[cfg(target_os = "linux")]
    entries.extend(default_routes(excluded));
    Some(unordered_hash(entries))
}

#[cfg(target_os = "linux")]
fn default_routes(excluded: Option<u64>) -> Vec<u64> {
    let mut entries = Vec::new();
    for (path, ipv6) in [("/proc/net/route", false), ("/proc/net/ipv6_route", true)] {
        let Ok(contents) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in contents.lines() {
            if let Some((name, value)) = route_identity(line, ipv6) {
                let Ok(name_c) = std::ffi::CString::new(name) else {
                    continue;
                };
                // SAFETY: name_c is a valid NUL-terminated interface name.
                let index = unsafe { libc::if_nametoindex(name_c.as_ptr()) };
                if index != 0 && excluded != Some(u64::from(index)) && name != "lo" {
                    entries.push(value);
                }
            }
        }
    }
    entries
}

#[cfg(target_os = "linux")]
fn route_identity(line: &str, ipv6: bool) -> Option<(&str, u64)> {
    let fields: Vec<_> = line.split_whitespace().collect();
    let mut hash = DefaultHasher::new();
    ipv6.hash(&mut hash);
    let name = if ipv6 {
        if fields.len() != 10
            || fields[0] != "00000000000000000000000000000000"
            || fields[1] != "00"
        {
            return None;
        }
        // Destination/source prefix, gateway, metric, flags, interface.
        fields[..6].hash(&mut hash);
        fields[8..].hash(&mut hash);
        fields[9]
    } else {
        if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
            return None;
        }
        fields[..4].hash(&mut hash);
        fields[6..8].hash(&mut hash);
        fields[0]
    };
    Some((name, hash.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_local_only_and_can_exclude_an_interface() {
        let _ = snapshot_excluding(None);
        let _ = snapshot_excluding(Some(u64::MAX));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_route_identity_ignores_counters_and_capture_prefixes() {
        let a = "eth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0";
        let b = "eth0 00000000 0102A8C0 0003 4 9 100 00000000 0 0 0";
        assert_eq!(route_identity(a, false), route_identity(b, false));
        assert_ne!(
            route_identity(a, false),
            route_identity(&a.replace("0102A8C0", "0202A8C0"), false)
        );
        assert!(
            route_identity(&a.replace("00000000 0 0 0", "00000080 0 0 0"), false).is_none()
        );
        let a = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000000 00000000 00000003 eth0";
        let b = a.replace("00000400 00000000 00000000", "00000400 00000001 00000002");
        assert_eq!(route_identity(a, true), route_identity(&b, true));
        assert_ne!(
            route_identity(a, true),
            route_identity(&a.replace("00000400", "00000800"), true)
        );
    }
}
