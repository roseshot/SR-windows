//! Local-only Windows adapter fingerprint. No DNS queries or network probes.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::mem::size_of;
use std::ptr::null_mut;
use std::time::Duration;

use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
            GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    },
};

const MAX_BUFFER: usize = 256 * 1024;
const SOFTWARE_LOOPBACK: u32 = 24;

// Only hash initialized address fields. Ignore padding, port and flow info.
fn address_hash(address: &SOCKET_ADDRESS) -> Option<u64> {
    let ptr = address.lpSockaddr;
    let length = usize::try_from(address.iSockaddrLength).ok()?;
    if ptr.is_null() || length < size_of::<u16>() {
        return None;
    }
    let mut hash = DefaultHasher::new();
    // SAFETY: Windows provides live, aligned sockaddr objects inside the adapter
    // buffer. Check the family and length before reading the corresponding type.
    unsafe {
        match (*ptr).sa_family {
            AF_INET if length >= size_of::<SOCKADDR_IN>() => {
                AF_INET.hash(&mut hash);
                (*ptr.cast::<SOCKADDR_IN>())
                    .sin_addr
                    .S_un
                    .S_addr
                    .hash(&mut hash);
            }
            AF_INET6 if length >= size_of::<SOCKADDR_IN6>() => {
                AF_INET6.hash(&mut hash);
                (*ptr.cast::<SOCKADDR_IN6>())
                    .sin6_addr
                    .u
                    .Byte
                    .hash(&mut hash);
            }
            _ => return None,
        }
    }
    Some(hash.finish())
}

fn unordered_hash(mut items: Vec<u64>) -> u64 {
    items.sort_unstable();
    let mut hash = DefaultHasher::new();
    items.hash(&mut hash);
    hash.finish()
}

/// Best-effort fingerprint of operational non-loopback adapters, their network
/// IDs, metrics, addresses, gateways and DNS server lists. None means unknown.
/// Fingerprints are transient process data, never persisted or transmitted.
pub fn snapshot() -> Option<u64> {
    snapshot_excluding(None)
}

pub(crate) fn snapshot_excluding(excluded_luid: Option<u64>) -> Option<u64> {
    let mut size = 15 * 1024;
    for _ in 0..3 {
        if size as usize > MAX_BUFFER {
            return None;
        }
        // u64 storage provides the alignment required by the Windows structures.
        let mut buffer = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        let ptr = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: buffer is writable and sized to the advertised byte capacity.
        let result = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_INCLUDE_GATEWAYS
                    | GAA_FLAG_SKIP_ANYCAST
                    | GAA_FLAG_SKIP_MULTICAST
                    | GAA_FLAG_SKIP_FRIENDLY_NAME,
                null_mut(),
                ptr,
                &mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if result != NO_ERROR {
            return None;
        }
        let mut adapters = Vec::new();
        let mut next = ptr;
        // SAFETY: on success Windows returns linked structures backed by buffer.
        // Keep buffer alive until traversal completes; retain only hashes.
        unsafe {
            while let Some(adapter) = next.as_ref() {
                next = adapter.Next;
                if adapter.OperStatus != IfOperStatusUp
                    || adapter.IfType == SOFTWARE_LOOPBACK
                    || excluded_luid == Some(adapter.Luid.Value)
                {
                    continue;
                }
                let mut hash = DefaultHasher::new();
                adapter.Luid.Value.hash(&mut hash);
                adapter.NetworkGuid.data1.hash(&mut hash);
                adapter.NetworkGuid.data2.hash(&mut hash);
                adapter.NetworkGuid.data3.hash(&mut hash);
                adapter.NetworkGuid.data4.hash(&mut hash);
                adapter.Ipv4Metric.hash(&mut hash);
                adapter.Ipv6Metric.hash(&mut hash);
                let mut addresses = Vec::new();
                let mut unicast = adapter.FirstUnicastAddress;
                while let Some(entry) = unicast.as_ref() {
                    if let Some(value) = address_hash(&entry.Address) {
                        addresses.push(value);
                    }
                    unicast = entry.Next;
                }
                unordered_hash(addresses).hash(&mut hash);
                let mut gateways = Vec::new();
                let mut gateway = adapter.FirstGatewayAddress;
                while let Some(entry) = gateway.as_ref() {
                    if let Some(value) = address_hash(&entry.Address) {
                        gateways.push(value);
                    }
                    gateway = entry.Next;
                }
                unordered_hash(gateways).hash(&mut hash);
                let mut dns = adapter.FirstDnsServerAddress;
                while let Some(entry) = dns.as_ref() {
                    // DNS list order is meaningful.
                    address_hash(&entry.Address).hash(&mut hash);
                    dns = entry.Next;
                }
                adapters.push(hash.finish());
            }
        }
        return (!adapters.is_empty()).then(|| unordered_hash(adapters));
    }
    None
}

pub async fn changed_excluding(previous: Option<u64>, excluded_luid: Option<u64>) -> Option<u64> {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let current = snapshot_excluding(excluded_luid);
        if current != previous {
            return current;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumeration_order_does_not_invalidate_fingerprint() {
        assert_eq!(unordered_hash(vec![3, 1, 2]), unordered_hash(vec![1, 2, 3]));
        assert_ne!(unordered_hash(vec![1, 2]), unordered_hash(vec![1, 3]));
    }

    #[test]
    fn adapter_snapshot_can_be_queried_without_network_io() {
        // Offline and restricted environments may legitimately return None.
        let _ = snapshot();
    }
}
