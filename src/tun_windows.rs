//! Windows automatic dual-stack capture on a generation-owned Wintun adapter.
//! Use only active-store IP Helper routes; never replace a physical route.

use crate::tun_ingress::{IPV6_LOCAL, IPV6_PEER, IPV6_PROBES};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    ptr::null,
    time::Duration,
};

use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_PARAMETER, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToNameA,
            CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
            DeleteUnicastIpAddressEntry, GetBestInterface, GetBestRoute2, GetUnicastIpAddressEntry,
            InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
            MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW, if_nametoindex,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{AF_INET, AF_INET6, IpDadStatePreferred, SOCKADDR_INET},
};

const CAPTURE: [Ipv4Addr; 2] = [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(128, 0, 0, 0)];
const PROBES: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(208, 67, 222, 222)];
const DNS_PEER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

fn status(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn sockaddr(address: Ipv4Addr) -> SOCKADDR_INET {
    let mut result = SOCKADDR_INET::default();
    result.Ipv4.sin_family = AF_INET;
    result.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
    result
}

fn sockaddr_v6(address: Ipv6Addr) -> SOCKADDR_INET {
    let mut result = SOCKADDR_INET::default();
    result.Ipv6.sin6_family = AF_INET6;
    result.Ipv6.sin6_addr.u.Byte = address.octets();
    result
}

fn best_ipv6_interface(address: Ipv6Addr, physical: u32) -> io::Result<u32> {
    let destination = sockaddr_v6(address);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: the destination and both outputs are valid for the call.
    status(unsafe {
        GetBestRoute2(
            null(),
            physical,
            null(),
            &destination,
            0,
            &mut row,
            &mut source,
        )
    })?;
    Ok(row.InterfaceIndex)
}

fn check_ipv6_egress(physical: u32) -> io::Result<()> {
    for address in IPV6_PROBES {
        if best_ipv6_interface(address, physical)? != physical {
            return Err(io::Error::other(
                "Physical IPv6 egress route is unavailable",
            ));
        }
    }
    Ok(())
}

fn best_interface(address: Ipv4Addr) -> io::Result<u32> {
    let mut index = 0;
    // SAFETY: index is a writable DWORD and the IPv4 bytes are in network order.
    status(unsafe { GetBestInterface(u32::from_ne_bytes(address.octets()), &mut index) })?;
    Ok(index)
}

pub(crate) fn discover_egress() -> io::Result<String> {
    let index = best_interface(PROBES[0])?;
    if index == 0 || best_interface(PROBES[1])? != index {
        return Err(io::Error::other(
            "No unambiguous IPv4 egress; configure an explicit interface",
        ));
    }
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: both output buffers are writable and sized for the native APIs.
    status(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })?;
    let mut name = [0u8; 257];
    status(unsafe { ConvertInterfaceLuidToNameA(&luid, name.as_mut_ptr(), name.len()) })?;
    let name = std::ffi::CStr::from_bytes_until_nul(&name)
        .map_err(io::Error::other)?
        .to_str()
        .map_err(io::Error::other)?
        .to_owned();
    let c_name = std::ffi::CString::new(name.as_str()).map_err(io::Error::other)?;
    // SAFETY: the name is a live NUL-terminated string. Verify the exact
    // interface name accepted by the official outbound socket binding.
    if unsafe { if_nametoindex(c_name.as_ptr().cast()) } != index {
        return Err(io::Error::other(
            "Unable to resolve physical interface name",
        ));
    }
    check_egress(index)?;
    Ok(name)
}

pub(crate) fn check_egress(physical: u32) -> io::Result<()> {
    for address in PROBES {
        let destination = sockaddr(address);
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        // SAFETY: input sockaddr and both output objects are valid for the call.
        // A nonzero interface index constrains this lookup to the bound egress.
        status(unsafe {
            GetBestRoute2(
                null(),
                physical,
                null(),
                &destination,
                0,
                &mut row,
                &mut source,
            )
        })?;
        if row.InterfaceIndex != physical {
            return Err(io::Error::other(
                "Physical IPv4 egress route is unavailable",
            ));
        }
    }
    Ok(())
}

pub(crate) fn configure_device(config: &mut tun::Configuration) -> io::Result<()> {
    // The upstream device opens by name before trying creation. A fresh random
    // alias and GUID avoid reconfiguring a manually created or stale adapter.
    let guid: u128 = rand::random();
    let name = format!("Silvroute-{guid:032x}");
    let alias: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: alias is NUL-terminated and the LUID output is writable.
    let code = unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) };
    if code == NO_ERROR {
        return Err(io::Error::other("Automatic Wintun adapter already exists"));
    }
    if code != ERROR_INVALID_PARAMETER {
        return status(code);
    }
    config.tun_name(name).metric(1);
    config.platform_config(|platform| {
        platform.device_guid(guid);
        platform.dns_servers(&[DNS_PEER.into()]);
    });
    Ok(())
}

fn capture_row(luid: u64, address: Ipv4Addr) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: row is a writable MIB structure.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.DestinationPrefix.Prefix = sockaddr(address);
    row.DestinationPrefix.PrefixLength = 1;
    row.NextHop = sockaddr(Ipv4Addr::UNSPECIFIED);
    row.Metric = 0;
    row.Protocol = 3; // MIB_IPPROTO_NETMGMT
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row
}

fn capture_row_v6(luid: u64, address: Ipv6Addr) -> MIB_IPFORWARD_ROW2 {
    let mut row = capture_row(luid, Ipv4Addr::UNSPECIFIED);
    row.DestinationPrefix.Prefix = sockaddr_v6(address);
    row.NextHop = sockaddr_v6(Ipv6Addr::UNSPECIFIED);
    row
}

fn address_row(luid: u64) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: row is a writable native structure.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.Address = sockaddr_v6(IPV6_LOCAL);
    row.OnLinkPrefixLength = 64;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row
}

fn add(row: &MIB_IPFORWARD_ROW2) -> io::Result<()> {
    // SAFETY: row contains an initialized IPv4 route and interface LUID.
    status(unsafe { CreateIpForwardEntry2(row) })
}

fn delete(row: &MIB_IPFORWARD_ROW2) {
    // SAFETY: row is the exact entry successfully added by this lease.
    // The adapter may already have disappeared; its active routes then vanish.
    let _ = unsafe { DeleteIpForwardEntry2(row) };
}

pub(crate) struct Lease {
    rows: Vec<MIB_IPFORWARD_ROW2>,
    remove: fn(&MIB_IPFORWARD_ROW2),
    ipv6_address: Option<MIB_UNICASTIPADDRESS_ROW>,
}

impl Lease {
    fn install(
        luid: u64,
        mut insert: impl FnMut(&MIB_IPFORWARD_ROW2) -> io::Result<()>,
        remove: fn(&MIB_IPFORWARD_ROW2),
    ) -> io::Result<Self> {
        let mut lease = Self {
            rows: Vec::with_capacity(CAPTURE.len()),
            remove,
            ipv6_address: None,
        };
        for address in CAPTURE {
            let row = capture_row(luid, address);
            insert(&row)?;
            // Only delete rows successfully created by this lease. If the
            // second insertion fails, Drop rolls back the first one.
            lease.rows.push(row);
        }
        Ok(lease)
    }

    fn install_ipv6(&mut self, luid: u64) -> io::Result<()> {
        let row = address_row(luid);
        // SAFETY: row identifies the newly owned adapter and IPv6 address.
        status(unsafe { CreateUnicastIpAddressEntry(&row) })?;
        self.ipv6_address = Some(row);
        let mut current = row;
        for _ in 0..40 {
            // SAFETY: current is initialized and writable.
            status(unsafe { GetUnicastIpAddressEntry(&mut current) })?;
            if current.DadState == IpDadStatePreferred {
                for address in [
                    Ipv6Addr::UNSPECIFIED,
                    Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
                ] {
                    let route = capture_row_v6(luid, address);
                    add(&route)?;
                    self.rows.push(route);
                }
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(io::Error::other("IPv6 TUN address did not become preferred"))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        for row in self.rows.iter().rev() {
            (self.remove)(row);
        }
        if let Some(row) = &self.ipv6_address {
            // SAFETY: only an address successfully added by this lease is removed.
            let _ = unsafe { DeleteUnicastIpAddressEntry(row) };
        }
    }
}

pub(crate) fn acquire(luid: u64, index: u32, physical: u32, ipv6: bool) -> io::Result<Lease> {
    if index == physical {
        return Err(io::Error::other("Outbound interface resolves to TUN"));
    }
    check_egress(physical)?;
    if ipv6 {
        check_ipv6_egress(physical)?;
    }
    let mut lease = Lease::install(luid, add, delete)?;
    if ipv6 {
        lease.install_ipv6(luid)?;
        for address in IPV6_PROBES.into_iter().chain([IPV6_PEER]) {
            if best_ipv6_interface(address, 0)? != index {
                return Err(io::Error::other(
                    "Automatic IPv6 capture route is not active",
                ));
            }
        }
        check_ipv6_egress(physical)?;
    }
    for address in PROBES.into_iter().chain([DNS_PEER]) {
        if best_interface(address)? != index {
            return Err(io::Error::other(
                "Automatic IPv4 capture route is not active",
            ));
        }
    }
    check_egress(physical)?;
    Ok(lease)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn prefix(row: &MIB_IPFORWARD_ROW2) -> Ipv4Addr {
        // SAFETY: capture_row initializes the IPv4 member.
        let bytes = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
        Ipv4Addr::from(bytes.to_ne_bytes())
    }

    #[test]
    fn capture_routes_are_on_link_and_owned_by_one_luid() {
        for address in CAPTURE {
            let row = capture_row(42, address);
            assert_eq!(prefix(&row), address);
            assert_eq!(row.DestinationPrefix.PrefixLength, 1);
            // SAFETY: the row has initialized IPv4 and LUID members.
            unsafe {
                assert_eq!(row.InterfaceLuid.Value, 42);
                assert_eq!(row.NextHop.si_family, AF_INET);
                assert_eq!(row.NextHop.Ipv4.sin_addr.S_un.S_addr, 0);
            }
        }
    }

    #[test]
    fn ipv6_address_and_routes_are_owned_by_the_adapter() {
        let address = address_row(42);
        let prefix = Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0);
        let route = capture_row_v6(42, prefix);
        assert_eq!(address.OnLinkPrefixLength, 64);
        assert_eq!(route.DestinationPrefix.PrefixLength, 1);
        // SAFETY: address_row and capture_row_v6 initialize the IPv6 unions.
        unsafe {
            assert_eq!(address.InterfaceLuid.Value, 42);
            assert_eq!(address.Address.Ipv6.sin6_addr.u.Byte, IPV6_LOCAL.octets());
            assert_eq!(route.InterfaceLuid.Value, 42);
            assert_eq!(route.NextHop.si_family, AF_INET6);
            assert_eq!(
                route.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte,
                prefix.octets()
            );
        }
    }

    #[test]
    fn lease_rolls_back_only_successfully_added_rows_in_reverse_order() {
        static REMOVED: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());
        fn remove(row: &MIB_IPFORWARD_ROW2) {
            REMOVED.lock().unwrap().push(prefix(row));
        }
        let failed = Lease::install(
            42,
            |row| {
                if prefix(row) == CAPTURE[1] {
                    Err(io::Error::other("fixture conflict"))
                } else {
                    Ok(())
                }
            },
            remove,
        );
        assert!(failed.is_err());
        assert_eq!(*REMOVED.lock().unwrap(), vec![CAPTURE[0]]);
        REMOVED.lock().unwrap().clear();
        let lease = Lease::install(42, |_| Ok(()), remove).unwrap();
        drop(lease);
        assert_eq!(*REMOVED.lock().unwrap(), vec![CAPTURE[1], CAPTURE[0]]);
    }

    #[test]
    #[ignore = "requires an elevated disposable Windows VM and official signed Wintun"]
    fn privileged_windows_capture_lease() {
        use tun::{AbstractDevice, AbstractDeviceExt};

        assert_eq!(
            std::env::var("SILVROUTE_DISPOSABLE_WINDOWS_VM").as_deref(),
            Ok("1"),
            "refusing to alter routes outside an explicitly designated test VM"
        );
        let driver = std::path::PathBuf::from(std::env::var_os("SILVROUTE_WINTUN_DLL").unwrap());
        assert!(driver.is_absolute() && driver.is_file());
        let physical = best_interface(PROBES[0]).unwrap();
        check_egress(physical).unwrap();
        let ipv6 = std::env::var("SILVROUTE_TEST_IPV6").as_deref() == Ok("1");
        if ipv6 {
            check_ipv6_egress(physical).unwrap();
        }
        for _ in 0..2 {
            let mut config = tun::Configuration::default();
            config
                .address(std::net::IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)))
                .netmask(std::net::IpAddr::V4(Ipv4Addr::new(255, 255, 255, 252)))
                .layer(tun::Layer::L3)
                .up();
            configure_device(&mut config).unwrap();
            config.platform_config(|platform| platform.wintun_file(driver.as_os_str()));
            let device = tun::create(&config).unwrap();
            let index = u32::try_from(device.tun_index().unwrap()).unwrap();
            let lease = acquire(device.tun_luid(), index, physical, ipv6).unwrap();
            if ipv6 {
                for address in IPV6_PROBES {
                    assert_eq!(best_ipv6_interface(address, 0).unwrap(), index);
                }
            }
            for address in PROBES.into_iter().chain([DNS_PEER]) {
                assert_eq!(best_interface(address).unwrap(), index);
            }
            drop(lease);
            drop(device);
            assert_eq!(best_interface(PROBES[0]).unwrap(), physical);
            if ipv6 {
                for address in IPV6_PROBES {
                    assert_eq!(best_ipv6_interface(address, 0).unwrap(), physical);
                }
            }
        }
    }
}
