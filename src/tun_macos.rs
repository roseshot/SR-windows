//! macOS dual-stack capture using a fresh utun and a temporary Dynamic Store session.
//! Do not replace physical routes or persist System Configuration preferences.

use crate::tun_ingress::{AddressPlan, IPV6_PROBES};
use std::{
    ffi::{CString, c_char, c_void},
    io,
    process::Command,
    ptr::null,
    time::Duration,
};

const CAPTURE: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const PROBES: [&str; 2] = ["1.1.1.1", "208.67.222.222"];

type CfRef = *const c_void;
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(allocator: CfRef, value: *const c_char, encoding: u32) -> CfRef;
    fn CFDataCreate(allocator: CfRef, bytes: *const u8, length: isize) -> CfRef;
    fn CFPropertyListCreateWithData(
        allocator: CfRef,
        data: CfRef,
        options: usize,
        format: *mut isize,
        error: *mut CfRef,
    ) -> CfRef;
    fn CFRelease(value: CfRef);
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: CfRef,
        name: CfRef,
        callback: Option<unsafe extern "C" fn(CfRef, CfRef, *mut c_void)>,
        context: *mut c_void,
    ) -> CfRef;
    fn SCDynamicStoreAddTemporaryValue(store: CfRef, key: CfRef, value: CfRef) -> u8;
}

struct Owned(CfRef);

impl Owned {
    fn new(value: CfRef) -> io::Result<Self> {
        if value.is_null() {
            Err(io::Error::other("System Configuration allocation failed"))
        } else {
            Ok(Self(value))
        }
    }

    fn string(value: &str) -> io::Result<Self> {
        let value = CString::new(value).map_err(io::Error::other)?;
        // SAFETY: the CString is live and NUL-terminated, UTF-8 encoding.
        Self::new(unsafe { CFStringCreateWithCString(null(), value.as_ptr(), 0x08000100) })
    }

    fn dictionary(body: &str) -> io::Result<Self> {
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>{body}</dict></plist>"
        );
        // SAFETY: CFData copies the live byte slice; all output parameters are optional.
        let data = Self::new(unsafe { CFDataCreate(null(), xml.as_ptr(), xml.len() as isize) })?;
        Self::new(unsafe {
            CFPropertyListCreateWithData(
                null(),
                data.0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        })
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: each non-null reference is owned exactly once.
        unsafe { CFRelease(self.0) };
    }
}

pub(crate) struct Lease {
    // Temporary keys are removed when this session closes, including on crash.
    store: Owned,
}

// SAFETY: the session has no callbacks or run-loop registration. It is solely
// owned by the generation; SystemConfiguration supports synchronous use from
// different threads. No concurrent accesses are exposed.
unsafe impl Send for Lease {}

impl Lease {
    fn new() -> io::Result<Self> {
        let name = Owned::string("Silvroute DNS lease")?;
        // SAFETY: name is live and no callback/context is registered.
        let store = Owned::new(unsafe {
            SCDynamicStoreCreate(null(), name.0, None, std::ptr::null_mut())
        })?;
        Ok(Self { store })
    }

    fn publish(&self, key: &str, body: &str) -> io::Result<()> {
        let key = Owned::string(key)?;
        let dictionary = Owned::dictionary(body)?;
        // SAFETY: all references are live and the property list is immutable.
        if unsafe { SCDynamicStoreAddTemporaryValue(self.store.0, key.0, dictionary.0) } == 0 {
            return Err(io::Error::other(
                "Unable to publish temporary network service configuration",
            ));
        }
        Ok(())
    }
}

fn command(program: &str, args: &[&str]) -> io::Result<String> {
    let output = Command::new(program).args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} {} failed ({}): {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

fn route_interface(output: &str) -> io::Result<&str> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:").map(str::trim))
        .filter(|name| !name.is_empty())
        .ok_or_else(|| io::Error::other("IP route lookup did not return an interface"))
}

fn lookup(address: &str, scope: Option<&str>) -> io::Result<String> {
    let family = if address.contains(':') {
        "-inet6"
    } else {
        "-inet"
    };
    let mut args = vec!["-n", "get", family];
    if let Some(name) = scope {
        args.extend(["-ifscope", name]);
    }
    args.push(address);
    let output = command("/sbin/route", &args)?;
    Ok(route_interface(&output)?.to_owned())
}

pub(crate) fn addresses_available(plan: AddressPlan) -> io::Result<bool> {
    let mut addresses = vec![plan.local4.to_string(), plan.dns_peer().to_string()];
    if let Some((local, peer)) = plan.v6 {
        addresses.extend([local.to_string(), peer.to_string()]);
    }
    for address in addresses {
        let family = if address.contains(':') {
            "-inet6"
        } else {
            "-inet"
        };
        let output = command("/sbin/route", &["-n", "get", family, &address])?;
        if !output
            .lines()
            .any(|line| line.trim() == "destination: default")
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn discover_egress() -> io::Result<String> {
    let name = lookup(PROBES[0], None)?;
    if name.starts_with("lo") || name.starts_with("utun") || lookup(PROBES[1], None)? != name {
        return Err(io::Error::other(
            "No unambiguous IPv4 egress; configure an explicit interface",
        ));
    }
    check_egress(&name)?;
    Ok(name)
}

pub(crate) fn check_egress(physical: &str) -> io::Result<()> {
    for address in PROBES {
        if lookup(address, Some(physical))? != physical {
            return Err(io::Error::other(
                "Physical IPv4 egress route is unavailable",
            ));
        }
    }
    Ok(())
}

fn install_routes(name: &str, physical: &str, plan: AddressPlan) -> io::Result<()> {
    let peer = plan.dns_peer().to_string();
    check_egress(physical)?;
    for prefix in CAPTURE {
        // Only add; never replace a conflicting route. Closing the fresh
        // utun descriptor removes its routes even after partial acquisition.
        command(
            "/sbin/route",
            &["-n", "add", "-inet", "-net", prefix, "-interface", name],
        )?;
    }
    for address in PROBES.into_iter().chain([peer.as_str()]) {
        if lookup(address, None)? != name {
            return Err(io::Error::other(
                "Automatic IPv4 capture route is not active",
            ));
        }
    }
    check_egress(physical)
}

fn check_ipv6_egress(physical: &str) -> io::Result<()> {
    for address in IPV6_PROBES {
        if lookup(&address.to_string(), Some(physical))? != physical {
            return Err(io::Error::other(
                "Physical IPv6 egress route is unavailable",
            ));
        }
    }
    Ok(())
}

fn install_ipv6(name: &str, physical: &str, plan: AddressPlan) -> io::Result<()> {
    let (local, peer) = plan.v6.expect("enabled IPv6 address plan");
    check_ipv6_egress(physical)?;
    let local = local.to_string();
    command(
        "/sbin/ifconfig",
        &[name, "inet6", &local, "prefixlen", "64", "alias"],
    )?;
    for prefix in ["::/1", "8000::/1"] {
        command(
            "/sbin/route",
            &["-n", "add", "-inet6", "-net", prefix, "-interface", name],
        )?;
    }
    for address in IPV6_PROBES.into_iter().chain([peer]) {
        if lookup(&address.to_string(), None)? != name {
            return Err(io::Error::other(
                "Automatic IPv6 capture route is not active",
            ));
        }
    }
    check_ipv6_egress(physical)
}

fn ipv6_dictionary(name: &str, plan: AddressPlan) -> io::Result<String> {
    let (local, _) = plan.v6.expect("enabled IPv6 address plan");
    // Reuse the validated kernel interface-name contract.
    ipv4_dictionary(name, plan)?;
    Ok(format!(
        "<key>InterfaceName</key><string>{name}</string>\
         <key>Addresses</key><array><string>{local}</string></array>\
         <key>PrefixLength</key><array><integer>64</integer></array>"
    ))
}

fn ipv4_dictionary(name: &str, plan: AddressPlan) -> io::Result<String> {
    let local = plan.local4;
    let peer = plan.dns_peer();
    // Only kernel-allocated utun names are accepted; no untrusted XML content.
    if !name
        .strip_prefix("utun")
        .is_some_and(|unit| !unit.is_empty() && unit.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(io::Error::other("Invalid automatic utun interface"));
    }
    Ok(format!(
        "<key>InterfaceName</key><string>{name}</string>\
         <key>Addresses</key><array><string>{local}</string></array>\
         <key>DestAddresses</key><array><string>{peer}</string></array>\
         <key>SubnetMasks</key><array><string>255.255.255.252</string></array>"
    ))
}

fn dns_dictionary(plan: AddressPlan) -> String {
    let peer = plan.dns_peer();
    format!(
        "<key>ServerAddresses</key><array><string>{peer}</string></array>\
         <key>SupplementalMatchDomains</key><array><string></string></array>\
         <key>SupplementalMatchOrders</key><array><integer>1</integer></array>\
         <key>SupplementalMatchDomainsNoSearch</key><integer>1</integer>"
    )
}

fn resolver_visible(output: &str, plan: AddressPlan) -> bool {
    let peer = plan.dns_peer().to_string();
    output.lines().any(|line| {
        let Some((key, value)) = line.trim().split_once(':') else {
            return false;
        };
        key.starts_with("nameserver[") && value.trim() == peer
    })
}

pub(crate) fn acquire(name: &str, physical: &str, plan: AddressPlan) -> io::Result<Lease> {
    let ipv4 = ipv4_dictionary(name, plan)?;
    if plan.v6.is_some() {
        install_ipv6(name, physical, plan)?;
    }
    install_routes(name, physical, plan)?;
    let lease = Lease::new()?;
    let id: u128 = rand::random();
    let service = format!("State:/Network/Service/Silvroute-{id:032x}");
    // A fresh service identity and temporary values never overwrite global DNS
    // or another service. The IPv4 dictionary deliberately has no Router key.
    lease.publish(&format!("{service}/IPv4"), &ipv4)?;
    if plan.v6.is_some() {
        lease.publish(&format!("{service}/IPv6"), &ipv6_dictionary(name, plan)?)?;
    }
    lease.publish(&format!("{service}/DNS"), &dns_dictionary(plan))?;
    // configd publishes resolver changes asynchronously. Readiness requires
    // the synthetic resolver to appear, not just successful dictionary writes.
    for _ in 0..20 {
        if resolver_visible(&command("/usr/sbin/scutil", &["--dns"])?, plan) {
            return Ok(lease);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(io::Error::other(
        "Temporary TUN DNS resolver was not published by macOS",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tun::AbstractDevice;

    #[test]
    fn route_and_resolver_parsing_require_actual_fields() {
        let plan = AddressPlan::fixture(false);
        assert_eq!(route_interface("   interface: utun3\n").unwrap(), "utun3");
        assert!(route_interface("gateway: utun3").is_err());
        assert!(resolver_visible("  nameserver[0] : 198.18.18.54\n", plan));
        assert!(!resolver_visible("  nameserver[0] : 198.18.18.55\n", plan));
    }

    #[test]
    fn temporary_service_dictionaries_are_valid_and_do_not_set_default_router() {
        let plan = AddressPlan::fixture(true);
        let ipv4 = ipv4_dictionary("utun3", plan).unwrap();
        assert!(!ipv4.contains("<key>Router</key>"));
        assert!(ipv4_dictionary("utun<3", plan).is_err());
        Owned::dictionary(&ipv4).unwrap();
        let ipv6 = ipv6_dictionary("utun3", plan).unwrap();
        assert!(!ipv6.contains("<key>Router</key>"));
        assert!(ipv6_dictionary("utun<3", plan).is_err());
        Owned::dictionary(&ipv6).unwrap();
        Owned::dictionary(&dns_dictionary(plan)).unwrap();
    }

    #[test]
    #[ignore = "requires an elevated disposable macOS VM"]
    fn privileged_macos_capture_lease() {
        assert_eq!(
            std::env::var("SILVROUTE_DISPOSABLE_MACOS_VM").as_deref(),
            Ok("1"),
            "refusing to alter routes outside an explicitly designated test VM"
        );
        let physical = lookup(PROBES[0], None).unwrap();
        assert!(!physical.starts_with("utun"));
        check_egress(&physical).unwrap();
        let ipv6 = std::env::var("SILVROUTE_TEST_IPV6").as_deref() == Ok("1");
        if ipv6 {
            check_ipv6_egress(&physical).unwrap();
        }
        for _ in 0..2 {
            let plan = AddressPlan::allocate(ipv6, addresses_available).unwrap();
            let mut config = tun::Configuration::default();
            config
                .address(std::net::IpAddr::V4(plan.local4))
                .destination(std::net::IpAddr::V4(plan.dns_peer()))
                .netmask("255.255.255.252".parse::<std::net::IpAddr>().unwrap())
                .layer(tun::Layer::L3)
                .up();
            config.platform_config(|platform| {
                platform.enable_routing(false);
            });
            let device = tun::create(&config).unwrap();
            let name = device.tun_name().unwrap();
            let lease = acquire(&name, &physical, plan).unwrap();
            if ipv6 {
                for address in IPV6_PROBES {
                    assert_eq!(lookup(&address.to_string(), None).unwrap(), name);
                }
            }
            assert!(resolver_visible(
                &command("/usr/sbin/scutil", &["--dns"]).unwrap(),
                plan
            ));
            drop(lease);
            drop(device);
            for address in PROBES {
                assert_eq!(lookup(address, None).unwrap(), physical);
            }
            if ipv6 {
                for address in IPV6_PROBES {
                    assert_eq!(lookup(&address.to_string(), None).unwrap(), physical);
                }
            }
            for _ in 0..20 {
                if !resolver_visible(&command("/usr/sbin/scutil", &["--dns"]).unwrap(), plan) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(!resolver_visible(
                &command("/usr/sbin/scutil", &["--dns"]).unwrap(),
                plan
            ));
        }
    }
}
