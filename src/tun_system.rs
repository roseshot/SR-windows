//! Linux automatic dual-stack capture on a fresh, nonpersistent TUN link.
//!
//! The device itself is the lease: closing its last descriptor deletes the
//! interface, its routes and systemd-resolved's per-link DNS configuration.
//! Never replace existing routes, edit resolv.conf, or modify another link.

use crate::tun_ingress::{AddressPlan, IPV6_PROBES};
use std::{io, path::Path, process::Command};

const CAPTURE: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const PROBES: [&str; 2] = ["1.1.1.1", "208.67.222.222"];
pub(crate) const NAME_TEMPLATE: &str = "silvroute%d";

fn command(program: &str, args: &[&str]) -> io::Result<String> {
    // Absolute paths, no shell, inherited PATH is not used for privileged tools.
    // Bound each subprocess, including a stalled systemd-resolved D-Bus call.
    let output = Command::new("/usr/bin/timeout")
        .args(["--kill-after=1s", "3s", program])
        .args(args)
        .output()?;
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

fn ip(args: &[&str]) -> io::Result<String> {
    let path = if Path::new("/usr/sbin/ip").is_file() {
        "/usr/sbin/ip"
    } else {
        "/usr/bin/ip"
    };
    command(path, args)
}

fn route_device(destination: &str, bound: Option<&str>) -> io::Result<String> {
    let family = if destination.contains(':') {
        "-6"
    } else {
        "-4"
    };
    let mut args = vec!["-j", family, "route", "get", destination];
    if let Some(name) = bound {
        args.extend(["oif", name]);
    }
    let output = ip(&args)?;
    let routes: serde_json::Value = serde_json::from_str(&output).map_err(io::Error::other)?;
    routes
        .get(0)
        .and_then(|route| route.get("dev"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("IP route lookup did not return an interface"))
}

pub(crate) fn addresses_available(plan: AddressPlan) -> io::Result<bool> {
    let mut addresses = vec![plan.local4.to_string(), plan.dns_peer().to_string()];
    if let Some((local, peer)) = plan.v6 {
        addresses.extend([local.to_string(), peer.to_string()]);
    }
    for address in addresses {
        let family = if address.contains(':') { "-6" } else { "-4" };
        let output = ip(&["-j", family, "route", "get", "fibmatch", &address])?;
        let routes: serde_json::Value = serde_json::from_str(&output).map_err(io::Error::other)?;
        // Do not reuse an address that already has a non-default route.
        let destination = routes
            .get(0)
            .and_then(|route| route.get("dst"))
            .and_then(serde_json::Value::as_str);
        if !matches!(destination, Some("default" | "0.0.0.0/0" | "::/0")) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn discover_egress() -> io::Result<String> {
    let name = route_device(PROBES[0], None)?;
    if name == "lo" || name.starts_with("silvroute") || route_device(PROBES[1], None)? != name {
        return Err(io::Error::other(
            "No unambiguous IPv4 egress; configure an explicit interface",
        ));
    }
    check_egress(&name)?;
    Ok(name)
}

fn check_egress(physical: &str) -> io::Result<()> {
    for destination in PROBES {
        if route_device(destination, Some(physical))? != physical {
            return Err(io::Error::other(
                "Physical IPv4 egress route is unavailable",
            ));
        }
    }
    Ok(())
}

fn install_routes(name: &str, physical: &str) -> io::Result<()> {
    check_egress(physical)?;
    for prefix in CAPTURE {
        // Add only. On any error the caller drops the new TUN device, which
        // removes even partially installed routes without touching other links.
        ip(&["-4", "route", "add", prefix, "dev", name])?;
    }
    for destination in PROBES {
        if route_device(destination, None)? != name {
            return Err(io::Error::other(
                "Automatic IPv4 capture route is not active",
            ));
        }
    }
    check_egress(physical)
}

fn configure_dns(
    index: u32,
    plan: AddressPlan,
    mut run: impl FnMut(&[&str]) -> io::Result<()>,
) -> io::Result<()> {
    let index = index.to_string();
    // The synthetic DNS peer is on-link, not the interface's local address.
    // Requests to it enter the existing transparent TCP/UDP port 53 handler.
    run(&["dns", &index, &plan.dns_peer().to_string()])?;
    run(&["domain", &index, "~."])?;
    run(&["default-route", &index, "yes"])?;
    Ok(())
}

fn check_ipv6_egress(physical: &str) -> io::Result<()> {
    for address in IPV6_PROBES {
        if route_device(&address.to_string(), Some(physical))? != physical {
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
    // A fresh point-to-point link owns the address and its connected route.
    let address = format!("{local}/64");
    ip(&["-6", "addr", "add", &address, "dev", name, "nodad"])?;
    for prefix in ["::/1", "8000::/1"] {
        ip(&["-6", "route", "add", prefix, "dev", name])?;
    }
    for address in IPV6_PROBES.into_iter().chain([peer]) {
        if route_device(&address.to_string(), None)? != name {
            return Err(io::Error::other(
                "Automatic IPv6 capture route is not active",
            ));
        }
    }
    check_ipv6_egress(physical)
}

pub(crate) fn acquire(name: &str, index: u32, physical: &str, plan: AddressPlan) -> io::Result<()> {
    if plan.v6.is_some() {
        install_ipv6(name, physical, plan)?;
    }
    install_routes(name, physical)?;
    if route_device(&plan.dns_peer().to_string(), Some(name))? != name {
        return Err(io::Error::other("Synthetic TUN DNS peer is not reachable"));
    }
    configure_dns(index, plan, |args| {
        command("/usr/bin/resolvectl", args).map(|_| ())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tun::AbstractDevice;

    #[test]
    fn dns_configuration_is_per_link_and_stops_after_failure() {
        let mut calls = Vec::new();
        let result = configure_dns(42, AddressPlan::fixture(false), |args| {
            calls.push(args.join(" "));
            if args[0] == "domain" {
                Err(io::Error::other("fixture failure"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert_eq!(calls, ["dns 42 198.18.18.54", "domain 42 ~."]);
        calls.clear();
        configure_dns(42, AddressPlan::fixture(false), |args| {
            calls.push(args.join(" "));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            calls,
            [
                "dns 42 198.18.18.54",
                "domain 42 ~.",
                "default-route 42 yes"
            ]
        );
    }

    fn fixture_device(plan: AddressPlan) -> tun::Device {
        let mut config = tun::Configuration::default();
        config
            .tun_name(NAME_TEMPLATE)
            .address(std::net::IpAddr::V4(plan.local4))
            .netmask("255.255.255.252".parse::<std::net::IpAddr>().unwrap())
            .layer(tun::Layer::L3)
            .up();
        tun::create(&config).unwrap()
    }

    #[test]
    #[ignore = "requires root in a disposable network namespace"]
    fn privileged_dual_stack_capture_lease() {
        let plan = AddressPlan::fixture(true);
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        ip(&["link", "add", "fixture0", "type", "dummy"]).unwrap();
        ip(&["link", "set", "fixture0", "up"]).unwrap();
        ip(&["addr", "add", "192.0.2.2/24", "dev", "fixture0"]).unwrap();
        ip(&["-4", "route", "add", "default", "dev", "fixture0"]).unwrap();
        ip(&[
            "-6",
            "addr",
            "add",
            "2001:db8::2/64",
            "dev",
            "fixture0",
            "nodad",
        ])
        .unwrap();
        ip(&["-6", "route", "add", "default", "dev", "fixture0"]).unwrap();

        assert!(addresses_available(plan).unwrap());
        // The capture prefixes and owned interface must not look like a
        // physical network change. Use a stable fixture without IPv6 DAD.
        let before = crate::network::snapshot_excluding(None).unwrap();
        for _ in 0..2 {
            let device = fixture_device(plan);
            assert!(!addresses_available(plan).unwrap());
            let name = device.tun_name().unwrap();
            install_ipv6(&name, "fixture0", plan).unwrap();
            install_routes(&name, "fixture0").unwrap();
            let excluded = u64::try_from(device.tun_index().unwrap()).unwrap();
            assert_eq!(
                crate::network::snapshot_excluding(Some(excluded)),
                Some(before)
            );
            for destination in IPV6_PROBES {
                let destination = destination.to_string();
                assert_eq!(route_device(&destination, None).unwrap(), name);
                assert_eq!(
                    route_device(&destination, Some("fixture0")).unwrap(),
                    "fixture0"
                );
            }
            assert_eq!(
                route_device(&plan.v6.unwrap().1.to_string(), None).unwrap(),
                name
            );
            drop(device);
            for destination in IPV6_PROBES {
                assert_eq!(
                    route_device(&destination.to_string(), None).unwrap(),
                    "fixture0"
                );
            }
        }

        ip(&[
            "-4", "route", "replace", "default", "dev", "fixture0", "metric", "42",
        ])
        .unwrap();
        assert_ne!(crate::network::snapshot_excluding(None), Some(before));

        // A conflicting upper-half route must survive failed acquisition.
        ip(&["-6", "route", "add", "8000::/1", "dev", "fixture0"]).unwrap();
        let device = fixture_device(plan);
        let name = device.tun_name().unwrap();
        assert!(install_ipv6(&name, "fixture0", plan).is_err());
        drop(device);
        let routes = ip(&["-6", "route", "show", "table", "main"]).unwrap();
        assert!(routes.contains("8000::/1 dev fixture0"));
        assert!(!routes.contains(&name));
        assert!(!routes.contains("::/1 dev silvroute"));
    }

    #[test]
    #[ignore = "requires root in a disposable network namespace"]
    fn privileged_ipv4_capture_lease() {
        let plan = AddressPlan::fixture(false);
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap(),
            "refusing to modify the host network namespace"
        );
        ip(&["link", "add", "fixture0", "type", "dummy"]).unwrap();
        ip(&["link", "set", "fixture0", "up"]).unwrap();
        ip(&["addr", "add", "192.0.2.2/24", "dev", "fixture0"]).unwrap();
        ip(&["-4", "route", "add", "default", "dev", "fixture0"]).unwrap();
        check_egress("fixture0").unwrap();
        assert_eq!(discover_egress().unwrap(), "fixture0");

        for _ in 0..2 {
            let device = fixture_device(plan);
            let name = device.tun_name().unwrap();
            install_routes(&name, "fixture0").unwrap();
            assert!(discover_egress().is_err());
            for destination in PROBES {
                assert_eq!(route_device(destination, None).unwrap(), name);
                assert_eq!(
                    route_device(destination, Some("fixture0")).unwrap(),
                    "fixture0"
                );
            }
            assert_eq!(
                route_device(&plan.dns_peer().to_string(), None).unwrap(),
                name
            );
            drop(device);
            for destination in PROBES {
                assert_eq!(route_device(destination, None).unwrap(), "fixture0");
            }
        }

        // A conflict on the second half must preserve the existing route
        // and the original default, even after the first half was installed.
        ip(&["-4", "route", "add", CAPTURE[1], "dev", "fixture0"]).unwrap();
        let device = fixture_device(plan);
        let name = device.tun_name().unwrap();
        assert!(install_routes(&name, "fixture0").is_err());
        drop(device);
        for destination in PROBES {
            assert_eq!(route_device(destination, None).unwrap(), "fixture0");
        }
        let routes = ip(&["-4", "route", "show", "table", "main"]).unwrap();
        assert!(routes.contains("default dev fixture0"));
        assert!(routes.contains("128.0.0.0/1 dev fixture0"));
        assert!(!routes.contains(&name));
        assert!(!routes.contains("0.0.0.0/1"));
    }
}
