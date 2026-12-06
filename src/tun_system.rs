//! Linux automatic IPv4 capture on a fresh, nonpersistent TUN link.
//!
//! The device itself is the lease: closing its last descriptor deletes the
//! interface, its routes and systemd-resolved's per-link DNS configuration.
//! Never replace existing routes, edit resolv.conf, or modify another link.

use std::{io, path::Path, process::Command};

const CAPTURE: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const PROBES: [&str; 2] = ["1.1.1.1", "208.67.222.222"];
pub(crate) const NAME_TEMPLATE: &str = "silvroute%d";
const DNS_PEER: &str = "198.18.0.2";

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
    let mut args = vec!["-j", "-4", "route", "get", destination];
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
        .ok_or_else(|| io::Error::other("IPv4 route lookup did not return an interface"))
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

fn configure_dns(index: u32, mut run: impl FnMut(&[&str]) -> io::Result<()>) -> io::Result<()> {
    let index = index.to_string();
    // The synthetic DNS peer is on-link, not the interface's local address.
    // Requests to it enter the existing transparent TCP/UDP port 53 handler.
    run(&["dns", &index, DNS_PEER])?;
    run(&["domain", &index, "~."])?;
    run(&["default-route", &index, "yes"])?;
    Ok(())
}

pub(crate) fn acquire(name: &str, index: u32, physical: &str) -> io::Result<()> {
    install_routes(name, physical)?;
    if route_device(DNS_PEER, Some(name))? != name {
        return Err(io::Error::other("Synthetic TUN DNS peer is not reachable"));
    }
    configure_dns(index, |args| {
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
        let result = configure_dns(42, |args| {
            calls.push(args.join(" "));
            if args[0] == "domain" {
                Err(io::Error::other("fixture failure"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert_eq!(calls, ["dns 42 198.18.0.2", "domain 42 ~."]);
        calls.clear();
        configure_dns(42, |args| {
            calls.push(args.join(" "));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            calls,
            ["dns 42 198.18.0.2", "domain 42 ~.", "default-route 42 yes"]
        );
    }

    fn fixture_device() -> tun::Device {
        let mut config = tun::Configuration::default();
        config
            .tun_name(NAME_TEMPLATE)
            .address("198.18.0.1".parse::<std::net::IpAddr>().unwrap())
            .netmask("255.255.255.252".parse::<std::net::IpAddr>().unwrap())
            .layer(tun::Layer::L3)
            .up();
        tun::create(&config).unwrap()
    }

    #[test]
    #[ignore = "requires root in a disposable network namespace"]
    fn privileged_ipv4_capture_lease() {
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
            let device = fixture_device();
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
            assert_eq!(route_device(DNS_PEER, None).unwrap(), name);
            drop(device);
            for destination in PROBES {
                assert_eq!(route_device(destination, None).unwrap(), "fixture0");
            }
        }

        // A conflict on the second half must preserve the existing route
        // and the original default, even after the first half was installed.
        ip(&["-4", "route", "add", CAPTURE[1], "dev", "fixture0"]).unwrap();
        let device = fixture_device();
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
