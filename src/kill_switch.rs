//! Linux local-output protection owned by the worker, not a TUN generation.
//! A crash intentionally leaves the table in place. Never flush other rules.
use std::{
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};

const TABLE: &str = "silvroute_guard";

fn nft(script: &str) -> io::Result<()> {
    let path = if Path::new("/usr/sbin/nft").is_file() {
        "/usr/sbin/nft"
    } else {
        "/usr/bin/nft"
    };
    let mut child = Command::new("/usr/bin/timeout")
        .args(["--kill-after=1s", "3s", path, "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child
        .stdin
        .take()
        .expect("piped nft stdin")
        .write_all(script.as_bytes());
    let output = child.wait_with_output()?;
    write?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "Kill Switch nftables transaction failed: {}. Inspect inet {TABLE} before retrying.",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn rules(mark: u32) -> String {
    // create is exclusive: never adopt or replace an existing table.
    // Use a numeric interface-index set rather than an interface name wildcard.
    format!(
        "create table inet {TABLE}\n\
         add set inet {TABLE} tunnel {{ type iface_index; }}\n\
         add chain inet {TABLE} output {{ type filter hook output priority filter; policy drop; }}\n\
         add rule inet {TABLE} output oifname \"lo\" accept\n\
         add rule inet {TABLE} output meta oif @tunnel oifname \"silvroute*\" accept\n\
         add rule inet {TABLE} output meta mark {mark} accept\n\
         add rule inet {TABLE} output ip protocol udp udp sport 68 udp dport 67 accept\n\
         add rule inet {TABLE} output ip6 nexthdr udp udp sport 546 udp dport 547 accept\n\
         add rule inet {TABLE} output ip6 hoplimit 255 icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept\n"
    )
}

pub(crate) struct Lease {
    mark: u32,
}

impl Lease {
    pub(crate) fn acquire() -> io::Result<Self> {
        let mark = rand::random::<u32>() | 0x8000_0000;
        nft(&rules(mark))?;
        Ok(Self { mark })
    }

    pub(crate) fn mark(&self) -> u32 {
        self.mark
    }

    pub(crate) fn set_tunnel(&self, index: Option<u64>) -> io::Result<()> {
        let mut script = format!("flush set inet {TABLE} tunnel\n");
        if let Some(index) = index {
            let index = u32::try_from(index).map_err(io::Error::other)?;
            if index == 0 {
                return Err(io::Error::other("Invalid Kill Switch interface index"));
            }
            script.push_str(&format!("add element inet {TABLE} tunnel {{ {index} }}\n"));
        }
        nft(&script)
    }

    // Deliberately no Drop-based removal: unexpected process/worker failure
    // must not silently restore unprotected access.
    pub(crate) fn release(self) -> io::Result<()> {
        nft(&format!("delete table inet {TABLE}\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::net::SocketAddr;

    #[test]
    fn filter_has_no_established_or_uid_bypass() {
        let script = rules(0x8123_4567);
        assert!(script.starts_with("create table inet silvroute_guard\n"));
        assert!(script.contains("policy drop"));
        assert!(script.contains("meta oif @tunnel oifname \"silvroute*\" accept"));
        assert!(script.contains("meta mark 2166572391 accept"));
        assert!(!script.contains("ct state"));
        assert!(!script.contains("skuid"));
        assert!(!script.contains("flush ruleset"));
    }

    #[test]
    #[ignore = "requires root in a disposable network namespace"]
    fn privileged_output_filter_survives_generation_gap() {
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        let ip = if Path::new("/usr/sbin/ip").is_file() {
            "/usr/sbin/ip"
        } else {
            "/usr/bin/ip"
        };
        let run = |args: &[&str]| {
            assert!(Command::new(ip).args(args).status().unwrap().success());
        };
        run(&["link", "add", "silvroute-test", "type", "dummy"]);
        run(&["link", "set", "silvroute-test", "up"]);
        run(&["addr", "add", "192.0.2.2/24", "dev", "silvroute-test"]);
        run(&[
            "-6",
            "addr",
            "add",
            "2001:db8::2/64",
            "dev",
            "silvroute-test",
            "nodad",
        ]);
        // SAFETY: static NUL-terminated interface name; lookup is local to
        // this process's network namespace, unlike a potentially shared sysfs.
        let index = u64::from(unsafe { libc::if_nametoindex(c"silvroute-test".as_ptr()) });
        assert_ne!(index, 0);
        let send = |destination: &str, mark: Option<u32>| {
            let destination: SocketAddr = destination.parse().unwrap();
            let domain = Domain::for_address(destination);
            let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            if let Some(mark) = mark {
                socket.set_mark(mark).unwrap();
            }
            socket.send_to(b"fixture", &SockAddr::from(destination))
        };
        let targets = ["192.0.2.3:443", "[2001:db8::3]:443"];
        for target in targets {
            assert!(send(target, None).is_ok());
        }
        let lease = Lease::acquire().unwrap();
        assert!(Lease::acquire().is_err());
        for target in targets {
            assert!(send(target, None).is_err());
            assert!(send(target, Some(lease.mark())).is_ok());
        }
        for _ in 0..2 {
            lease.set_tunnel(Some(index)).unwrap();
            for target in targets {
                assert!(send(target, None).is_ok());
            }
            lease.set_tunnel(None).unwrap();
            for target in targets {
                assert!(send(target, None).is_err());
            }
        }
        // An index that now belongs to an ordinary physical interface
        // must not be trusted even if a stale set element survived a crash.
        lease.set_tunnel(Some(index)).unwrap();
        run(&["link", "set", "silvroute-test", "down"]);
        run(&["link", "set", "silvroute-test", "name", "fixture0"]);
        run(&["link", "set", "fixture0", "up"]);
        run(&[
            "-6", "addr", "replace", "2001:db8::2/64", "dev", "fixture0", "nodad",
        ]);
        for target in targets {
            assert!(send(target, None).is_err());
            assert!(send(target, Some(lease.mark())).is_ok());
        }
        lease.release().unwrap();
        for target in targets {
            assert!(send(target, None).is_ok());
        }
    }
}
