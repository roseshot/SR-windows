//! Native interface-bound ICMP sockets: one request, one verified reply.
//! This is not a Shadowsocks transport and is only entered for Direct policy.

use super::{LocalEcho, encode_v4, encode_v6};
use crate::outbound::Outbound;
use shadowsocks::relay::Address;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv4Packet, Ipv4Repr,
        Ipv6Packet, Ipv6Repr,
    },
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
#[cfg(any(target_os = "linux", test))]
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::net::Ipv6Addr;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
#[cfg(target_os = "linux")]
use tokio::net::UdpSocket;
use tokio::{sync::mpsc, task::JoinSet, time};

const MAX_PENDING: usize = 32;
const DEADLINE: Duration = Duration::from_secs(3);

pub(in crate::tun_ingress) struct Request {
    source: IpAddr,
    destination: IpAddr,
    ident: u16,
    sequence: u16,
    hop_limit: u8,
    data: Vec<u8>,
}

impl Request {
    pub(in crate::tun_ingress) fn parse(bytes: &[u8], local: LocalEcho) -> Option<Self> {
        let address = local.addresses.local4;
        if bytes.len() > local.mtu {
            return None;
        }
        let caps = ChecksumCapabilities::default();
        match bytes.first()? >> 4 {
            4 if bytes.get(9) == Some(&1) => {
                let packet = Ipv4Packet::new_checked(bytes).ok()?;
                if usize::from(packet.total_len()) != bytes.len()
                    || packet.more_frags()
                    || packet.frag_offset() != 0
                {
                    return None;
                }
                let ip = Ipv4Repr::parse(&packet, &caps).ok()?;
                if ip.src_addr != address
                    || ip.dst_addr == address
                    || Some(ip.dst_addr) == local.addresses.peer4
                    || ip.dst_addr.is_loopback()
                    || ip.dst_addr.is_unspecified()
                    || ip.dst_addr.is_broadcast()
                    || ip.dst_addr.is_multicast()
                    || ip.dst_addr.is_link_local()
                    || ip.hop_limit == 0
                {
                    return None;
                }
                let packet = Icmpv4Packet::new_checked(packet.payload()).ok()?;
                let Icmpv4Repr::EchoRequest {
                    ident,
                    seq_no,
                    data,
                } = Icmpv4Repr::parse(&packet, &caps).ok()?
                else {
                    return None;
                };
                Some(Self {
                    source: ip.src_addr.into(),
                    destination: ip.dst_addr.into(),
                    ident,
                    sequence: seq_no,
                    hop_limit: ip.hop_limit,
                    data: data.to_vec(),
                })
            }
            6 if local.v6 && bytes.get(6) == Some(&58) => {
                let packet = Ipv6Packet::new_checked(bytes).ok()?;
                if packet.total_len() != bytes.len() {
                    return None;
                }
                let ip = Ipv6Repr::parse(&packet).ok()?;
                let (source, peer) = local.addresses.v6?;
                if ip.src_addr != source
                    || ip.dst_addr == source
                    || ip.dst_addr == peer
                    || ip.dst_addr.is_loopback()
                    || ip.dst_addr.is_unspecified()
                    || ip.dst_addr.is_multicast()
                    || ip.dst_addr.is_unicast_link_local()
                    || ip.dst_addr.to_ipv4_mapped().is_some()
                    || ip.hop_limit == 0
                {
                    return None;
                }
                let packet = Icmpv6Packet::new_checked(packet.payload()).ok()?;
                let Icmpv6Repr::EchoRequest {
                    ident,
                    seq_no,
                    data,
                } = Icmpv6Repr::parse(&ip.src_addr, &ip.dst_addr, &packet, &caps).ok()?
                else {
                    return None;
                };
                Some(Self {
                    source: ip.src_addr.into(),
                    destination: ip.dst_addr.into(),
                    ident,
                    sequence: seq_no,
                    hop_limit: ip.hop_limit,
                    data: data.to_vec(),
                })
            }
            _ => None,
        }
    }

    // Only called after an actual matching remote reply has arrived.
    fn reply(&self) -> Option<Vec<u8>> {
        match (self.destination, self.source) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let repr = Icmpv4Repr::EchoReply {
                    ident: self.ident,
                    seq_no: self.sequence,
                    data: &self.data,
                };
                Some(encode_v4(
                    Ipv4Repr {
                        src_addr: src,
                        dst_addr: dst,
                        next_header: IpProtocol::Icmp,
                        payload_len: repr.buffer_len(),
                        // The kernel ping socket does not expose the original
                        // IP header. This is a new local packet, not remote TTL.
                        hop_limit: 64,
                    },
                    repr,
                ))
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let repr = Icmpv6Repr::EchoReply {
                    ident: self.ident,
                    seq_no: self.sequence,
                    data: &self.data,
                };
                Some(encode_v6(
                    Ipv6Repr {
                        src_addr: src,
                        dst_addr: dst,
                        next_header: IpProtocol::Icmpv6,
                        payload_len: repr.buffer_len(),
                        hop_limit: 64,
                    },
                    repr,
                ))
            }
            _ => None,
        }
    }
}

#[cfg(target_os = "linux")]
async fn probe(interface: &str, request: &Request, mark: Option<u32>) -> io::Result<()> {
    if interface.is_empty() {
        return Err(io::Error::other("Missing ICMP egress interface"));
    }
    let (domain, protocol, bind) = match request.destination {
        IpAddr::V4(_) => (
            Domain::IPV4,
            Protocol::ICMPV4,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ),
        IpAddr::V6(_) => (
            Domain::IPV6,
            Protocol::ICMPV6,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ),
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(protocol)).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Creating kernel ICMP ping socket: {error}"),
        )
    })?;
    // Failure to bind never falls back to an unbound socket.
    socket.bind_device(Some(interface.as_bytes()))?;
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    if request.destination.is_ipv4() {
        socket.set_ttl_v4(u32::from(request.hop_limit))?;
    } else {
        socket.set_unicast_hops_v6(u32::from(request.hop_limit))?;
    }
    // Linux allocates the Echo identifier as the ping socket's local port.
    socket.bind(&SockAddr::from(SocketAddr::new(bind, 0)))?;
    socket.connect(&SockAddr::from(SocketAddr::new(request.destination, 0)))?;
    let local = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("ICMP socket has no local address"))?;
    if local.port() == 0 || local.ip().is_unspecified() {
        return Err(io::Error::other("ICMP socket has no assigned identity"));
    }
    let message = message(local.ip(), request, local.port(), request.sequence)?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket.into())?;
    if socket.send(&message).await? != message.len() {
        return Err(io::Error::other("Incomplete ICMP send"));
    }
    let mut buffer = vec![0; message.len() + 1];
    loop {
        let (n, remote) = socket.recv_from(&mut buffer).await?;
        if remote.ip() == request.destination
            && matching_reply(
                &buffer[..n],
                local.ip(),
                request,
                local.port(),
                request.sequence,
            )
        {
            return Ok(());
        }
    }
}

// Raw sockets deliver IPv4 with an IP header, but IPv6 with only ICMPv6.
// Darwin changes the IPv4 length/fragment fields to host order; use the
// actual receive length and header offset, then verify the ICMP checksum.
#[cfg(any(windows, target_os = "macos"))]
fn raw_payload(bytes: &[u8], local: IpAddr, remote: IpAddr) -> Option<&[u8]> {
    match (local, remote) {
        (IpAddr::V4(local), IpAddr::V4(remote)) => {
            if bytes.len() < 20 || bytes[0] >> 4 != 4 || bytes[9] != 1 {
                return None;
            }
            let header = usize::from(bytes[0] & 0x0f) * 4;
            if header < 20
                || bytes.len() < header + 8
                || bytes[12..16] != remote.octets()
                || bytes[16..20] != local.octets()
            {
                return None;
            }
            Some(&bytes[header..])
        }
        (IpAddr::V6(_), IpAddr::V6(_)) => Some(bytes),
        _ => None,
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn bind_raw_interface(socket: &Socket, interface: &str, ipv4: bool) -> io::Result<()> {
    let name = std::ffi::CString::new(interface).map_err(io::Error::other)?;
    #[cfg(target_os = "macos")]
    // SAFETY: name is NUL-terminated and remains live for the lookup.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    #[cfg(windows)]
    // SAFETY: name is NUL-terminated and remains live for the lookup.
    let index = unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::if_nametoindex(name.as_ptr().cast())
    };
    let index = std::num::NonZeroU32::new(index)
        .ok_or_else(|| io::Error::other("Missing ICMP egress interface"))?;
    #[cfg(target_os = "macos")]
    {
        if ipv4 {
            socket.bind_device_by_index_v4(Some(index))
        } else {
            socket.bind_device_by_index_v6(Some(index))
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR,
            WSAGetLastError, setsockopt,
        };
        // Winsock IPv4 expects network byte order; IPv6 expects host order.
        let (level, option, value) = if ipv4 {
            (IPPROTO_IP, IP_UNICAST_IF, index.get().to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, index.get())
        };
        // SAFETY: the socket is live and value is a four-byte option buffer.
        let status = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                level,
                option,
                (&value as *const u32).cast(),
                4,
            )
        };
        if status == SOCKET_ERROR {
            // SAFETY: reads the calling thread's last Winsock error.
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        } else {
            Ok(())
        }
    }
}

#[cfg(any(windows, target_os = "macos"))]
async fn probe(interface: &str, request: &Request) -> io::Result<()> {
    let ipv4 = request.destination.is_ipv4();
    let (domain, protocol) = if ipv4 {
        (Domain::IPV4, Protocol::ICMPV4)
    } else {
        (Domain::IPV6, Protocol::ICMPV6)
    };
    let socket = Socket::new(domain, Type::RAW, Some(protocol))?;
    bind_raw_interface(&socket, interface, ipv4)?;
    if ipv4 {
        socket.set_ttl_v4(u32::from(request.hop_limit))?;
    } else {
        socket.set_unicast_hops_v6(u32::from(request.hop_limit))?;
    }
    socket.set_nonblocking(true)?;
    socket.connect(&SockAddr::from(SocketAddr::new(request.destination, 0)))?;
    let local = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("ICMP socket has no local address"))?
        .ip();
    if local.is_unspecified() || local.is_ipv4() != ipv4 {
        return Err(io::Error::other("ICMP socket has no selected source"));
    }
    // Raw sockets share protocol delivery. Use an independently randomized
    // wire identity and sequence to isolate concurrent requests.
    let identity: u32 = rand::random();
    let identifier = (identity >> 16) as u16;
    let sequence = identity as u16;
    let message = message(local, request, identifier, sequence)?;
    // No blocking worker survives generation cancellation. The outer
    // deadline bounds both send and receive, including a congested socket.
    loop {
        match socket.send(&message) {
            Ok(n) if n == message.len() => break,
            Ok(_) => return Err(io::Error::other("Incomplete ICMP send")),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => return Err(error),
        }
    }
    let mut buffer = vec![std::mem::MaybeUninit::<u8>::uninit(); message.len() + 61];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((n, source)) => {
                // SAFETY: recv_from initialized exactly the first n bytes.
                let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), n) };
                if source
                    .as_socket()
                    .is_some_and(|source| source.ip() == request.destination)
                    && let Some(payload) = raw_payload(bytes, local, request.destination)
                    && matching_reply(payload, local, request, identifier, sequence)
                {
                    return Ok(());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => return Err(error),
        }
        // Even a stream of unrelated packets must yield to the deadline.
        tokio::task::yield_now().await;
    }
}

fn message(local: IpAddr, request: &Request, ident: u16, sequence: u16) -> io::Result<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    let mut message = vec![0; 8 + request.data.len()];
    match (local, request.destination) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            Icmpv4Repr::EchoRequest {
                ident,
                seq_no: sequence,
                data: &request.data,
            }
            .emit(
                &mut Icmpv4Packet::new_unchecked(message.as_mut_slice()),
                &caps,
            );
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            Icmpv6Repr::EchoRequest {
                ident,
                seq_no: sequence,
                data: &request.data,
            }
            .emit(
                &src,
                &dst,
                &mut Icmpv6Packet::new_unchecked(message.as_mut_slice()),
                &caps,
            );
        }
        _ => return Err(io::Error::other("ICMP socket address family mismatch")),
    }
    Ok(message)
}

fn matching_reply(
    bytes: &[u8],
    local: IpAddr,
    request: &Request,
    identifier: u16,
    sequence: u16,
) -> bool {
    let caps = ChecksumCapabilities::default();
    match (request.destination, local) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            let Ok(packet) = Icmpv4Packet::new_checked(bytes) else {
                return false;
            };
            matches!(
                Icmpv4Repr::parse(&packet, &caps),
                Ok(Icmpv4Repr::EchoReply { ident, seq_no, data })
                    if ident == identifier && seq_no == sequence && data == request.data
            )
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let Ok(packet) = Icmpv6Packet::new_checked(bytes) else {
                return false;
            };
            matches!(
                Icmpv6Repr::parse(&src, &dst, &packet, &caps),
                Ok(Icmpv6Repr::EchoReply { ident, seq_no, data })
                    if ident == identifier && seq_no == sequence && data == request.data
            )
        }
        _ => false,
    }
}

async fn allowed(engine: &crate::routing_engine::Engine, destination: IpAddr) -> bool {
    // ICMP is numeric, not TCP: no domain lookup or adaptive TCP promotion.
    let target = Address::SocketAddress(SocketAddr::new(destination, 0));
    engine.decide(&target, false).await.is_direct()
}

pub(in crate::tun_ingress) async fn run(
    mut input: mpsc::Receiver<Request>,
    output: mpsc::Sender<Vec<u8>>,
    outbound: Arc<Outbound>,
    interface: String,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            request = input.recv(), if tasks.len() < MAX_PENDING => {
                let Some(request) = request else {
                    return Err(io::Error::other("ICMP ingress closed"));
                };
                let outbound = outbound.clone();
                let interface = interface.clone();
                let output = output.clone();
                tasks.spawn(async move {
                    if !allowed(&outbound.engine, request.destination).await {
                        return;
                    }
                    // The timeout owns the socket, so generation cancellation
                    // and deadline expiry both close it immediately.
                    #[cfg(target_os = "linux")]
                    let probe = probe(&interface, &request, outbound.fwmark);
                    #[cfg(not(target_os = "linux"))]
                    let probe = probe(&interface, &request);
                    if matches!(time::timeout(DEADLINE, probe).await, Ok(Ok(())))
                        && let Some(reply) = request.reply()
                    {
                        let _ = output.send(reply).await;
                    }
                });
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(destination: IpAddr) -> Request {
        Request {
            source: if destination.is_ipv4() {
                "198.18.0.1".parse().unwrap()
            } else {
                "fd12:3456:7890::1".parse().unwrap()
            },
            destination,
            ident: 0x1234,
            sequence: 7,
            hop_limit: 64,
            data: b"silvroute-icmp-fixture".to_vec(),
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn raw_ipv4_header_must_match_both_endpoints() {
        let local = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let remote = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut bytes = [0; 28];
        bytes[0] = 0x45;
        bytes[9] = 1;
        bytes[12..16].copy_from_slice(&[192, 0, 2, 1]);
        bytes[16..20].copy_from_slice(&[192, 0, 2, 2]);
        assert_eq!(raw_payload(&bytes, local, remote), Some(&bytes[20..]));
        assert!(raw_payload(&bytes[..27], local, remote).is_none());
        assert!(raw_payload(&bytes, remote, local).is_none());
        bytes[0] = 0x4f;
        assert!(raw_payload(&bytes, local, remote).is_none());
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    #[ignore = "requires administrator/root and an explicit loopback interface name"]
    async fn privileged_raw_echo_uses_bound_kernel_socket() {
        let interface = std::env::var("SILVROUTE_ICMP_TEST_INTERFACE").unwrap();
        for destination in ["127.0.0.1", "::1"] {
            let request = request(destination.parse().unwrap());
            time::timeout(DEADLINE, probe(&interface, &request))
                .await
                .unwrap()
                .unwrap();
            assert!(probe("silv-missing", &request).await.is_err());
        }
    }

    #[test]
    fn reply_correlation_checks_identity_sequence_and_payload() {
        let request = request("192.0.2.1".parse().unwrap());
        let local: SocketAddr = "192.0.2.2:4321".parse().unwrap();
        let caps = ChecksumCapabilities::default();
        for (id, seq, data, expected) in [
            (4321, 7, request.data.as_slice(), true),
            (4322, 7, request.data.as_slice(), false),
            (4321, 8, request.data.as_slice(), false),
            (4321, 7, b"wrong".as_slice(), false),
        ] {
            let mut bytes = vec![0; 8 + data.len()];
            Icmpv4Repr::EchoReply {
                ident: id,
                seq_no: seq,
                data,
            }
            .emit(
                &mut Icmpv4Packet::new_unchecked(bytes.as_mut_slice()),
                &caps,
            );
            assert_eq!(
                matching_reply(&bytes, local.ip(), &request, local.port(), request.sequence,),
                expected
            );
        }
        let reply = request.reply().unwrap();
        let ip = Ipv4Packet::new_checked(reply.as_slice()).unwrap();
        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        assert_eq!(icmp.echo_ident(), request.ident);
        assert_eq!(ip.src_addr(), Ipv4Addr::new(192, 0, 2, 1));
    }

    #[tokio::test]
    async fn numeric_policy_selects_direct_or_blocks_proxy_echo() {
        use shadowsocks_service::acl::AccessControl;
        use std::io::Write;

        let engine = crate::routing_engine::Engine::new(None, None, Default::default(), false);
        assert!(!allowed(&engine, "192.0.2.1".parse().unwrap()).await);
        assert!(!allowed(&engine, "2001:db8::1".parse().unwrap()).await);
        let mut rules = tempfile::NamedTempFile::new().unwrap();
        rules.write_all(b"[bypass_all]\n").unwrap();
        let acl = Arc::new(AccessControl::load_from_file(rules.path()).unwrap());
        let engine = crate::routing_engine::Engine::new(Some(acl), None, Default::default(), false);
        assert!(allowed(&engine, "192.0.2.1".parse().unwrap()).await);
        assert!(allowed(&engine, "2001:db8::1".parse().unwrap()).await);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root in a disposable network namespace"]
    async fn privileged_ping_socket_uses_kernel_echo_and_bound_egress() {
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        let ip = if std::path::Path::new("/usr/sbin/ip").exists() {
            "/usr/sbin/ip"
        } else {
            "/usr/bin/ip"
        };
        assert!(
            std::process::Command::new(ip)
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        // A fresh Linux network namespace may default to a disabled ping
        // group range even for root. Set only this namespace's effective GID.
        // SAFETY: getegid has no pointer arguments or failure condition.
        let gid = unsafe { libc::getegid() };
        std::fs::write(
            "/proc/sys/net/ipv4/ping_group_range",
            format!("{gid} {gid}\n"),
        )
        .expect("enable ping sockets in the disposable test namespace");
        for destination in ["127.0.0.1", "::1"] {
            let request = request(destination.parse().unwrap());
            time::timeout(DEADLINE, probe("lo", &request, None))
                .await
                .unwrap()
                .unwrap();
            assert!(probe("silv-missing", &request, None).await.is_err());
        }
    }
}
