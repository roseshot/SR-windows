//! Local ICMP termination with the official smoltcp wire representations.
//! Never turn arbitrary remote Echo Requests into successful local replies.

use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        Icmpv4Message, Icmpv4Packet, Icmpv4Repr, Icmpv6Message, Icmpv6Packet, Icmpv6Repr,
        IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    },
};
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "linux")]
#[path = "tun_icmp_linux.rs"]
pub(super) mod linux;

const LOCAL_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const PEER_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const LOCAL_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x51b2, 0x8c93, 0, 0, 0, 0, 1);
const PEER_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x51b2, 0x8c93, 0, 0, 0, 0, 2);

#[derive(Clone, Copy)]
pub(super) struct LocalEcho {
    v4: bool,
    v6: bool,
    mtu: usize,
}

impl LocalEcho {
    pub(super) fn new(settings: &super::Settings, mtu: u16) -> Self {
        Self {
            v4: settings.address == LOCAL_V4 && settings.prefix == 30,
            v6: settings.ipv6,
            mtu: usize::from(mtu),
        }
    }

    pub(super) fn reply(self, bytes: &[u8]) -> Option<Vec<u8>> {
        if bytes.len() > self.mtu {
            return None;
        }
        // Fast-path dispatch; ordinary TCP/UDP never enters ICMP decoding.
        match bytes.first()? >> 4 {
            4 if self.v4 && bytes.get(9) == Some(&1) => echo_v4(bytes),
            6 if self.v6 && bytes.get(6) == Some(&58) => echo_v6(bytes),
            _ => None,
        }
    }
}

fn encode_v4(ip: Ipv4Repr, icmp: Icmpv4Repr<'_>) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let mut bytes = vec![0; ip.buffer_len() + icmp.buffer_len()];
    let mut packet = Ipv4Packet::new_unchecked(bytes.as_mut_slice());
    ip.emit(&mut packet, &caps);
    icmp.emit(
        &mut Icmpv4Packet::new_unchecked(packet.payload_mut()),
        &caps,
    );
    bytes
}

fn encode_v6(ip: Ipv6Repr, icmp: Icmpv6Repr<'_>) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let mut bytes = vec![0; ip.buffer_len() + icmp.buffer_len()];
    let mut packet = Ipv6Packet::new_unchecked(bytes.as_mut_slice());
    ip.emit(&mut packet);
    icmp.emit(
        &ip.src_addr,
        &ip.dst_addr,
        &mut Icmpv6Packet::new_unchecked(packet.payload_mut()),
        &caps,
    );
    bytes
}

fn echo_v4(bytes: &[u8]) -> Option<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    let packet = Ipv4Packet::new_checked(bytes).ok()?;
    if usize::from(packet.total_len()) != bytes.len()
        || packet.more_frags()
        || packet.frag_offset() != 0
    {
        return None;
    }
    let ip = Ipv4Repr::parse(&packet, &caps).ok()?;
    if ip.src_addr != LOCAL_V4 || ip.dst_addr != PEER_V4 || ip.next_header != IpProtocol::Icmp {
        return None;
    }
    let icmp = Icmpv4Packet::new_checked(packet.payload()).ok()?;
    if icmp.msg_type() != Icmpv4Message::EchoRequest || icmp.msg_code() != 0 {
        return None;
    }
    let Icmpv4Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = Icmpv4Repr::parse(&icmp, &caps).ok()?
    else {
        return None;
    };
    let reply = Icmpv4Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    Some(encode_v4(
        Ipv4Repr {
            src_addr: ip.dst_addr,
            dst_addr: ip.src_addr,
            next_header: IpProtocol::Icmp,
            payload_len: reply.buffer_len(),
            hop_limit: 64,
        },
        reply,
    ))
}

fn echo_v6(bytes: &[u8]) -> Option<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    let packet = Ipv6Packet::new_checked(bytes).ok()?;
    if packet.total_len() != bytes.len() {
        return None;
    }
    let ip = Ipv6Repr::parse(&packet).ok()?;
    if ip.src_addr != LOCAL_V6 || ip.dst_addr != PEER_V6 || ip.next_header != IpProtocol::Icmpv6 {
        return None;
    }
    let icmp = Icmpv6Packet::new_checked(packet.payload()).ok()?;
    if icmp.msg_type() != Icmpv6Message::EchoRequest || icmp.msg_code() != 0 {
        return None;
    }
    let Icmpv6Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = Icmpv6Repr::parse(&ip.src_addr, &ip.dst_addr, &icmp, &caps).ok()?
    else {
        return None;
    };
    let reply = Icmpv6Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    Some(encode_v6(
        Ipv6Repr {
            src_addr: ip.dst_addr,
            dst_addr: ip.src_addr,
            next_header: IpProtocol::Icmpv6,
            payload_len: reply.buffer_len(),
            hop_limit: 64,
        },
        reply,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_echo_v4_only_replies_to_the_virtual_peer() {
        let echo = LocalEcho {
            v4: true,
            v6: false,
            mtu: 1500,
        };
        let caps = ChecksumCapabilities::default();
        let request = Icmpv4Repr::EchoRequest {
            ident: 42,
            seq_no: 7,
            data: b"local-v4",
        };
        let ip = Ipv4Repr {
            src_addr: LOCAL_V4,
            dst_addr: PEER_V4,
            next_header: IpProtocol::Icmp,
            payload_len: request.buffer_len(),
            hop_limit: 64,
        };
        let bytes = encode_v4(ip, request);
        let reply = echo.reply(&bytes).unwrap();
        let packet = Ipv4Packet::new_checked(reply.as_slice()).unwrap();
        let header = Ipv4Repr::parse(&packet, &caps).unwrap();
        assert_eq!(header.src_addr, PEER_V4);
        assert_eq!(header.dst_addr, LOCAL_V4);
        let icmp = Icmpv4Packet::new_checked(packet.payload()).unwrap();
        assert_eq!(
            Icmpv4Repr::parse(&icmp, &caps).unwrap(),
            Icmpv4Repr::EchoReply {
                ident: 42,
                seq_no: 7,
                data: b"local-v4",
            }
        );
        assert!(echo.reply(&reply).is_none());
        let remote = encode_v4(
            Ipv4Repr {
                dst_addr: Ipv4Addr::new(192, 0, 2, 1),
                ..ip
            },
            request,
        );
        assert!(echo.reply(&remote).is_none());
        let mut corrupt = bytes.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(echo.reply(&corrupt).is_none());
        assert!(echo.reply(&bytes[..bytes.len() - 1]).is_none());
        let mut fragmented = bytes.clone();
        let mut packet = Ipv4Packet::new_unchecked(fragmented.as_mut_slice());
        packet.set_more_frags(true);
        packet.fill_checksum();
        assert!(echo.reply(&fragmented).is_none());
        let disabled = LocalEcho { v4: false, ..echo };
        assert!(disabled.reply(&bytes).is_none());
        let too_small = LocalEcho { mtu: 20, ..echo };
        assert!(too_small.reply(&bytes).is_none());
    }

    #[test]
    fn native_echo_v6_preserves_payload_and_checks_pseudo_header() {
        let echo = LocalEcho {
            v4: true,
            v6: true,
            mtu: 1280,
        };
        let caps = ChecksumCapabilities::default();
        let request = Icmpv6Repr::EchoRequest {
            ident: 43,
            seq_no: 8,
            data: b"local-v6",
        };
        let ip = Ipv6Repr {
            src_addr: LOCAL_V6,
            dst_addr: PEER_V6,
            next_header: IpProtocol::Icmpv6,
            payload_len: request.buffer_len(),
            hop_limit: 64,
        };
        let bytes = encode_v6(ip, request);
        let reply = echo.reply(&bytes).unwrap();
        let packet = Ipv6Packet::new_checked(reply.as_slice()).unwrap();
        let header = Ipv6Repr::parse(&packet).unwrap();
        assert_eq!(header.src_addr, PEER_V6);
        assert_eq!(header.dst_addr, LOCAL_V6);
        let icmp = Icmpv6Packet::new_checked(packet.payload()).unwrap();
        assert_eq!(
            Icmpv6Repr::parse(&header.src_addr, &header.dst_addr, &icmp, &caps).unwrap(),
            Icmpv6Repr::EchoReply {
                ident: 43,
                seq_no: 8,
                data: b"local-v6",
            }
        );
        let remote = encode_v6(
            Ipv6Repr {
                dst_addr: "2001:db8::1".parse().unwrap(),
                ..ip
            },
            request,
        );
        assert!(echo.reply(&remote).is_none());
        let mut corrupt = bytes.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(echo.reply(&corrupt).is_none());
        assert!(echo.reply(&reply).is_none());
        let disabled = LocalEcho { v6: false, ..echo };
        assert!(disabled.reply(&bytes).is_none());
    }
}
