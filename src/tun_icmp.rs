//! Local ICMP termination with the official smoltcp wire representations.
//! Never turn arbitrary remote Echo Requests into successful local replies.

use super::AddressPlan;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        Icmpv4Message, Icmpv4Packet, Icmpv4Repr, Icmpv6Message, Icmpv6Packet, Icmpv6Repr,
        IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    },
};
use std::net::{Ipv4Addr, Ipv6Addr};

#[path = "tun_icmp_direct.rs"]
pub(super) mod direct;

#[derive(Clone, Copy)]
pub(super) struct LocalEcho {
    v4: bool,
    v6: bool,
    mtu: usize,
    addresses: AddressPlan,
}

impl LocalEcho {
    pub(super) fn new(addresses: AddressPlan, mtu: u16) -> Self {
        Self {
            v4: addresses.peer4.is_some(),
            v6: addresses.v6.is_some(),
            mtu: usize::from(mtu),
            addresses,
        }
    }

    /// Report only a locally known link MTU violation. Never infer a remote
    /// path MTU from a timeout, transport error or oversized remote reply.
    pub(super) fn mtu_error(self, bytes: &[u8]) -> Option<Vec<u8>> {
        if bytes.len() <= self.mtu {
            return None;
        }
        match bytes.first()? >> 4 {
            4 if self.v4 => mtu_v4(
                bytes,
                self.mtu,
                self.addresses.local4,
                self.addresses.peer4?,
            ),
            6 if self.v6 => {
                let (local, peer) = self.addresses.v6?;
                mtu_v6(bytes, self.mtu, local, peer)
            }
            _ => None,
        }
    }

    pub(super) fn reply(self, bytes: &[u8]) -> Option<Vec<u8>> {
        if bytes.len() > self.mtu {
            return None;
        }
        // Fast-path dispatch; ordinary TCP/UDP never enters ICMP decoding.
        match bytes.first()? >> 4 {
            4 if self.v4 && bytes.get(9) == Some(&1) => {
                echo_v4(bytes, self.addresses.local4, self.addresses.peer4?)
            }
            6 if self.v6 && bytes.get(6) == Some(&58) => {
                let (local, peer) = self.addresses.v6?;
                echo_v6(bytes, local, peer)
            }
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

// Error messages quote the original packet bytes rather than re-encoding its
// header. In particular, retain the original IPv4 DF bit, options and length.
// smoltcp's IPv4 error Repr does not expose RFC 1191's next-hop MTU field;
// populate that two-byte field explicitly and use its wire checksum API.
fn mtu_v4(bytes: &[u8], mtu: usize, local: Ipv4Addr, peer: Ipv4Addr) -> Option<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    let packet = Ipv4Packet::new_checked(bytes).ok()?;
    let ip = Ipv4Repr::parse(&packet, &caps).ok()?;
    if usize::from(packet.total_len()) != bytes.len()
        || !packet.dont_frag()
        || packet.more_frags()
        || packet.frag_offset() != 0
        || ip.src_addr != local
        || ip.dst_addr.is_unspecified()
        || ip.dst_addr.is_multicast()
        || ip.dst_addr.is_broadcast()
        || ip.dst_addr == Ipv4Addr::from(u32::from(local) | 3)
        || ip.dst_addr.is_loopback()
        || ip.dst_addr == local
        || ip.hop_limit == 0
        || !can_report_v4(ip.next_header, packet.payload())
    {
        return None;
    }
    let quote_len = bytes.len().min(mtu.min(576).checked_sub(28)?);
    if quote_len < usize::from(packet.header_len()) + 8 {
        return None;
    }
    let ip = Ipv4Repr {
        src_addr: peer,
        dst_addr: local,
        next_header: IpProtocol::Icmp,
        payload_len: 8 + quote_len,
        hop_limit: 64,
    };
    let mut response = vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(response.as_mut_slice());
    ip.emit(&mut packet, &caps);
    let payload = packet.payload_mut();
    payload[6..8].copy_from_slice(&(mtu as u16).to_be_bytes());
    let mut icmp = Icmpv4Packet::new_unchecked(payload);
    icmp.set_msg_type(Icmpv4Message::DstUnreachable);
    icmp.set_msg_code(4);
    icmp.data_mut().copy_from_slice(&bytes[..quote_len]);
    icmp.fill_checksum();
    Some(response)
}

fn can_report_v4(protocol: IpProtocol, payload: &[u8]) -> bool {
    match protocol {
        IpProtocol::Tcp | IpProtocol::Udp => transport_length_valid(protocol, payload),
        IpProtocol::Icmp => Icmpv4Packet::new_checked(payload).is_ok_and(|packet| {
            packet.msg_type() == Icmpv4Message::EchoRequest
                && packet.msg_code() == 0
                && packet.verify_checksum()
        }),
        _ => false,
    }
}

fn transport_length_valid(protocol: IpProtocol, payload: &[u8]) -> bool {
    use smoltcp::wire::{TcpPacket, UdpPacket};
    match protocol {
        IpProtocol::Tcp => TcpPacket::new_checked(payload).is_ok(),
        IpProtocol::Udp => {
            UdpPacket::new_checked(payload).is_ok()
                && payload.len() >= 8
                && usize::from(u16::from_be_bytes([payload[4], payload[5]])) == payload.len()
        }
        _ => false,
    }
}

fn mtu_v6(bytes: &[u8], mtu: usize, local: Ipv6Addr, peer: Ipv6Addr) -> Option<Vec<u8>> {
    if mtu < 1280 {
        return None;
    }
    let packet = Ipv6Packet::new_checked(bytes).ok()?;
    let ip = Ipv6Repr::parse(&packet).ok()?;
    if packet.total_len() != bytes.len()
        || ip.src_addr != local
        || ip.dst_addr.is_unspecified()
        || ip.dst_addr.is_multicast()
        || ip.dst_addr.is_loopback()
        || ip.dst_addr.is_unicast_link_local()
        || ip.dst_addr.to_ipv4_mapped().is_some()
        || ip.dst_addr == local
        || ip.hop_limit == 0
    {
        return None;
    }
    let payload = packet.payload();
    let valid = match ip.next_header {
        IpProtocol::Tcp => transport_length_valid(ip.next_header, payload),
        IpProtocol::Udp => {
            transport_length_valid(ip.next_header, payload) && payload[6..8] != [0, 0]
        }
        IpProtocol::Icmpv6 => Icmpv6Packet::new_checked(payload).is_ok_and(|packet| {
            packet.msg_type() == Icmpv6Message::EchoRequest
                && packet.msg_code() == 0
                && packet.verify_checksum(&ip.src_addr, &ip.dst_addr)
        }),
        _ => false,
    };
    if !valid {
        return None;
    }
    // RFC 4443: the complete ICMPv6 error must fit the IPv6 minimum MTU.
    let quote_len = bytes.len().min(1280 - 40 - 8);
    let ip = Ipv6Repr {
        src_addr: peer,
        dst_addr: local,
        next_header: IpProtocol::Icmpv6,
        payload_len: 8 + quote_len,
        hop_limit: 64,
    };
    let mut response = vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv6Packet::new_unchecked(response.as_mut_slice());
    ip.emit(&mut packet);
    let mut icmp = Icmpv6Packet::new_unchecked(packet.payload_mut());
    icmp.set_msg_type(Icmpv6Message::PktTooBig);
    icmp.set_msg_code(0);
    icmp.set_pkt_too_big_mtu(mtu as u32);
    icmp.payload_mut().copy_from_slice(&bytes[..quote_len]);
    icmp.fill_checksum(&ip.src_addr, &ip.dst_addr);
    Some(response)
}

fn echo_v4(bytes: &[u8], local: Ipv4Addr, peer: Ipv4Addr) -> Option<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    let packet = Ipv4Packet::new_checked(bytes).ok()?;
    if usize::from(packet.total_len()) != bytes.len()
        || packet.more_frags()
        || packet.frag_offset() != 0
    {
        return None;
    }
    let ip = Ipv4Repr::parse(&packet, &caps).ok()?;
    if ip.src_addr != local || ip.dst_addr != peer || ip.next_header != IpProtocol::Icmp {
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

fn echo_v6(bytes: &[u8], local: Ipv6Addr, peer: Ipv6Addr) -> Option<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    let packet = Ipv6Packet::new_checked(bytes).ok()?;
    if packet.total_len() != bytes.len() {
        return None;
    }
    let ip = Ipv6Repr::parse(&packet).ok()?;
    if ip.src_addr != local || ip.dst_addr != peer || ip.next_header != IpProtocol::Icmpv6 {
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

    const LOCAL_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 18, 53);
    const PEER_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 18, 54);
    const LOCAL_V6: Ipv6Addr = Ipv6Addr::new(0xfd12, 0x3456, 0x7890, 0, 0, 0, 0, 1);
    const PEER_V6: Ipv6Addr = Ipv6Addr::new(0xfd12, 0x3456, 0x7890, 0, 0, 0, 0, 2);

    #[test]
    fn control_packets_are_bound_to_one_address_generation() {
        let previous = AddressPlan::candidate(true, 0, 1);
        let current = AddressPlan::candidate(true, 4, 2);
        let echo = LocalEcho::new(current, 1500);
        let request = Icmpv4Repr::EchoRequest {
            ident: 1,
            seq_no: 1,
            data: b"generation",
        };
        for (plan, expected) in [(previous, false), (current, true)] {
            let bytes = encode_v4(
                Ipv4Repr {
                    src_addr: plan.local4,
                    dst_addr: plan.dns_peer(),
                    next_header: IpProtocol::Icmp,
                    payload_len: request.buffer_len(),
                    hop_limit: 64,
                },
                request,
            );
            assert_eq!(echo.reply(&bytes).is_some(), expected);
        }

        let request = Icmpv6Repr::EchoRequest {
            ident: 1,
            seq_no: 1,
            data: b"generation",
        };
        for (plan, expected) in [(previous, false), (current, true)] {
            let (local, peer) = plan.v6.unwrap();
            let bytes = encode_v6(
                Ipv6Repr {
                    src_addr: local,
                    dst_addr: peer,
                    next_header: IpProtocol::Icmpv6,
                    payload_len: request.buffer_len(),
                    hop_limit: 64,
                },
                request,
            );
            assert_eq!(echo.reply(&bytes).is_some(), expected);
        }
    }

    #[test]
    fn local_mtu_feedback_accepts_transport_only_with_valid_lengths() {
        let echo = LocalEcho {
            addresses: AddressPlan::fixture(true),
            v4: true,
            v6: true,
            mtu: 1280,
        };
        let caps = ChecksumCapabilities::default();
        let ip = Ipv4Repr {
            src_addr: LOCAL_V4,
            dst_addr: Ipv4Addr::new(192, 0, 2, 1),
            next_header: IpProtocol::Udp,
            payload_len: 1400,
            hop_limit: 64,
        };
        let mut bytes = vec![0; ip.buffer_len() + ip.payload_len];
        let mut packet = Ipv4Packet::new_unchecked(bytes.as_mut_slice());
        ip.emit(&mut packet, &caps);
        packet.set_dont_frag(true);
        packet.fill_checksum();
        let payload = packet.payload_mut();
        payload[0..2].copy_from_slice(&1234u16.to_be_bytes());
        payload[2..4].copy_from_slice(&443u16.to_be_bytes());
        payload[4..6].copy_from_slice(&1400u16.to_be_bytes());
        assert!(echo.mtu_error(&bytes).is_some());
        let mut packet = Ipv4Packet::new_unchecked(bytes.as_mut_slice());
        packet.payload_mut()[4..6].copy_from_slice(&1399u16.to_be_bytes());
        assert!(echo.mtu_error(&bytes).is_none());

        let ip = Ipv6Repr {
            src_addr: LOCAL_V6,
            dst_addr: "2001:db8::1".parse().unwrap(),
            next_header: IpProtocol::Tcp,
            payload_len: 1400,
            hop_limit: 64,
        };
        let mut bytes = vec![0; ip.buffer_len() + ip.payload_len];
        let mut packet = Ipv6Packet::new_unchecked(bytes.as_mut_slice());
        ip.emit(&mut packet);
        let payload = packet.payload_mut();
        payload[0..2].copy_from_slice(&1234u16.to_be_bytes());
        payload[2..4].copy_from_slice(&443u16.to_be_bytes());
        payload[12] = 0x50;
        assert!(echo.mtu_error(&bytes).is_some());
        let mut packet = Ipv6Packet::new_unchecked(bytes.as_mut_slice());
        packet.payload_mut()[12] = 0x40;
        assert!(echo.mtu_error(&bytes).is_none());
    }

    #[test]
    fn local_ipv4_mtu_feedback_preserves_original_header_and_df() {
        let echo = LocalEcho {
            addresses: AddressPlan::fixture(true),
            v4: true,
            v6: false,
            mtu: 1280,
        };
        let data = vec![0x5a; 1400];
        let request = Icmpv4Repr::EchoRequest {
            ident: 42,
            seq_no: 7,
            data: &data,
        };
        let ip = Ipv4Repr {
            src_addr: LOCAL_V4,
            dst_addr: Ipv4Addr::new(192, 0, 2, 1),
            next_header: IpProtocol::Icmp,
            payload_len: request.buffer_len(),
            hop_limit: 64,
        };
        let mut bytes = encode_v4(ip, request);
        let mut packet = Ipv4Packet::new_unchecked(bytes.as_mut_slice());
        packet.set_dont_frag(false);
        packet.fill_checksum();
        assert!(echo.mtu_error(&bytes).is_none());
        let mut packet = Ipv4Packet::new_unchecked(bytes.as_mut_slice());
        packet.set_dont_frag(true);
        packet.fill_checksum();
        let response = echo.mtu_error(&bytes).unwrap();
        assert_eq!(response.len(), 576);
        let packet = Ipv4Packet::new_checked(response.as_slice()).unwrap();
        assert_eq!(packet.src_addr(), PEER_V4);
        assert_eq!(packet.dst_addr(), LOCAL_V4);
        assert!(packet.verify_checksum());
        let icmp = Icmpv4Packet::new_checked(packet.payload()).unwrap();
        assert_eq!(icmp.msg_type(), Icmpv4Message::DstUnreachable);
        assert_eq!(icmp.msg_code(), 4);
        assert_eq!(&packet.payload()[6..8], &1280u16.to_be_bytes());
        assert_eq!(icmp.data(), &bytes[..548]);
        assert!(icmp.verify_checksum());
        assert!(echo.mtu_error(&bytes[..bytes.len() - 1]).is_none());
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(echo.mtu_error(&bad).is_none());
        let enough = LocalEcho { mtu: 1500, ..echo };
        assert!(enough.mtu_error(&bytes).is_none());
        // Never answer an ICMP error with another ICMP error.
        let mut packet = Ipv4Packet::new_unchecked(bytes.as_mut_slice());
        let mut icmp = Icmpv4Packet::new_unchecked(packet.payload_mut());
        icmp.set_msg_type(Icmpv4Message::DstUnreachable);
        icmp.fill_checksum();
        assert!(echo.mtu_error(&bytes).is_none());
    }

    #[test]
    fn local_ipv6_mtu_feedback_is_bounded_and_has_valid_pseudo_header() {
        let echo = LocalEcho {
            addresses: AddressPlan::fixture(true),
            v4: true,
            v6: true,
            mtu: 1280,
        };
        let data = vec![0x5a; 1400];
        let request = Icmpv6Repr::EchoRequest {
            ident: 43,
            seq_no: 8,
            data: &data,
        };
        let ip = Ipv6Repr {
            src_addr: LOCAL_V6,
            dst_addr: "2001:db8::1".parse().unwrap(),
            next_header: IpProtocol::Icmpv6,
            payload_len: request.buffer_len(),
            hop_limit: 64,
        };
        let bytes = encode_v6(ip, request);
        let response = echo.mtu_error(&bytes).unwrap();
        assert_eq!(response.len(), 1280);
        let packet = Ipv6Packet::new_checked(response.as_slice()).unwrap();
        assert_eq!(packet.src_addr(), PEER_V6);
        assert_eq!(packet.dst_addr(), LOCAL_V6);
        let icmp = Icmpv6Packet::new_checked(packet.payload()).unwrap();
        assert_eq!(icmp.msg_type(), Icmpv6Message::PktTooBig);
        assert_eq!(icmp.pkt_too_big_mtu(), 1280);
        assert_eq!(icmp.payload(), &bytes[..1232]);
        assert!(icmp.verify_checksum(&PEER_V6, &LOCAL_V6));
        assert!(echo.mtu_error(&bytes[..bytes.len() - 1]).is_none());
        let disabled = LocalEcho { v6: false, ..echo };
        assert!(disabled.mtu_error(&bytes).is_none());
        let enough = LocalEcho { mtu: 1500, ..echo };
        assert!(enough.mtu_error(&bytes).is_none());
        let multicast = encode_v6(
            Ipv6Repr {
                dst_addr: "ff02::1".parse().unwrap(),
                ..ip
            },
            request,
        );
        assert!(echo.mtu_error(&multicast).is_none());
    }

    #[test]
    fn native_echo_v4_only_replies_to_the_virtual_peer() {
        let echo = LocalEcho {
            addresses: AddressPlan::fixture(true),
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
            addresses: AddressPlan::fixture(true),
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
