//! Stateless QUIC v1/v2 client Initial observation using public Initial keys.
//! Never inspect Handshake, 0-RTT or 1-RTT packets. No traffic keys, session
//! state, packet mutation or application data are retained.

use tokio_rustls::rustls::{
    Side, SupportedCipherSuite,
    crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    quic::{Suite, Version},
};

pub(crate) struct Observation {
    pub(crate) host: Option<String>,
}

fn suite() -> Option<Suite> {
    let SupportedCipherSuite::Tls13(suite) = TLS13_AES_128_GCM_SHA256 else {
        return None;
    };
    suite.quic_suite()
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (head, tail) = input.split_at_checked(length)?;
    *input = tail;
    Some(head)
}

fn varint(input: &mut &[u8]) -> Option<u64> {
    let first = *input.first()?;
    let size = 1usize << (first >> 6);
    let bytes = take(input, size)?;
    Some(bytes[1..].iter().fold(u64::from(first & 0x3f), |v, &byte| {
        (v << 8) | u64::from(byte)
    }))
}

fn connection_id<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(take(input, 1)?[0]);
    if length > 20 {
        return None;
    }
    take(input, length)
}

/// Inspect the first client Initial in a datagram. Client datagrams carrying
/// Initial packets must be at least 1200 bytes (RFC 9000, section 14.1).
/// Packet-number reconstruction and CRYPTO reassembly across packets require
/// connection state and are intentionally not attempted here.
pub(crate) fn inspect(data: &[u8]) -> Option<Observation> {
    if data.len() < 1200 {
        return None;
    }
    let mut input = data;
    let first = take(&mut input, 1)?[0];
    let version = match (first & 0xf0, take(&mut input, 4)?) {
        (0xc0, [0, 0, 0, 1]) => Version::V1,
        (0xd0, [0x6b, 0x33, 0x43, 0xcf]) => Version::V2,
        _ => return None,
    };
    let dcid = connection_id(&mut input)?;
    connection_id(&mut input)?;
    let token_len = usize::try_from(varint(&mut input)?).ok()?;
    take(&mut input, token_len)?;
    let length = usize::try_from(varint(&mut input)?).ok()?;
    let pn_offset = data.len() - input.len();
    let packet = data.get(..pn_offset.checked_add(length)?)?;
    let keys = suite()?.keys(dcid, Side::Server, version).remote;

    // Header protection samples start four bytes past the packet-number offset.
    let sample_start = pn_offset.checked_add(4)?;
    let sample = packet.get(sample_start..sample_start.checked_add(keys.header.sample_len())?)?;
    let mut first = first;
    let mut number = [0u8; 4];
    number.copy_from_slice(packet.get(pn_offset..sample_start)?);
    keys.header
        .decrypt_in_place(sample, &mut first, &mut number)
        .ok()?;
    if first & 0x0c != 0 {
        return None;
    }
    let pn_len = usize::from(first & 3) + 1;
    let packet_number = number[..pn_len]
        .iter()
        .fold(0u64, |v, &b| (v << 8) | u64::from(b));
    let header_len = pn_offset.checked_add(pn_len)?;
    let mut header = packet.get(..header_len)?.to_vec();
    header[0] = first;
    header[pn_offset..].copy_from_slice(&number[..pn_len]);
    let mut payload = packet.get(header_len..)?.to_vec();
    let plaintext = keys
        .packet
        .decrypt_in_place(packet_number, &header, &mut payload)
        .ok()?;

    // A valid Initial tag is only packet-format evidence: the Initial keys
    // are public, so this is not peer authentication.
    Some(Observation {
        host: client_hello(plaintext),
    })
}

fn client_hello(mut frames: &[u8]) -> Option<String> {
    let mut fragments = Vec::new();
    while !frames.is_empty() {
        match varint(&mut frames)? {
            0 | 1 => {} // PADDING, PING
            kind @ (2 | 3) => {
                // ACK and ACK_ECN
                varint(&mut frames)?; // largest acknowledged
                varint(&mut frames)?; // delay
                let ranges = varint(&mut frames)?;
                varint(&mut frames)?; // first range
                for _ in 0..ranges {
                    varint(&mut frames)?; // gap
                    varint(&mut frames)?; // range
                }
                if kind == 3 {
                    for _ in 0..3 {
                        varint(&mut frames)?;
                    }
                }
            }
            6 => {
                // CRYPTO
                let offset = usize::try_from(varint(&mut frames)?).ok()?;
                let len = usize::try_from(varint(&mut frames)?).ok()?;
                let bytes = take(&mut frames, len)?;
                if !bytes.is_empty() {
                    fragments.push((offset, bytes));
                }
            }
            0x1c => {
                // Transport CONNECTION_CLOSE
                varint(&mut frames)?;
                varint(&mut frames)?;
                let len = usize::try_from(varint(&mut frames)?).ok()?;
                take(&mut frames, len)?;
            }
            _ => return None,
        }
    }
    // Assemble only the bytes already present in this packet. A gap, conflicting
    // overlap, or incomplete ClientHello produces no hostname.
    fragments.sort_unstable_by_key(|&(offset, _)| offset);
    let mut hello = Vec::new();
    for (offset, bytes) in fragments {
        if offset > hello.len() {
            return None;
        }
        let overlap = (hello.len() - offset).min(bytes.len());
        if hello[offset..offset + overlap] != bytes[..overlap] {
            return None;
        }
        hello.extend_from_slice(&bytes[overlap..]);
    }
    if *hello.first()? != 1 {
        return None;
    }
    let length = hello
        .get(1..4)?
        .iter()
        .fold(0usize, |v, &b| (v << 8) | usize::from(b));
    // Shared TLS parser also suppresses ECH outer SNI.
    super::parse_hello_sni(hello.get(4..4 + length)?).map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod sniffing_tests {
    use super::*;

    fn put_varint(out: &mut Vec<u8>, value: usize) {
        if value < 64 {
            out.push(value as u8);
        } else {
            assert!(value < 16384);
            out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
        }
    }

    fn crypto(out: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
        out.push(6);
        put_varint(out, offset);
        put_varint(out, bytes.len());
        out.extend_from_slice(bytes);
    }

    fn hello(ech: bool) -> Vec<u8> {
        let hostname = b"Example.COM";
        let mut extensions = vec![
            0,
            0,
            0,
            (hostname.len() + 5) as u8,
            0,
            (hostname.len() + 3) as u8,
            0,
            0,
            hostname.len() as u8,
        ];
        extensions.extend_from_slice(hostname);
        if ech {
            extensions.extend_from_slice(&[0xfe, 0x0d, 0, 0]);
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let size = (body.len() as u32).to_be_bytes();
        let mut handshake = vec![1, size[1], size[2], size[3]];
        handshake.extend_from_slice(&body);
        handshake
    }

    // Synthetic packets use the existing independent rustls packet-protection
    // implementation, not a duplicate cipher in the parser.
    fn packet(version: Version, frames: &[u8], pn_len: usize) -> Vec<u8> {
        let (first, wire_version) = match version {
            Version::V1 => (0xc0, [0, 0, 0, 1]),
            Version::V2 => (0xd0, [0x6b, 0x33, 0x43, 0xcf]),
            _ => unreachable!(),
        };
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = suite().unwrap().keys(&dcid, Side::Client, version).local;
        let mut header = vec![first | (pn_len as u8 - 1)];
        header.extend_from_slice(&wire_version);
        header.push(dcid.len() as u8);
        header.extend_from_slice(&dcid);
        header.extend_from_slice(&[0, 0]); // SCID length, token length
        let tag_len = keys.packet.tag_len();
        let payload_len = 1200 - header.len() - 2 - pn_len - tag_len;
        put_varint(&mut header, pn_len + payload_len + tag_len);
        let pn_offset = header.len();
        let number = 2u32.to_be_bytes();
        header.extend_from_slice(&number[4 - pn_len..]);
        let mut payload = frames.to_vec();
        payload.resize(payload_len, 0);
        let tag = keys
            .packet
            .encrypt_in_place(2, &header, &mut payload)
            .unwrap();
        header.extend_from_slice(&payload);
        header.extend_from_slice(tag.as_ref());
        let sample_start = pn_offset + 4;
        let sample = header[sample_start..sample_start + keys.header.sample_len()].to_vec();
        let (first, rest) = header.split_first_mut().unwrap();
        keys.header
            .encrypt_in_place(
                &sample,
                first,
                &mut rest[pn_offset - 1..pn_offset - 1 + pn_len],
            )
            .unwrap();
        assert_eq!(header.len(), 1200);
        header
    }

    #[test]
    fn quic_v1_and_v2_reassemble_crypto_within_one_packet() {
        let hello = hello(false);
        let mut frames = vec![1];
        crypto(&mut frames, 17, &hello[17..]);
        crypto(&mut frames, 0, &hello[..20]);
        for version in [Version::V1, Version::V2] {
            for pn_len in [1, 2, 4] {
                let datagram = packet(version, &frames, pn_len);
                assert_eq!(
                    inspect(&datagram).unwrap().host.as_deref(),
                    Some("example.com")
                );
            }
        }
    }

    #[test]
    fn quic_invalid_or_non_initial_packets_are_not_observed() {
        let mut frames = Vec::new();
        crypto(&mut frames, 0, &hello(false));
        let valid = packet(Version::V1, &frames, 2);
        let mut bad_tag = valid.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        assert!(inspect(&bad_tag).is_none());
        let mut handshake = valid.clone();
        handshake[0] = 0xe0;
        assert!(inspect(&handshake).is_none());
        let mut unknown = valid.clone();
        unknown[4] = 42;
        assert!(inspect(&unknown).is_none());
        assert!(inspect(&valid[..1199]).is_none());
        assert!(inspect(&[0; 1200]).is_none());
        let mut coalesced = valid;
        coalesced.extend_from_slice(&[0x40; 32]);
        assert_eq!(
            inspect(&coalesced).unwrap().host.as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn quic_incomplete_conflicting_and_ech_hello_yield_no_host() {
        let handshake = hello(false);
        let mut partial = Vec::new();
        crypto(&mut partial, 1, &handshake[1..]);
        assert!(
            inspect(&packet(Version::V1, &partial, 1))
                .unwrap()
                .host
                .is_none()
        );
        let mut conflict = Vec::new();
        crypto(&mut conflict, 0, &handshake);
        crypto(&mut conflict, 3, &[0xff]);
        assert!(
            inspect(&packet(Version::V1, &conflict, 1))
                .unwrap()
                .host
                .is_none()
        );
        let malformed = [6, 0, 63, 1];
        // Padding would otherwise hide a short frame, so test the frame parser directly.
        assert!(client_hello(&malformed).is_none());
        let mut ech = Vec::new();
        crypto(&mut ech, 0, &hello(true));
        assert!(
            inspect(&packet(Version::V2, &ech, 2))
                .unwrap()
                .host
                .is_none()
        );
    }
}
