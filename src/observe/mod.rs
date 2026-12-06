//! Passive observation of the native inbound stream; no payload rewriting.
use crate::route_policy::AdaptiveRouter;
use shadowsocks::relay::Address;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

mod http_host;
pub(crate) mod quic_initial;

/// Bounded, passive observation of the original stream. No TLS termination or mutation.
pub(crate) struct ObservedStream<T> {
    inner: T,
    router: Arc<dyn AdaptiveRouter>,
    target: Address,
    direct: bool,
    sniffer: ProtocolSniffer,
    epoch: u64,
    up: u64,
    down: u64,
}

impl<T> ObservedStream<T> {
    pub(crate) fn new(
        inner: T,
        router: Arc<dyn AdaptiveRouter>,
        target: Address,
        direct: bool,
        epoch: u64,
    ) -> Self {
        Self {
            inner,
            router,
            target,
            direct,
            sniffer: ProtocolSniffer::default(),
            epoch,
            up: 0,
            down: 0,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ObservedStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            let bytes = &buf.filled()[start..];
            self.up = self.up.saturating_add(bytes.len() as u64);
            self.sniffer.feed(bytes);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ObservedStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            self.down = self.down.saturating_add(n as u64);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<T> Drop for ObservedStream<T> {
    fn drop(&mut self) {
        self.router.observe_tunnel(
            &self.target,
            self.direct,
            self.sniffer.host(),
            self.up,
            self.down,
            self.epoch,
        );
    }
}

// Pick one parser from the initial client bytes; never inspect subsequent
// requests or application records. Drop parser storage as soon as it finishes.
#[derive(Default)]
enum ProtocolSniffer {
    #[default]
    Initial,
    Tls(ClientHelloSniffer),
    Http(http_host::HostSniffer),
    Done(Option<String>),
}

impl ProtocolSniffer {
    fn host(&self) -> Option<&str> {
        if let Self::Done(host) = self {
            host.as_deref()
        } else {
            None
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        if matches!(self, Self::Initial) {
            let Some(&first) = bytes.first() else {
                return;
            };
            *self = match first {
                22 => Self::Tls(ClientHelloSniffer::default()),
                b'A'..=b'Z' => Self::Http(http_host::HostSniffer::default()),
                _ => Self::Done(None),
            };
        }
        match self {
            Self::Tls(parser) => {
                parser.feed(bytes);
                if parser.done {
                    *self = Self::Done(parser.sni.take());
                }
            }
            Self::Http(parser) => {
                parser.feed(bytes);
                if parser.done {
                    *self = Self::Done(parser.take_host());
                }
            }
            _ => {}
        }
    }
}

// Only bounded handshake bytes are collected, never application records.
// The stream is forwarded unchanged; a parser failure has no transport effect.
// TLS ClientHello field widths bound the handshake: header, version/random,
// session ID, cipher suites, compression methods and extensions.
const MAX_HELLO: usize = 4 + 34 + 1 + 32 + 2 + 65_534 + 1 + 255 + 2 + 65_535;

#[derive(Default)]
struct ClientHelloSniffer {
    header: [u8; 5],
    header_len: usize,
    remaining: usize,
    hello: Vec<u8>,
    target: Option<usize>,
    done: bool,
    sni: Option<String>,
}

impl ClientHelloSniffer {
    fn finish(&mut self) {
        self.done = true;
        self.hello = Vec::new();
    }

    fn feed(&mut self, mut bytes: &[u8]) {
        while !self.done && !bytes.is_empty() {
            if self.remaining == 0 {
                let n = (5 - self.header_len).min(bytes.len());
                self.header[self.header_len..self.header_len + n].copy_from_slice(&bytes[..n]);
                self.header_len += n;
                bytes = &bytes[n..];
                if self.header[0] != 22 {
                    self.finish();
                    return;
                }
                if self.header_len < 5 {
                    return;
                }
                self.remaining = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                self.header_len = 0;
                if self.header[1] != 3
                    || self.header[2] > 4
                    || self.remaining == 0
                    || self.remaining > 16384
                {
                    self.finish();
                    return;
                }
            }
            let limit = self.target.unwrap_or(4);
            let n = (limit - self.hello.len())
                .min(self.remaining)
                .min(bytes.len());
            self.hello.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            self.remaining -= n;
            if self.target.is_none() && self.hello.len() == 4 {
                let length = 4
                    + (usize::from(self.hello[1]) << 16)
                    + (usize::from(self.hello[2]) << 8)
                    + usize::from(self.hello[3]);
                if self.hello[0] != 1 || !(4..=MAX_HELLO).contains(&length) {
                    self.finish();
                    return;
                }
                self.target = Some(length);
            }
            if self.target == Some(self.hello.len()) {
                self.sni = parse_hello_sni(&self.hello[4..]).map(str::to_ascii_lowercase);
                self.finish();
            }
        }
    }
}

fn parse_hello_sni(mut hello: &[u8]) -> Option<&str> {
    fn take<'a>(p: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (a, b) = p.split_at_checked(n)?;
        *p = b;
        Some(a)
    }
    fn number(p: &mut &[u8], n: usize) -> Option<usize> {
        Some(
            take(p, n)?
                .iter()
                .fold(0usize, |v, b| (v << 8) | usize::from(*b)),
        )
    }
    fn vector<'a>(p: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let len = number(p, n)?;
        take(p, len)
    }
    take(&mut hello, 34)?;
    vector(&mut hello, 1)?;
    vector(&mut hello, 2)?;
    vector(&mut hello, 1)?;
    let mut extensions = vector(&mut hello, 2)?;
    if !hello.is_empty() {
        return None;
    }
    let mut hostname = None;
    let mut seen_sni = false;
    while !extensions.is_empty() {
        let kind = number(&mut extensions, 2)?;
        let mut extension = vector(&mut extensions, 2)?;
        if kind == 0xfe0d {
            return None;
        }
        if kind == 0 {
            if seen_sni {
                return None;
            }
            seen_sni = true;
            let mut names = vector(&mut extension, 2)?;
            if !extension.is_empty() {
                return None;
            }
            while !names.is_empty() {
                let name_type = number(&mut names, 1)?;
                let name = vector(&mut names, 2)?;
                if name_type == 0 {
                    let name = std::str::from_utf8(name).ok()?;
                    if name.is_empty()
                        || name.len() > 253
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                    {
                        return None;
                    }
                    if hostname.is_some() {
                        return None;
                    }
                    hostname = Some(name);
                }
            }
        }
    }
    hostname
}

#[cfg(test)]
mod sniffing_tests {
    use super::*;

    fn hello(ech: bool, padding: usize) -> Vec<u8> {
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
        if padding != 0 {
            extensions.extend_from_slice(&[0, 21]);
            extensions.extend_from_slice(&(padding as u16).to_be_bytes());
            extensions.resize(extensions.len() + padding, 0);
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

    fn record(handshake: &[u8]) -> Vec<u8> {
        let mut bytes = vec![22, 3, 3];
        bytes.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        bytes.extend_from_slice(handshake);
        bytes
    }

    #[derive(Default)]
    struct ResetObserver {
        epoch: std::sync::atomic::AtomicU64,
        feedback: std::sync::atomic::AtomicU64,
    }

    impl AdaptiveRouter for ResetObserver {
        fn bypass(&self, _: &Address) -> Option<bool> {
            Some(false)
        }
        fn learning_epoch(&self) -> u64 {
            self.epoch.load(std::sync::atomic::Ordering::Relaxed)
        }
        fn reset_learning(&self) -> bool {
            self.epoch
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            true
        }
        fn observe_tunnel(
            &self,
            _: &Address,
            _: bool,
            _: Option<&str>,
            _: u64,
            _: u64,
            epoch: u64,
        ) {
            if epoch == self.learning_epoch() {
                self.feedback
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    #[tokio::test]
    async fn reset_discards_old_feedback_without_interrupting_stream() {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let observer = Arc::new(ResetObserver::default());
        let target = Address::DomainNameAddress("example.invalid".into(), 443);
        let (stream, mut peer) = tokio::io::duplex(64);
        let epoch = observer.learning_epoch();
        let mut observed =
            ObservedStream::new(stream, observer.clone(), target.clone(), false, epoch);
        peer.write_all(b"before").await.unwrap();
        let mut bytes = [0; 6];
        observed.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"before");
        assert!(observer.reset_learning());
        observed.write_all(b"after").await.unwrap();
        let mut bytes = [0; 5];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"after");
        drop(observed);
        assert_eq!(observer.feedback.load(Ordering::Relaxed), 0);
        let (stream, _) = tokio::io::duplex(64);
        drop(ObservedStream::new(
            stream,
            observer.clone(),
            target.clone(),
            false,
            epoch,
        ));
        assert_eq!(observer.feedback.load(Ordering::Relaxed), 0);
        let (stream, _) = tokio::io::duplex(64);
        drop(ObservedStream::new(
            stream,
            observer.clone(),
            target,
            false,
            observer.learning_epoch(),
        ));
        assert_eq!(observer.feedback.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn protocol_selection_reports_only_the_first_complete_host() {
        let mut sniffer = ProtocolSniffer::default();
        sniffer.feed(b"");
        sniffer.feed(b"GET / HTTP/1.1\r\nHost: Example.COM:80\r\n");
        assert!(sniffer.host().is_none());
        sniffer.feed(b"\r\nGET / HTTP/1.1\r\nHost: other.invalid\r\n\r\n");
        assert_eq!(sniffer.host(), Some("example.com"));
        let mut sniffer = ProtocolSniffer::default();
        for byte in record(&hello(false, 0)) {
            sniffer.feed(&[byte]);
        }
        assert_eq!(sniffer.host(), Some("example.com"));
        let mut sniffer = ProtocolSniffer::default();
        sniffer.feed(&record(&hello(true, 0)));
        assert!(sniffer.host().is_none());
    }

    #[test]
    fn reconstructs_records_and_tcp_fragments_and_releases_buffer() {
        let handshake = hello(false, 0);
        let mut bytes = record(&handshake[..2]);
        bytes.extend(record(&handshake[2..17]));
        bytes.extend(record(&handshake[17..]));
        bytes.extend_from_slice(&[23, 3, 3, 0, 1, 42]);
        let mut sniffer = ClientHelloSniffer::default();
        for byte in bytes {
            sniffer.feed(&[byte]);
        }
        assert_eq!(sniffer.sni.as_deref(), Some("example.com"));
        assert!(sniffer.done);
        assert_eq!(sniffer.hello.capacity(), 0);
    }

    #[test]
    fn large_hello_across_many_records_is_observed() {
        let handshake = hello(false, 5000);
        assert!(handshake.len() > 4096);
        let mut sniffer = ClientHelloSniffer::default();
        for chunk in handshake.chunks(64) {
            sniffer.feed(&record(chunk));
        }
        assert_eq!(sniffer.sni.as_deref(), Some("example.com"));
        assert!(sniffer.done);
        assert_eq!(sniffer.hello.capacity(), 0);
    }

    #[test]
    fn ech_oversized_and_non_tls_never_produce_sni() {
        for bytes in [
            record(&hello(true, 0)),
            record(&[1, 0xff, 0xff, 0xff]),
            b"GET / HTTP/1.1".to_vec(),
        ] {
            let mut sniffer = ClientHelloSniffer::default();
            sniffer.feed(&bytes);
            assert!(sniffer.done);
            assert!(sniffer.sni.is_none());
        }
    }
}
