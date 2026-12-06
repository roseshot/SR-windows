//! Passive first-request HTTP/1.x Host observation.
//! No request bodies, unrelated header values, paths or credentials are retained.

#[derive(Clone, Copy, Default)]
enum Phase {
    #[default]
    Method,
    TargetStart,
    Target,
    Asterisk,
    Version(usize),
    RequestCr,
    RequestLf,
    Name,
    Value,
    HeaderLf,
    EndLf,
}

#[derive(Default)]
pub(super) struct HostSniffer {
    phase: Phase,
    method_started: bool,
    name_len: usize,
    name_matches: bool,
    host_seen: bool,
    host_value: Vec<u8>,
    trailing_space: bool,
    host: Option<String>,
    pub(super) done: bool,
}

fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&byte)
}

fn hostname(value: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(value).ok()?;
    let host = match value.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            port.parse::<u16>().ok()?;
            host
        }
        Some(_) => return None,
        None => value,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty()
        || host.len() > 253
        || host.parse::<std::net::IpAddr>().is_ok()
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

impl HostSniffer {
    pub(super) fn take_host(&mut self) -> Option<String> {
        self.host.take()
    }

    fn finish(&mut self, valid: bool) {
        self.done = true;
        self.host_value = Vec::new();
        if !valid {
            self.host = None;
        }
    }

    pub(super) fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.done {
                break;
            }
            if !self.step(byte) {
                self.finish(false);
            }
        }
    }

    fn step(&mut self, byte: u8) -> bool {
        use Phase::*;
        self.phase = match self.phase {
            Method if token(byte) => {
                self.method_started = true;
                Method
            }
            Method if byte == b' ' && self.method_started => TargetStart,
            // Only origin-form and asterisk-form are interpreted. In absolute-form
            // and CONNECT, the request-target authority has different semantics.
            TargetStart if byte == b'/' => Target,
            TargetStart if byte == b'*' => Asterisk,
            Asterisk if byte == b' ' => Version(0),
            Target if byte == b' ' => Version(0),
            Target if (0x21..=0x7e).contains(&byte) => Target,
            Version(index) if index < 7 && b"HTTP/1."[index] == byte => Version(index + 1),
            Version(7) if matches!(byte, b'0' | b'1') => RequestCr,
            RequestCr if byte == b'\r' => RequestLf,
            RequestLf if byte == b'\n' => {
                self.name_matches = true;
                Name
            }
            Name if byte == b'\r' && self.name_len == 0 => EndLf,
            Name if token(byte) => {
                self.name_matches &= b"host"
                    .get(self.name_len)
                    .is_some_and(|expected| byte.to_ascii_lowercase() == *expected);
                // Only the four-byte Host name needs to be recognized.
                self.name_len = (self.name_len + 1).min(5);
                Name
            }
            Name if byte == b':' && self.name_len != 0 => {
                self.name_matches &= self.name_len == 4;
                if self.name_matches {
                    if self.host_seen {
                        return false;
                    }
                    self.host_seen = true;
                    self.trailing_space = false;
                }
                Value
            }
            Value if byte == b'\r' => {
                if self.name_matches {
                    self.host = hostname(&self.host_value);
                    self.host_value = Vec::new();
                    if self.host.is_none() {
                        return false;
                    }
                }
                HeaderLf
            }
            Value if byte == b' ' || byte == b'\t' => {
                if self.name_matches && !self.host_value.is_empty() {
                    self.trailing_space = true;
                }
                Value
            }
            Value if byte >= 0x21 && byte != 0x7f => {
                if self.name_matches {
                    // DNS name (including a root dot), colon, and decimal port.
                    // Unsupported authorities simply yield no metadata.
                    if self.trailing_space || self.host_value.len() == 260 {
                        return false;
                    }
                    self.host_value.push(byte);
                }
                Value
            }
            HeaderLf if byte == b'\n' => {
                self.name_len = 0;
                self.name_matches = true;
                Name
            }
            EndLf if byte == b'\n' => {
                self.finish(true);
                EndLf
            }
            _ => return false,
        };
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sniff(bytes: &[u8], chunk_size: usize) -> Option<String> {
        let mut sniffer = HostSniffer::default();
        for chunk in bytes.chunks(chunk_size) {
            sniffer.feed(chunk);
        }
        assert!(sniffer.done);
        assert_eq!(sniffer.host_value.capacity(), 0);
        sniffer.take_host()
    }

    #[test]
    fn fragmented_header_ignores_other_fields_and_body() {
        let mut request = b"POST /path?secret=never-retained HTTP/1.1\r\nCookie: ".to_vec();
        request.extend(std::iter::repeat_n(b'x', 100_000));
        request.extend_from_slice(
            b"\r\nhOsT:\tExample.COM.:8443 \t\r\nContent-Length: 99\r\n\r\nHost: body.invalid\r\n",
        );
        for chunk in [1, 13, 4096, request.len()] {
            assert_eq!(sniff(&request, chunk).as_deref(), Some("example.com"));
        }
    }

    #[test]
    fn ambiguous_or_unsupported_request_never_yields_host() {
        for request in [
            &b"GET / HTTP/1.1\r\nHost: first.example\r\nHost: second.example\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: example.com\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : example.com\r\n\r\n",
            b"GET http://different.example/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com:99999\r\n\r\n",
            b"GET / HTTP/1.0\r\nX-Other: value\r\n\r\n",
        ] {
            assert!(sniff(request, 1).is_none());
        }
    }

    #[test]
    fn incomplete_headers_do_not_yield_host() {
        let mut sniffer = HostSniffer::default();
        sniffer.feed(b"GET / HTTP/1.1\r\nHost: example.com\r\n");
        assert!(!sniffer.done);
    }
}
