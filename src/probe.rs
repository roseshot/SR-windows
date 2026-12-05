//! Measure a real encrypted proxy round trip, without changing the active worker.

use std::time::{Duration, Instant};

use shadowsocks::{
    config::ServerType,
    context::Context,
    relay::{socks5::Address, tcprelay::ProxyClientStream},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::Profile;

pub async fn latency(profile: Profile) -> Option<u128> {
    let config = profile.build().ok()?;
    let server = &config.server.first()?.config;
    let started = Instant::now();
    // Use the same connectivity endpoint as the upstream TCP balancer.
    // This probe deliberately bypasses local ACLs and selects exactly one node.
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let context = Context::new_shared(ServerType::Local);
        let target = Address::DomainNameAddress("detectportal.firefox.com".into(), 80);
        let mut stream = ProxyClientStream::connect(context, server, target).await?;
        stream
            .write_all(
                b"GET /success.txt HTTP/1.1\r\nHost: detectportal.firefox.com\r\nConnection: close\r\n\r\n",
            )
            .await?;
        // Bound reads even when a misconfigured server returns an unending line.
        let mut response = Vec::new();
        for _ in 0..1024 {
            let byte = stream.read_u8().await?;
            response.push(byte);
            if byte == b'\n' {
                break;
            }
        }
        Ok::<_, std::io::Error>(valid_status(&response))
    })
    .await;
    matches!(result, Ok(Ok(true))).then(|| started.elapsed().as_millis())
}

fn valid_status(line: &[u8]) -> bool {
    if !line.ends_with(b"\r\n") {
        return false;
    }
    let mut parts = line.split(|byte| *byte == b' ');
    matches!(parts.next(), Some(b"HTTP/1.0" | b"HTTP/1.1"))
        && matches!(parts.next(), Some(b"200" | b"204"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_complete_http_status_line() {
        assert!(valid_status(b"HTTP/1.1 200 OK\r\n"));
        assert!(valid_status(b"HTTP/1.0 204 No Content\r\n"));
        assert!(!valid_status(b"HTTP/1.1 500 Error\r\n"));
        assert!(!valid_status(b"HTTP/1.1 200"));
        assert!(!valid_status(b"NOTHTTP 200 OK\r\n"));
    }
}
