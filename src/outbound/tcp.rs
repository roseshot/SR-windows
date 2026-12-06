//! Routed TCP connection and transparent tunnel forwarding.
use super::Outbound;
use crate::{
    observe::ObservedStream,
    route_policy::{AdaptiveRouter, DecisionReason},
    routing_engine::RoutePlan,
};
use shadowsocks::{
    crypto::CipherKind,
    relay::{Address, tcprelay::utils::copy_encrypted_bidirectional},
};
use shadowsocks_service::local::net::AutoProxyClientStream;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};

pub(crate) struct Tunnel {
    stream: AutoProxyClientStream,
    method: Option<CipherKind>,
    original: Address,
    observer: Option<Arc<dyn AdaptiveRouter>>,
    epoch: u64,
}

impl Tunnel {
    pub(crate) async fn connect(outbound: &Outbound, original: Address) -> io::Result<Self> {
        let plan = Self::plan(outbound, &original).await?;
        Self::connect_plan(outbound, original, plan).await
    }

    pub(crate) async fn plan(outbound: &Outbound, original: &Address) -> io::Result<RoutePlan> {
        outbound
            .engine
            .plan(original, true, outbound.context.connect_opts_ref())
            .await
            .map_err(|failure| io::Error::other(format!("Direct DNS: {failure:?}")))
    }

    pub(crate) async fn connect_plan(
        outbound: &Outbound,
        original: Address,
        plan: RoutePlan,
    ) -> io::Result<Self> {
        let observer = outbound.engine.tunnel_observer(&original);
        let opts = outbound.context.connect_opts_ref();
        let (stream, method) = if plan.decision.is_direct() {
            let started = Instant::now();
            // Use the same official numeric dial for every authorized target.
            // A preceding failed candidate must not consume a separate
            // application-wide deadline and prevent the next from being tried.
            let result = connect_candidates(plan.targets, |target| {
                AutoProxyClientStream::connect_bypassed_with_opts(
                    outbound.context.clone(),
                    target,
                    opts,
                )
            })
            .await;
            if outbound.engine.adaptive_router().is_some()
                && (plan.decision.reason == DecisionReason::Adaptive
                    || matches!(&original, Address::SocketAddress(..)))
            {
                outbound.engine.observe_direct_dial(
                    &original,
                    result.is_ok(),
                    started.elapsed(),
                    plan.epoch,
                );
            }
            (result?, None)
        } else {
            let server = outbound.proxy.best_tcp_server();
            let target = plan
                .targets
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("No proxy target"))?;
            let stream = AutoProxyClientStream::connect_proxied_with_opts(
                outbound.context.clone(),
                &server,
                target,
                server.connect_opts_ref(),
            )
            .await?;
            (stream, Some(server.server_config().method()))
        };
        Ok(Self {
            stream,
            method,
            original,
            observer,
            epoch: plan.epoch,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }
    pub(crate) fn into_stream(self) -> AutoProxyClientStream {
        self.stream
    }

    pub(crate) async fn relay<P: AsyncRead + AsyncWrite + Unpin>(
        self,
        mut plain: P,
    ) -> io::Result<()> {
        let Self {
            mut stream,
            method,
            original,
            observer,
            epoch,
        } = self;
        if let Some(router) = observer {
            let mut observed =
                ObservedStream::new(plain, router, original, method.is_none(), epoch);
            relay(&mut observed, &mut stream, method).await
        } else {
            relay(&mut plain, &mut stream, method).await
        }
    }
}

async fn connect_candidates<T, F, Fut>(targets: Vec<Address>, mut connect: F) -> io::Result<T>
where
    F: FnMut(Address) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut last = io::Error::other("No direct candidate connected");
    for target in targets {
        match connect(target).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn relay<P: AsyncRead + AsyncWrite + Unpin, S: AsyncRead + AsyncWrite + Unpin>(
    plain: &mut P,
    shadow: &mut S,
    method: Option<CipherKind>,
) -> io::Result<()> {
    if let Some(method) = method {
        // Shadowsocks sends the destination header on its first write. Server-first
        // protocols need an empty write after a bounded wait for client data.
        let mut buffer = [0; 8192];
        match tokio::time::timeout(Duration::from_millis(500), plain.read(&mut buffer)).await {
            Ok(Ok(0)) | Err(_) => {
                // EOF before payload is still a valid TCP half-close. Send
                // the destination header, then let the official bidirectional
                // copy propagate EOF while preserving the reverse direction.
                let _ = shadow.write(&[]).await?;
            }
            Ok(Ok(n)) => shadow.write_all(&buffer[..n]).await?,
            Ok(Err(error)) => return Err(error),
        }
        copy_encrypted_bidirectional(method, shadow, plain).await?;
    } else {
        copy_bidirectional(plain, shadow).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn direct_relay_preserves_bytes_and_half_close() {
        let (mut client, mut left) = tokio::io::duplex(128);
        let (mut right, mut server) = tokio::io::duplex(128);
        let worker = tokio::spawn(async move { relay(&mut left, &mut right, None).await });
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        server.write_all(b"response").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        worker.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn direct_dial_tries_every_candidate_until_one_connects() {
        let targets: Vec<_> = (1..=8)
            .map(|n| Address::SocketAddress(SocketAddr::from(([127, 0, 0, 1], n))))
            .collect();
        let mut attempts = Vec::new();
        let connected = connect_candidates(targets.clone(), |target| {
            let success = attempts.len() == targets.len() - 1;
            attempts.push(target.clone());
            std::future::ready(if success {
                Ok(target)
            } else {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            })
        })
        .await
        .unwrap();
        assert_eq!(attempts, targets);
        assert_eq!(connected, *targets.last().unwrap());
    }

    #[tokio::test]
    async fn failed_direct_dial_preserves_last_network_error() {
        let targets = vec![Address::SocketAddress("127.0.0.1:80".parse().unwrap())];
        let error = connect_candidates(targets, |_| {
            std::future::ready(Err::<(), _>(io::Error::from(
                io::ErrorKind::ConnectionRefused,
            )))
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn encrypted_relay_keeps_reverse_direction_after_initial_eof() {
        let (mut client, mut left) = tokio::io::duplex(128);
        let (mut right, mut server) = tokio::io::duplex(128);
        let worker = tokio::spawn(async move {
            relay(&mut left, &mut right, Some(CipherKind::AES_256_GCM)).await
        });
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).await.unwrap();
        assert!(request.is_empty());
        server.write_all(b"after eof").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"after eof");
        worker.await.unwrap().unwrap();
    }
}
