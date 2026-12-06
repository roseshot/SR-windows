//! Native DNS wire transport, candidate resolution and provenance.
pub(crate) mod candidates;
pub(crate) mod ecs;
pub(crate) mod provenance;
mod bootstrap;
pub(crate) mod relay;

pub(crate) use bootstrap::BootstrapResolver;
pub(crate) use ecs::DnsEcs;

use hickory_resolver::proto::op::Message;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// DNS-over-TCP framing. Do not allocate beyond the protocol's 16-bit length.
pub(crate) async fn stream_query<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &Message,
) -> io::Result<Message> {
    let bytes = request.to_vec().map_err(io::Error::other)?;
    let len = u16::try_from(bytes.len()).map_err(io::Error::other)?;
    stream.write_u16(len).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    let len = stream.read_u16().await?;
    let mut response = vec![0; usize::from(len)];
    stream.read_exact(&mut response).await?;
    Message::from_vec(&response).map_err(io::Error::other)
}
