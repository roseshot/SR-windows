//! Direct-only bootstrap resolver implementing the official public DNS trait.
use super::candidates::{
    AnswerChain, empty_answer_failure, lookup_local_message, validated_answer,
};
use crate::route_policy::DnsFailure;
use hickory_resolver::proto::{
    op::Query,
    rr::{DNSClass, Name, RecordType, rdata::opt::ClientSubnet},
};
use shadowsocks::{dns_resolver::DnsResolve, net::ConnectOpts};
use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
};

pub(crate) struct BootstrapResolver {
    pub(crate) endpoint: SocketAddr,
    pub(crate) opts: ConnectOpts,
    pub(crate) ecs: Option<ClientSubnet>,
    pub(crate) ipv6_first: bool,
}

impl BootstrapResolver {
    async fn lookup_family(
        &self,
        name: &Name,
        record_type: RecordType,
    ) -> Result<AnswerChain, DnsFailure> {
        let mut query = Query::new();
        query.set_query_class(DNSClass::IN);
        query.set_name(name.clone());
        query.set_query_type(record_type);
        let response = lookup_local_message(&self.opts, self.endpoint, &query, self.ecs).await?;
        validated_answer(&response, &query, response.metadata.id)
    }
}

impl DnsResolve for BootstrapResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let mut name =
            Name::from_utf8(host).map_err(|err| io::Error::new(ErrorKind::InvalidInput, err))?;
        name.set_fqdn(true);
        let (v4, v6) = tokio::join!(
            self.lookup_family(&name, RecordType::A),
            self.lookup_family(&name, RecordType::AAAA),
        );
        combine_families(v4, v6, self.ipv6_first, port)
    }
}

fn combine_families(
    v4: Result<AnswerChain, DnsFailure>,
    v6: Result<AnswerChain, DnsFailure>,
    ipv6_first: bool,
    port: u16,
) -> io::Result<Vec<SocketAddr>> {
    let failure = empty_answer_failure(&v4, &v6);
    let families = if ipv6_first { [v6, v4] } else { [v4, v6] };
    let addresses: Vec<_> = families
        .into_iter()
        .filter_map(Result::ok)
        .flat_map(|chain| chain.addresses)
        .map(|(ip, _)| SocketAddr::new(ip, port))
        .collect();
    if addresses.is_empty() {
        let kind = match failure {
            DnsFailure::Timeout => ErrorKind::TimedOut,
            DnsFailure::NameNotFound | DnsFailure::NoAnswer => ErrorKind::NotFound,
            _ => ErrorKind::InvalidData,
        };
        return Err(io::Error::new(kind, format!("DNS resolution: {failure:?}")));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::op::Message;

    #[test]
    fn bootstrap_keeps_first_family_when_second_answer_is_empty() {
        // A correlated reply containing one reachable A record and one
        // unrelated A record. The latter must not become a dial target.
        let reply = Message::from_vec(&[
            0, 42, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 1, b'x', 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0,
            1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1, 1, b'y', 0, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0,
            2, 2,
        ])
        .unwrap();
        let expected = "192.0.2.1:443".parse().unwrap();
        for ipv6_first in [false, true] {
            let v4 = validated_answer(&reply, &reply.queries[0], 42);
            let addresses =
                combine_families(v4, Err(DnsFailure::NoAnswer), ipv6_first, 443).unwrap();
            assert_eq!(addresses, vec![expected]);
        }
        assert_eq!(
            combine_families(
                Err(DnsFailure::NameNotFound),
                Err(DnsFailure::NameNotFound),
                false,
                443
            )
            .unwrap_err()
            .kind(),
            ErrorKind::NotFound
        );
    }
}
