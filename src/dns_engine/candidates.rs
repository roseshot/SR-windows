//! Resolve authorized direct domain destinations using only the selected local resolver.
//!
//! Responses are untrusted candidates, not authenticated DNS data. Never query the
//! proxy resolver to compare results or re-resolve the selected numerical destination.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use hickory_resolver::proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, RecordType,
        rdata::opt::{ClientSubnet, EdnsOption},
    },
};
use shadowsocks::{net::ConnectOpts, relay::Address};
use tokio::sync::Mutex as AsyncMutex;

use super::stream_query;
use crate::{route_policy::DnsFailure, routing_engine::Engine};

const UDP_TIMEOUT: Duration = Duration::from_millis(350);

// Retained cache entries, not a limit on concurrent resolution.
const CAPACITY: usize = 1024;
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(1200);
const RETRY_SUPPRESSION: Duration = Duration::from_secs(3);

type CacheKey = (String, SocketAddr, bool);
// Only a bounded decision bit is cached, not the alias names. ACL is immutable
// within the Silvroute service generation.
type Answer = Result<(Vec<IpAddr>, bool), DnsFailure>;

pub(crate) struct ResolvedCandidates {
    pub(crate) addresses: Vec<SocketAddr>,
    pub(crate) proxy_alias: bool,
}

pub(crate) struct AnswerChain {
    pub(crate) addresses: Vec<(IpAddr, u32)>,
    aliases: Vec<Name>,
    alias_ttl: u32,
}

impl AnswerChain {
    pub(crate) fn proxy_alias(&self, context: &Engine) -> bool {
        self.aliases.iter().any(|name| {
            let ascii = name.to_ascii();
            let host = ascii.trim_end_matches('.').to_ascii_lowercase();
            context.explicit_proxy_rule(&Address::DomainNameAddress(host, 0)) == Some(true)
        })
    }
}
type Slot = Arc<AsyncMutex<Option<Entry>>>;

struct Entry {
    answer: Answer,
    expires: Instant,
}

#[derive(Default)]
pub(crate) struct CandidateCache {
    entries: Mutex<HashMap<CacheKey, Slot>>,
}

impl CandidateCache {
    fn slot(&self, key: CacheKey) -> Result<Slot, DnsFailure> {
        let mut entries = self.entries.lock().map_err(|_| DnsFailure::Unavailable)?;
        // Clone an existing slot before pruning so the requested key is
        // protected even if its cached result has expired.
        let existing = entries.get(&key).cloned();
        let retained = CAPACITY - usize::from(existing.is_none());
        if entries.len() > retained {
            let now = Instant::now();
            entries.retain(|_, slot| {
                Arc::strong_count(slot) > 1
                    || slot.try_lock().map_or(true, |entry| {
                        entry.as_ref().is_some_and(|entry| entry.expires > now)
                    })
            });
            if entries.len() > retained {
                // Retention pressure may remove completed results, never a
                // live query or waiter. Sort once even after a large burst.
                let mut victims: Vec<_> = entries
                    .iter()
                    .filter_map(|(key, slot)| {
                        if Arc::strong_count(slot) != 1 {
                            return None;
                        }
                        let entry = slot.try_lock().ok()?;
                        Some((entry.as_ref()?.expires, key.clone()))
                    })
                    .collect();
                victims.sort_unstable_by_key(|(expires, _)| *expires);
                for (_, key) in victims.into_iter().take(entries.len() - retained) {
                    entries.remove(&key);
                }
            }
        }
        if let Some(slot) = existing {
            return Ok(slot);
        }
        // Always register an in-flight key, including when every retained
        // slot is active. The next lookup can share this resolution, and
        // completed results become eligible for pruning after callers leave.
        let slot = Arc::new(AsyncMutex::new(None));
        entries.insert(key, slot.clone());
        Ok(slot)
    }

    // The cache key excludes destination port: DNS A/AAAA answers are independent
    // of it. Alias decisions are valid within the immutable routing generation.
    pub(crate) async fn select_at(
        &self,
        context: &Engine,
        target: &Address,
        opts: &ConnectOpts,
        local: SocketAddr,
        allow_local: bool,
    ) -> Result<ResolvedCandidates, DnsFailure> {
        let Address::DomainNameAddress(host, port) = target else {
            return Err(DnsFailure::InvalidName);
        };
        let mut name = Name::from_utf8(host).map_err(|_| DnsFailure::InvalidName)?;
        name.set_fqdn(true);
        let key = (name.to_ascii().to_ascii_lowercase(), local, allow_local);
        let slot = self.slot(key)?;
        // Per-key singleflight; cancellation releases the slot lock. Waiting
        // for the shared result is not a separate network operation and must
        // not fail solely because another caller owns the slot.
        let mut entry = slot.lock().await;
        let now = Instant::now();
        let (answer, proxy_alias) =
            if let Some(cached) = entry.as_ref().filter(|cached| cached.expires > now) {
                context.observe_candidate_cache(if cached.answer.is_ok() {
                    crate::route_policy::CandidateCacheEvent::PositiveHit
                } else {
                    crate::route_policy::CandidateCacheEvent::NegativeHit
                });
                cached.answer.clone()
            } else {
                context.observe_candidate_cache(crate::route_policy::CandidateCacheEvent::Miss);
                let ecs = context.dns_ecs().direct;
                let (a, aaaa) = tokio::join!(
                    tokio::time::timeout(
                        LOOKUP_TIMEOUT,
                        lookup_direct(opts, local, &name, RecordType::A, ecs)
                    ),
                    tokio::time::timeout(
                        LOOKUP_TIMEOUT,
                        lookup_direct(opts, local, &name, RecordType::AAAA, ecs)
                    ),
                );
                let a = a.unwrap_or(Err(DnsFailure::Timeout));
                let aaaa = aaaa.unwrap_or(Err(DnsFailure::Timeout));
                let failure = empty_answer_failure(&a, &aaaa);
                let had_addresses = a
                    .iter()
                    .chain(aaaa.iter())
                    .any(|chain| !chain.addresses.is_empty());
                // A Proxy rule on either validated A/AAAA CNAME chain wins.
                // Do not allow an inconsistent family to authorize direct access.
                let proxy_alias = a
                    .iter()
                    .chain(aaaa.iter())
                    .any(|chain| chain.proxy_alias(context));
                let mut seen = HashSet::new();
                // An alias-only answer in the other family can force proxy too.
                let mut ttl = a
                    .iter()
                    .chain(aaaa.iter())
                    .fold(u64::from(u32::MAX), |ttl, chain| {
                        ttl.min(u64::from(chain.alias_ttl))
                    });
                let mut addresses = Vec::new();
                // Keep every eligible distinct address in the DNS response.
                for family in [a, aaaa].into_iter().filter_map(Result::ok) {
                    for (ip, record_ttl) in family.addresses {
                        let eligible = if allow_local && !proxy_alias {
                            ordinary_candidate(ip)
                        } else {
                            public_candidate(ip)
                        };
                        if !eligible {
                            continue;
                        }
                        ttl = ttl.min(u64::from(record_ttl));
                        if seen.insert(ip) {
                            addresses.push(ip);
                        }
                    }
                }
                let answer = if addresses.is_empty() {
                    Err(if had_addresses {
                        DnsFailure::PolicyFiltered
                    } else {
                        failure
                    })
                } else {
                    Ok((addresses, proxy_alias))
                };
                // Short retry suppression, not an authoritative NXDOMAIN cache.
                let lifetime = if answer.is_ok() {
                    Duration::from_secs(ttl)
                } else {
                    RETRY_SUPPRESSION
                };
                *entry = (lifetime != Duration::ZERO).then(|| Entry {
                    answer: answer.clone(),
                    expires: Instant::now() + lifetime,
                });
                answer
            }?;
        drop(entry);
        let mut candidates: Vec<_> = answer
            .into_iter()
            .map(|ip| SocketAddr::new(ip, *port))
            .collect();
        if context.ipv6_first() {
            candidates.sort_by_key(|address| address.is_ipv4());
        }
        Ok(ResolvedCandidates {
            addresses: candidates,
            proxy_alias,
        })
    }
}

async fn lookup_direct(
    opts: &ConnectOpts,
    local: SocketAddr,
    name: &Name,
    record_type: RecordType,
    ecs: Option<ClientSubnet>,
) -> Result<AnswerChain, DnsFailure> {
    let mut query = Query::new();
    query.set_name(name.clone());
    query.set_query_class(DNSClass::IN);
    query.set_query_type(record_type);
    let answer = lookup_local_message(opts, local, &query, ecs).await?;
    // Transport correlation has already been checked against the request ID.
    validated_answer(&answer, &query, answer.metadata.id)
}

/// Shared local DNS transport for candidate selection, bootstrap and relay.
/// The caller has selected this endpoint before starting the query.
pub(crate) async fn lookup_local_message(
    opts: &ConnectOpts,
    local: SocketAddr,
    query: &Query,
    ecs: Option<ClientSubnet>,
) -> Result<Message, DnsFailure> {
    let request = dns_query(query, ecs);

    // Match the upstream resolver's UDP-first transport policy. A connected
    // socket restricts the response peer; the DNS ID and question are checked
    // before accepting a response. Truncation/transport failure retries only
    // the very same endpoint using TCP, never the other DNS source.
    let udp = tokio::time::timeout(UDP_TIMEOUT, async {
        let socket: tokio::net::UdpSocket =
            shadowsocks::net::UdpSocket::connect_with_opts(&local, opts)
                .await
                .ok()?
                .into();
        let bytes = request.to_vec().ok()?;
        socket.send(&bytes).await.ok()?;
        let mut buffer = [0u8; 512];
        let size = socket.recv(&mut buffer).await.ok()?;
        if size < 12 || size == buffer.len() || buffer[2] & 0x02 != 0 {
            return None;
        }
        let answer = Message::from_vec(&buffer[..size]).ok()?;
        correlated_response(answer, query, request.metadata.id).ok()
    })
    .await
    .ok()
    .flatten();
    if let Some(answer) = udp {
        // Valid DNS errors are returned without issuing another query.
        return Ok(answer);
    }
    // Match the upstream DNS client's TCP timeout. Candidate callers retain
    // their existing shorter overall lookup deadline.
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = shadowsocks::net::TcpStream::connect_with_opts(&local, opts)
            .await
            .map_err(|_| DnsFailure::Unavailable)?;
        let answer = stream_query(&mut stream, &request)
            .await
            .map_err(|_| DnsFailure::Unavailable)?;
        correlated_response(answer, query, request.metadata.id)
    })
    .await
    .unwrap_or(Err(DnsFailure::Timeout))
}

/// Construct the outgoing query for the already selected source.
pub(crate) fn dns_query(query: &Query, ecs: Option<ClientSubnet>) -> Message {
    let mut request = Message::query();
    request.metadata.id = rand::random();
    request.metadata.recursion_desired = true;
    request.add_query(query.clone());
    if let Some(subnet) = ecs {
        let mut edns = Edns::new();
        // Match the existing upstream UDP receive buffer; larger answers
        // can still use TCP through the same resolver.
        edns.set_max_payload(512);
        edns.options_mut().insert(EdnsOption::Subnet(subnet));
        request.set_edns(edns);
    }
    request
}

/// All consumers use the same complete transaction checks before accepting
/// a response, whether it came from UDP or TCP.
fn matches_response(response: &Message, query: &Query, id: u16) -> bool {
    response.metadata.id == id
        && response.metadata.message_type == MessageType::Response
        && response.metadata.op_code == OpCode::Query
        && !response.metadata.truncation
        && response.queries.as_slice() == std::slice::from_ref(query)
}

/// Validate the reply to the actual outbound transaction before rewriting its ID.
pub(crate) fn correlated_response(
    response: Message,
    query: &Query,
    id: u16,
) -> Result<Message, DnsFailure> {
    if !matches_response(&response, query, id) {
        return Err(DnsFailure::InvalidResponse);
    }
    Ok(response)
}

// Keep response errors separate from transport failure and rejected answer data.
pub(crate) fn validated_answer(
    message: &Message,
    query: &Query,
    id: u16,
) -> Result<AnswerChain, DnsFailure> {
    if query.query_class() != DNSClass::IN
        || !matches!(query.query_type(), RecordType::A | RecordType::AAAA)
        || !matches_response(message, query, id)
    {
        return Err(DnsFailure::InvalidResponse);
    }
    match message.metadata.response_code {
        ResponseCode::NoError => {
            answer_chain(message, query, id).ok_or(DnsFailure::InvalidResponse)
        }
        ResponseCode::NXDomain => Err(DnsFailure::NameNotFound),
        _ => Err(DnsFailure::ServerFailure),
    }
}

// A usable family still wins. If neither has addresses, report a temporary
// failure before an empty answer; NXDOMAIN requires both families to agree.
pub(crate) fn empty_answer_failure(
    a: &Result<AnswerChain, DnsFailure>,
    aaaa: &Result<AnswerChain, DnsFailure>,
) -> DnsFailure {
    let errors = [a.as_ref().err().copied(), aaaa.as_ref().err().copied()];
    for failure in [
        DnsFailure::InvalidResponse,
        DnsFailure::ServerFailure,
        DnsFailure::Timeout,
        DnsFailure::Unavailable,
    ] {
        if errors.contains(&Some(failure)) {
            return failure;
        }
    }
    if errors == [Some(DnsFailure::NameNotFound); 2] {
        DnsFailure::NameNotFound
    } else {
        DnsFailure::NoAnswer
    }
}

pub(crate) fn answer_chain(message: &Message, query: &Query, id: u16) -> Option<AnswerChain> {
    if query.query_class() != DNSClass::IN
        || !matches!(query.query_type(), RecordType::A | RecordType::AAAA)
        || !matches_response(message, query, id)
        || message.metadata.response_code != ResponseCode::NoError
    {
        return None;
    }
    // Index owners once. Follow only records reachable from the question,
    // rejecting actual cycles and conflicts rather than imposing a hop limit.
    // The input is a finite DNS message; no additional queries are issued.
    let mut by_owner = HashMap::<&Name, Vec<_>>::new();
    for record in &message.answers {
        if record.dns_class == DNSClass::IN {
            by_owner.entry(&record.name).or_default().push(record);
        }
    }
    let mut owner = query.name().clone();
    let mut visited = HashSet::new();
    let mut ttl = u32::MAX;
    let mut aliases = Vec::new();
    loop {
        if !visited.insert(owner.clone()) {
            return None;
        }
        let mut next: Option<Name> = None;
        let mut addresses = Vec::new();
        let mut has_address = false;
        for record in by_owner.get(&owner).into_iter().flatten() {
            match &record.data {
                RData::CNAME(alias) => {
                    if next.as_ref().is_some_and(|name| name != &alias.0) {
                        return None;
                    }
                    next = Some(alias.0.clone());
                    ttl = ttl.min(record.ttl);
                }
                RData::A(ip) => {
                    has_address = true;
                    if query.query_type() == RecordType::A {
                        addresses.push((IpAddr::V4(Ipv4Addr::from(*ip)), record.ttl));
                    }
                }
                RData::AAAA(ip) => {
                    has_address = true;
                    if query.query_type() == RecordType::AAAA {
                        addresses.push((IpAddr::V6(Ipv6Addr::from(*ip)), record.ttl));
                    }
                }
                _ => {}
            }
        }
        if let Some(alias) = next {
            if has_address {
                return None;
            }
            aliases.push(alias.clone());
            owner = alias;
        } else {
            // Keep wire order while merging duplicate addresses by the
            // shortest record or alias TTL, including a zero TTL.
            let mut positions = HashMap::<IpAddr, usize>::new();
            let mut unique: Vec<(IpAddr, u32)> = Vec::new();
            for (ip, record_ttl) in addresses {
                let expires = record_ttl.min(ttl);
                if let Some(&index) = positions.get(&ip) {
                    unique[index].1 = unique[index].1.min(expires);
                } else {
                    positions.insert(ip, unique.len());
                    unique.push((ip, expires));
                }
            }
            return Some(AnswerChain {
                addresses: unique,
                aliases,
                alias_ttl: ttl,
            });
        }
    }
}

// Explicit Direct rules already authorize local unicast destinations.
fn ordinary_candidate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 224
        }
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
    }
}

fn public_candidate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_broadcast()
                && !ip.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 198 && (18..=19).contains(&b))
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // Restrict to global unicast; exclude documentation and mapped addresses.
            segments[0] & 0xe000 == 0x2000 && !(segments[0] == 0x2001 && segments[1] == 0xdb8)
        }
    }
}

#[cfg(test)]
mod candidate_tests {
    use super::*;

    #[tokio::test]
    async fn same_key_shares_slot_and_live_slots_are_not_evicted() {
        let cache = CandidateCache::default();
        let resolver = "127.0.0.1:53".parse().unwrap();
        let key = ("example.com.".to_owned(), resolver, false);
        let first = cache.slot(key.clone()).unwrap();
        let second = cache.slot(key.clone()).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let mut guard = first.lock().await;
        *guard = Some(Entry {
            answer: Ok((vec!["1.1.1.1".parse().unwrap()], false)),
            expires: Instant::now() + Duration::from_secs(60),
        });
        assert!(second.try_lock().is_err());
        drop(guard);
        assert!(second.lock().await.as_ref().unwrap().answer.is_ok());
        let local = cache.slot((key.0.clone(), resolver, true)).unwrap();
        assert!(!Arc::ptr_eq(&first, &local));
        let other = cache
            .slot((key.0, "127.0.0.2:53".parse().unwrap(), false))
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &other));
    }

    #[tokio::test]
    async fn retention_pressure_never_splits_live_queries() {
        let cache = CandidateCache::default();
        let resolver = "127.0.0.1:53".parse().unwrap();
        let mut live = Vec::new();
        for index in 0..(CAPACITY + 2) {
            let key = (format!("n{index}.invalid."), resolver, false);
            let slot = cache.slot(key.clone()).unwrap();
            *slot.lock().await = Some(Entry {
                answer: Ok((vec!["1.1.1.1".parse().unwrap()], false)),
                expires: Instant::now() + Duration::from_secs(60),
            });
            assert!(Arc::ptr_eq(&slot, &cache.slot(key).unwrap()));
            live.push(slot);
        }
        assert_eq!(cache.entries.lock().unwrap().len(), CAPACITY + 2);
        for (index, slot) in live.iter().enumerate() {
            let key = (format!("n{index}.invalid."), resolver, false);
            assert!(Arc::ptr_eq(slot, &cache.slot(key).unwrap()));
        }
        // Completed inactive results can be reclaimed without affecting any
        // remaining active key or denying the new request.
        live.truncate(2);
        let key = ("new.invalid.".to_owned(), resolver, false);
        let new = cache.slot(key.clone()).unwrap();
        assert!(new.lock().await.is_none());
        assert!(Arc::ptr_eq(&new, &cache.slot(key).unwrap()));
        assert_eq!(cache.entries.lock().unwrap().len(), CAPACITY);
        for (index, slot) in live.iter().enumerate() {
            let key = (format!("n{index}.invalid."), resolver, false);
            assert!(Arc::ptr_eq(slot, &cache.slot(key).unwrap()));
        }
    }

    #[tokio::test]
    async fn waiting_for_shared_result_does_not_create_a_dns_failure() {
        let cache = CandidateCache::default();
        let endpoint = "127.0.0.1:53".parse().unwrap();
        let target = Address::DomainNameAddress("shared.invalid".into(), 443);
        let slot = cache
            .slot(("shared.invalid.".into(), endpoint, false))
            .unwrap();
        let mut guard = slot.lock().await;
        let context = Engine::new(None, None, Default::default(), false);
        let opts = ConnectOpts::default();
        let publish = async move {
            // Cross the former waiter-only deadline while the original
            // operation owns the slot. No network query is needed here.
            tokio::time::sleep(LOOKUP_TIMEOUT + Duration::from_millis(300)).await;
            *guard = Some(Entry {
                answer: Ok((vec!["1.1.1.1".parse().unwrap()], false)),
                expires: Instant::now() + Duration::from_secs(60),
            });
        };
        let (result, ()) = tokio::join!(
            cache.select_at(&context, &target, &opts, endpoint, false),
            publish
        );
        let result = result.unwrap();
        assert_eq!(result.addresses, vec!["1.1.1.1:443".parse().unwrap()]);
        assert!(!result.proxy_alias);
    }

    fn wire_name(name: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for label in name.split('.') {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes
    }

    fn response(records: &[(&str, u16, u32, Vec<u8>)]) -> Message {
        let mut bytes = vec![0, 42, 0x81, 0x80, 0, 1];
        bytes.extend_from_slice(&(records.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes.extend(wire_name("target.invalid"));
        bytes.extend_from_slice(&[0, 1, 0, 1]);
        for (name, kind, ttl, data) in records {
            bytes.extend(wire_name(name));
            bytes.extend_from_slice(&kind.to_be_bytes());
            bytes.extend_from_slice(&[0, 1]);
            bytes.extend_from_slice(&ttl.to_be_bytes());
            bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
            bytes.extend(data);
        }
        Message::from_vec(&bytes).unwrap()
    }

    #[test]
    fn response_errors_and_empty_families_remain_distinct() {
        let mut message = response(&[]);
        let query = message.queries[0].clone();
        assert!(
            validated_answer(&message, &query, 42)
                .unwrap()
                .addresses
                .is_empty()
        );
        message.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(
            validated_answer(&message, &query, 42).err(),
            Some(DnsFailure::NameNotFound)
        );
        message.metadata.response_code = ResponseCode::ServFail;
        assert_eq!(
            validated_answer(&message, &query, 42).err(),
            Some(DnsFailure::ServerFailure)
        );
        assert_eq!(
            validated_answer(&message, &query, 43).err(),
            Some(DnsFailure::InvalidResponse)
        );
        assert_eq!(
            empty_answer_failure(
                &Err(DnsFailure::NameNotFound),
                &Err(DnsFailure::NameNotFound)
            ),
            DnsFailure::NameNotFound
        );
        assert_eq!(
            empty_answer_failure(&Err(DnsFailure::NameNotFound), &Err(DnsFailure::Timeout)),
            DnsFailure::Timeout
        );
        let empty = response(&[]);
        let valid = validated_answer(&empty, &empty.queries[0], 42);
        assert_eq!(
            empty_answer_failure(&valid, &Err(DnsFailure::NameNotFound)),
            DnsFailure::NoAnswer
        );
    }

    #[test]
    fn cname_chain_uses_only_terminal_reachable_addresses_and_alias_ttl() {
        let message = response(&[
            ("unrelated.invalid", 1, 1, vec![8, 8, 8, 8]),
            ("target.invalid", 5, 12, wire_name("alias.invalid")),
            ("alias.invalid", 5, 8, wire_name("final.invalid")),
            ("final.invalid", 1, 60, vec![1, 2, 3, 4]),
        ]);
        let query = &message.queries[0];
        let chain = answer_chain(&message, query, 42).unwrap();
        assert_eq!(chain.addresses, vec![("1.2.3.4".parse().unwrap(), 8)]);
        assert_eq!(
            chain.aliases.iter().map(Name::to_ascii).collect::<Vec<_>>(),
            vec!["alias.invalid.", "final.invalid."]
        );
        assert!(answer_chain(&message, query, 43).is_none());
    }

    #[test]
    fn cname_conflicts_cycles_and_alias_address_data_are_rejected() {
        let alias = ("target.invalid", 5, 30, wire_name("alias.invalid"));
        for records in [
            vec![
                alias.clone(),
                ("target.invalid", 5, 30, wire_name("other.invalid")),
            ],
            vec![
                alias.clone(),
                ("alias.invalid", 5, 30, wire_name("target.invalid")),
            ],
            vec![alias.clone(), ("target.invalid", 1, 30, vec![1, 2, 3, 4])],
        ] {
            let message = response(&records);
            assert!(answer_chain(&message, &message.queries[0], 42).is_none());
        }
        let message = response(&[alias]);
        assert!(
            answer_chain(&message, &message.queries[0], 42)
                .unwrap()
                .addresses
                .is_empty()
        );
    }

    #[test]
    fn long_cname_chain_is_valid_until_an_actual_cycle() {
        let mut names = vec!["target.invalid".to_owned()];
        names.extend((0..40).map(|n| format!("alias{n}.invalid")));
        let mut records: Vec<_> = names
            .windows(2)
            .map(|pair| (pair[0].as_str(), 5, 30, wire_name(&pair[1])))
            .collect();
        let terminal = names.last().unwrap().as_str();
        // Reverse record order to ensure traversal follows ownership rather
        // than packet order.
        records.reverse();
        records.push((terminal, 1, 60, vec![1, 2, 3, 4]));
        let message = response(&records);
        let chain = answer_chain(&message, &message.queries[0], 42).unwrap();
        assert_eq!(chain.aliases.len(), 40);
        assert_eq!(chain.addresses, vec![("1.2.3.4".parse().unwrap(), 30)]);

        records.pop();
        records.push((terminal, 5, 30, wire_name("target.invalid")));
        let message = response(&records);
        assert!(answer_chain(&message, &message.queries[0], 42).is_none());
    }

    #[test]
    fn duplicate_addresses_keep_wire_order_and_minimum_ttl() {
        let message = response(&[
            ("target.invalid", 5, 40, wire_name("alias.invalid")),
            ("alias.invalid", 1, 120, vec![1, 2, 3, 4]),
            ("alias.invalid", 1, 30, vec![1, 2, 3, 5]),
            ("alias.invalid", 1, 0, vec![1, 2, 3, 4]),
        ]);
        let chain = answer_chain(&message, &message.queries[0], 42).unwrap();
        assert_eq!(chain.addresses.len(), 2);
        assert_eq!(chain.addresses[0], ("1.2.3.4".parse().unwrap(), 0));
        assert_eq!(chain.addresses[1], ("1.2.3.5".parse().unwrap(), 30));
    }

    #[test]
    fn truncated_and_wrong_opcode_answers_are_never_candidates_or_provenance() {
        let mut message = response(&[("target.invalid", 1, 60, vec![1, 2, 3, 4])]);
        let query = message.queries[0].clone();
        message.metadata.truncation = true;
        assert!(answer_chain(&message, &query, 42).is_none());
        assert_eq!(
            validated_answer(&message, &query, 42).err(),
            Some(DnsFailure::InvalidResponse)
        );
        message.metadata.truncation = false;
        message.metadata.op_code = OpCode::Status;
        assert!(answer_chain(&message, &query, 42).is_none());
        assert_eq!(
            correlated_response(message, &query, 42).err(),
            Some(DnsFailure::InvalidResponse)
        );
    }

    #[test]
    fn cname_acl_only_uses_validated_aliases_and_proxy_wins() {
        let path = std::env::temp_dir().join(format!("ss-cname-acl-{}", std::process::id()));
        std::fs::write(
            &path,
            "[bypass_all]\n[bypass_list]\n||direct.invalid\n[proxy_list]\n||proxy.invalid\n",
        )
        .unwrap();
        let acl = Arc::new(shadowsocks_service::acl::AccessControl::load_from_file(&path).unwrap());
        std::fs::remove_file(path).unwrap();
        let context = Engine::new(Some(acl), None, Default::default(), false);
        for (alias, expected) in [
            ("direct.invalid", false),
            ("proxy.invalid", true),
            ("unknown.invalid", false),
        ] {
            let message = response(&[
                ("target.invalid", 5, 30, wire_name(alias)),
                (alias, 1, 30, vec![1, 2, 3, 4]),
                ("unrelated.invalid", 5, 30, wire_name("proxy.invalid")),
            ]);
            let chain = answer_chain(&message, &message.queries[0], 42).unwrap();
            assert_eq!(chain.proxy_alias(&context), expected);
        }
        let message = response(&[
            ("target.invalid", 5, 30, wire_name("direct.invalid")),
            ("direct.invalid", 5, 30, wire_name("proxy.invalid")),
            ("proxy.invalid", 1, 30, vec![1, 2, 3, 4]),
        ]);
        assert!(
            answer_chain(&message, &message.queries[0], 42)
                .unwrap()
                .proxy_alias(&context)
        );
    }

    fn fixture_answer(request: &[u8], flags: u16) -> Vec<u8> {
        let mut end = 12;
        while request[end] != 0 {
            end += 1 + usize::from(request[end]);
        }
        end += 5;
        let mut response = request[..2].to_vec();
        response.extend_from_slice(&flags.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
        response.extend_from_slice(&request[12..end]);
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
        response
    }

    #[tokio::test]
    async fn udp_only_resolver_and_truncated_same_endpoint_tcp_fallback() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, UdpSocket},
        };
        let opts = ConnectOpts::default();
        let name = Name::from_ascii("target.invalid.").unwrap();
        for (flags, wrong_id, failure) in [
            (0x8180, false, None),
            (0x8380, false, None),
            (0x8180, true, None),
            (0x8183, false, Some(DnsFailure::NameNotFound)),
            (0x8182, false, Some(DnsFailure::ServerFailure)),
        ] {
            let fallback = flags == 0x8380 || wrong_id;
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = tcp.local_addr().unwrap();
            let udp = UdpSocket::bind(endpoint).await.unwrap();
            let udp_task = tokio::spawn(async move {
                let mut buffer = [0u8; 512];
                let (size, peer) = udp.recv_from(&mut buffer).await.unwrap();
                let mut response = fixture_answer(&buffer[..size], flags);
                if wrong_id {
                    response[0] ^= 1;
                }
                udp.send_to(&response, peer).await.unwrap();
            });
            let tcp_task = tokio::spawn(async move {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let length = stream.read_u16().await.unwrap();
                let mut request = vec![0; length as usize];
                stream.read_exact(&mut request).await.unwrap();
                let response = fixture_answer(&request, 0x8180);
                stream.write_u16(response.len() as u16).await.unwrap();
                stream.write_all(&response).await.unwrap();
            });
            let answer = tokio::time::timeout(
                LOOKUP_TIMEOUT,
                lookup_direct(&opts, endpoint, &name, RecordType::A, None),
            )
            .await
            .unwrap();
            if let Some(failure) = failure {
                assert_eq!(answer.err(), Some(failure));
            } else {
                assert_eq!(
                    answer.unwrap().addresses,
                    vec![("1.2.3.4".parse().unwrap(), 30)]
                );
            }
            udp_task.await.unwrap();
            if fallback {
                tcp_task.await.unwrap();
            } else {
                // No TCP query is permitted after a valid UDP response.
                assert!(!tcp_task.is_finished());
                tcp_task.abort();
            }
        }
    }

    #[tokio::test]
    async fn candidate_selection_keeps_all_answers_and_respects_dns_ttl() {
        use tokio::net::UdpSocket;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = socket.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            for _ in 0..2 {
                let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..size]).unwrap();
                let a = request.queries[0].query_type() == RecordType::A;
                let mut reply = buffer[..size].to_vec();
                reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
                reply[6..8].copy_from_slice(&(if a { 6u16 } else { 0 }).to_be_bytes());
                if a {
                    for last in 1..=6u8 {
                        reply.extend_from_slice(&[
                            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 2, 88, 0, 4, 1, 2, 3, last,
                        ]);
                    }
                }
                socket.send_to(&reply, peer).await.unwrap();
            }
        });
        let cache = CandidateCache::default();
        let context = Engine::new(None, None, Default::default(), false);
        let opts = ConnectOpts::default();
        let target = Address::DomainNameAddress("many.invalid".into(), 443);
        let result = cache
            .select_at(&context, &target, &opts, endpoint, false)
            .await
            .unwrap();
        assert_eq!(result.addresses.len(), 6);
        assert_eq!(
            result.addresses[5],
            "1.2.3.6:443".parse::<SocketAddr>().unwrap()
        );
        let slot = cache
            .slot(("many.invalid.".into(), endpoint, false))
            .unwrap();
        let guard = slot.lock().await;
        let remaining = guard
            .as_ref()
            .unwrap()
            .expires
            .saturating_duration_since(Instant::now());
        assert!(remaining > Duration::from_secs(590) && remaining <= Duration::from_secs(600));
        drop(guard);
        responder.await.unwrap();
    }

    #[test]
    fn ecs_query_round_trips_only_the_selected_subnet() {
        use hickory_resolver::proto::rr::rdata::opt::EdnsCode;
        let query = Query::new();
        let settings =
            super::super::ecs::DnsEcs::parse("192.0.2.255/25", "2001:db8::1/57").unwrap();
        for subnet in [settings.direct, settings.proxy, None] {
            let encoded = dns_query(&query, subnet).to_vec().unwrap();
            let decoded = Message::from_vec(&encoded).unwrap();
            match subnet {
                Some(value) => assert_eq!(
                    decoded.edns.as_ref().unwrap().option(EdnsCode::Subnet),
                    Some(&EdnsOption::Subnet(value))
                ),
                None => assert!(decoded.edns.is_none()),
            }
        }
    }

    #[test]
    fn rejects_local_and_documentation_candidates() {
        for address in [
            "127.0.0.1",
            "10.1.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "::1",
            "fc00::1",
            "2001:db8::1",
        ] {
            assert!(!public_candidate(address.parse().unwrap()));
        }
        assert!(ordinary_candidate("127.0.0.1".parse().unwrap()));
        assert!(ordinary_candidate("192.168.1.1".parse().unwrap()));
        assert!(!ordinary_candidate("255.255.255.255".parse().unwrap()));
        assert!(public_candidate("1.1.1.1".parse().unwrap()));
        assert!(public_candidate("2606:4700::1111".parse().unwrap()));
    }
}
