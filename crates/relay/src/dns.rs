//! Name lookups (`DST-5`). They go to one validating resolver on this machine and nowhere else.

use crate::{auth::Refusal, policy::canonical, timing::timing};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
};
use std::net::{IpAddr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};

/// Every address `host` has, IPv4 before IPv6 and each in the resolver's order. A name with none is a
/// refusal, and so is one that is not known at `until`.
pub async fn resolve(
    resolver: SocketAddr,
    host: &str,
    port: u16,
    until: Instant,
) -> Result<Vec<SocketAddr>, Refusal> {
    if !canonical(host) {
        return Err(Refusal::Address);
    }
    if let Ok(ip) = host.parse() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let name = Name::from_ascii(format!("{host}.")).map_err(|_| Refusal::Address)?;
    let (v4, v6) = timeout_at(until, async {
        tokio::try_join!(
            query(resolver, name.clone(), RecordType::A),
            query(resolver, name, RecordType::AAAA)
        )
    })
    .await
    .map_err(|_| Refusal::ResolverTimeout)??;
    if v4.is_empty() && v6.is_empty() {
        return Err(Refusal::Lookup);
    }
    Ok(v4.into_iter().chain(v6).map(|ip| (ip, port).into()).collect())
}

/// Whether the resolver answers a question that every resolver can: it is about the root, and says nothing of a
/// destination.
pub async fn answers(resolver: SocketAddr) -> bool {
    matches!(timeout(timing().dns_timeout, query(resolver, Name::root(), RecordType::NS)).await, Ok(Ok(_)))
}

async fn query(resolver: SocketAddr, name: Name, kind: RecordType) -> Result<Vec<IpAddr>, Refusal> {
    // One query per TCP connection. EDNS carries DNSSEC failures as numeric EDE codes.
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name, kind));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    request.set_edns(edns);
    let bytes = request.to_vec().map_err(|_| Refusal::Lookup)?;
    let unavailable = |_| Refusal::ResolverUnavailable;
    let mut socket = TcpStream::connect(resolver).await.map_err(unavailable)?;
    socket.write_u16(bytes.len() as u16).await.map_err(unavailable)?;
    socket.write_all(&bytes).await.map_err(unavailable)?;
    let len = socket.read_u16().await.map_err(unavailable)?;
    let mut bytes = vec![0; usize::from(len)];
    socket.read_exact(&mut bytes).await.map_err(unavailable)?;
    let reply = Message::from_vec(&bytes).map_err(|_| Refusal::Lookup)?;
    if reply.metadata.message_type != MessageType::Response
        || reply.metadata.op_code != OpCode::Query
        || reply.metadata.id != request.metadata.id
        || reply.metadata.truncation
        || reply.queries != request.queries
    {
        return Err(Refusal::Lookup);
    }
    if reply.edns.as_ref().is_some_and(|edns| {
        edns.options().get_all(EdnsCode::Unknown(15)).iter().any(|option| {
            matches!(option, EdnsOption::Unknown(15, bytes)
                if matches!(bytes.as_slice(), [0, 1 | 2 | 5..=12 | 25 | 27, ..]))
        })
    }) {
        return Err(Refusal::Dnssec);
    }
    if reply.metadata.response_code != ResponseCode::NoError {
        return Err(Refusal::Lookup);
    }
    addresses(&request.queries[0], &reply.answers)
}

fn addresses(question: &Query, records: &[Record]) -> Result<Vec<IpAddr>, Refusal> {
    const MAX_ALIASES: usize = 8;
    let mut owner = &question.name;
    let mut seen = Vec::new();
    let mut addresses = Vec::new();
    loop {
        if seen.contains(&owner) || seen.len() > MAX_ALIASES {
            return Err(Refusal::Lookup);
        }
        seen.push(owner);
        let mut alias = None;
        for record in records.iter().filter(|r| r.name == *owner && r.dns_class == question.query_class()) {
            match (&record.data, question.query_type()) {
                (RData::A(ip), RecordType::A) => addresses.push(ip.0.into()),
                (RData::AAAA(ip), RecordType::AAAA) => addresses.push(ip.0.into()),
                (RData::CNAME(target), _) if alias.is_some_and(|previous| previous != &target.0) => {
                    return Err(Refusal::Lookup);
                }
                (RData::CNAME(target), _) => alias = Some(&target.0),
                _ => {}
            }
        }
        match alias {
            Some(target) => owner = target,
            None => return Ok(addresses),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{DNSClass, rdata::CNAME};
    use std::net::Ipv4Addr;

    #[test]
    fn addresses_follow_only_the_question_and_its_bounded_alias_chain() {
        let name = |label: &str| Name::from_ascii(format!("{label}.example.")).unwrap();
        let question = Query::query(name("asked"), RecordType::A);
        let alias =
            |owner: &str, target: &str| Record::from_rdata(name(owner), 1, RData::CNAME(CNAME(name(target))));
        let a = |owner: &str, ip: [u8; 4]| {
            Record::from_rdata(name(owner), 1, RData::A(Ipv4Addr::from(ip).into()))
        };
        let mut foreign = a("last", [10, 0, 0, 4]);
        foreign.dns_class = DNSClass::CH;
        let mut records = vec![
            a("unrelated", [10, 0, 0, 1]),
            alias("asked", "next"),
            alias("next", "last"),
            a("last", [192, 0, 2, 1]),
            foreign,
            Record::from_rdata(name("last"), 1, RData::AAAA(std::net::Ipv6Addr::LOCALHOST.into())),
        ];
        assert_eq!(addresses(&question, &records).unwrap(), vec![IpAddr::from([192, 0, 2, 1])]);
        records.push(alias("last", "asked"));
        assert_eq!(addresses(&question, &records), Err(Refusal::Lookup));
        let chain: Vec<_> = (0..9).map(|n| alias(&format!("n{n}"), &format!("n{}", n + 1))).collect();
        let question = Query::query(name("n0"), RecordType::A);
        assert!(addresses(&question, &chain[..8]).is_ok());
        assert_eq!(addresses(&question, &chain), Err(Refusal::Lookup));
    }
}
