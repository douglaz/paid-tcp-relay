//! Who a new connection comes from, before anything else is done for it.

use crate::{limits::Guest, lnd::Invoices, policy::Cidr, relay::Relay};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use tokio::{io::AsyncReadExt, net::TcpStream, time::Instant};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const SHARED_VISITOR: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

fn from_front(address: IpAddr, fronts: &[Cidr]) -> bool {
    fronts.iter().any(|network| network.contains(address))
}

async fn forwarded(tcp: &mut TcpStream, fronts: &[Cidr]) -> Option<IpAddr> {
    let mut header = [0; 16];
    tcp.read_exact(&mut header).await.ok()?;
    if &header[..12] != SIGNATURE {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([header[14], header[15]]));
    let mut data = [0; 512];
    let body = data.get_mut(..len)?;
    let address_len = match (header[12], header[13]) {
        (0x21, 0x11) => 12,
        (0x21, 0x21) => 36,
        _ => return None,
    };
    if len < address_len {
        return None;
    }
    tcp.read_exact(body).await.ok()?;
    let address = match address_len {
        12 => IpAddr::from(<[u8; 4]>::try_from(&body[..4]).ok()?),
        _ => IpAddr::from(<[u8; 16]>::try_from(&body[..16]).ok()?),
    }
    .to_canonical();
    let mut tlvs = &body[address_len..];
    while !tlvs.is_empty() {
        let [_, high, low, value @ ..] = tlvs else {
            return None;
        };
        tlvs = value.get(usize::from(u16::from_be_bytes([*high, *low]))..)?;
    }
    // An absent or front-local source shares one quota even across front pods.
    Some(if address.is_unspecified() || from_front(address, fronts) { SHARED_VISITOR } else { address })
}

async fn tls_starts(tcp: &TcpStream) -> bool {
    let mut byte = [0];
    matches!(tcp.peek(&mut byte).await, Ok(1)) && byte[0] == 22
}

impl<B: Invoices> Relay<B> {
    /// The visitor behind a new connection and the place it holds until its tunnel opens, once its first
    /// byte is that of a TLS handshake. `None` when it gets no place, or was too slow.
    pub async fn visitor(
        &self,
        tcp: &mut TcpStream,
        peer: SocketAddr,
        accepted: Instant,
    ) -> Option<(IpAddr, Guest)> {
        let admitted = async {
            let direct = peer.ip().to_canonical();
            let fronts = &self.config.proxy_front_networks;
            let visitor = if from_front(direct, fronts) {
                // Bound occupancy while the front hasn't supplied a visitor address.
                let _header = self.usage.front(direct)?;
                forwarded(tcp, fronts).await?
            } else {
                direct
            };
            // One that gets no place does not count.
            let slot = self.usage.guest(visitor)?;
            if !self.usage.visitor(visitor) {
                return None;
            }
            tls_starts(tcp).await.then_some((visitor, slot))
        };
        tokio::time::timeout_at(accepted + self.limits.proxy_timeout, admitted).await.ok().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::{
        io::AsyncWriteExt,
        net::TcpListener,
        time::{sleep, timeout},
    };

    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(2);

    fn header(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = SIGNATURE.to_vec();
        bytes.extend_from_slice(&[command, family]);
        bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    async fn sockets() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (sender, listener.accept().await.unwrap().0)
    }

    async fn address(bytes: &[u8]) -> Option<IpAddr> {
        let (mut sender, mut receiver) = sockets().await;
        sender.write_all(bytes).await.unwrap();
        sender.shutdown().await.unwrap();
        forwarded(&mut receiver, &[Cidr::parse("192.0.2.0/24").unwrap()]).await
    }

    #[tokio::test]
    async fn validates_addresses_commands_and_tlv_lengths() {
        let v4 = [198, 51, 100, 7, 192, 0, 2, 15, 0, 80, 1, 187];
        assert_eq!(address(&header(0x21, 0x11, &v4)).await, Some([198, 51, 100, 7].into()));
        let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let mut body = [0; 36];
        body[..16].copy_from_slice(&v6.octets());
        assert_eq!(address(&header(0x21, 0x21, &body)).await, Some(v6.into()));
        body[..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 99).to_ipv6_mapped().octets());
        assert_eq!(address(&header(0x21, 0x21, &body)).await, Some(SHARED_VISITOR));
        assert_eq!(address(&header(0x20, 0, &[])).await, None);
        assert_eq!(address(&header(0x21, 0x31, &[0; 216])).await, None);
        let mut body = v4.to_vec();
        body.extend_from_slice(&[0xe0, 0, 2, 0xab, 0xcd]);
        assert_eq!(address(&header(0x21, 0x11, &body)).await, Some([198, 51, 100, 7].into()));
        let valid = header(0x21, 0x11, &body);
        assert_eq!(address(&valid[..valid.len() - 1]).await, None);
        assert_eq!(address(&valid[..15]).await, None);
        body.pop();
        assert_eq!(address(&header(0x21, 0x11, &body)).await, None);
        assert_eq!(address(&header(0x20, 0, &[1])).await, None);
        assert_eq!(address(&header(0x20, 0, &[0; 513])).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_front_cannot_extend_the_header_deadline_by_sending_it_slowly() {
        let (mut sender, mut receiver) = sockets().await;
        let partial = tokio::spawn(async move {
            sender.write_all(SIGNATURE).await.unwrap();
            sleep(PATIENCE * 2).await;
            sender
        });
        assert!(timeout(PATIENCE, forwarded(&mut receiver, &[])).await.is_err());
        partial.abort();
    }

    #[tokio::test]
    async fn a_visitor_is_charged_at_its_own_address_and_only_a_front_may_name_another() {
        use crate::testing::{Lab, Node};
        let mut lab = Lab::new();
        lab.config.limits.visitor_connections = 2;
        lab.config.limits.unauthenticated_per_visitor = 1;
        let relay = lab.relay(Node::default());
        let named = |last: u8| {
            let mut bytes = header(0x21, 0x11, &[198, 51, 100, last, 127, 0, 0, 1, 0, 80, 1, 187]);
            bytes.push(22);
            bytes
        };
        let (front, direct) = ("192.0.2.8:1".parse().unwrap(), "203.0.113.5:1".parse().unwrap());
        let visit = async |peer: SocketAddr, bytes: &[u8]| {
            let (mut sender, mut receiver) = sockets().await;
            sender.write_all(bytes).await.unwrap();
            relay.visitor(&mut receiver, peer, Instant::now()).await
        };
        let (seen, place) = visit(front, &named(7)).await.unwrap();
        assert_eq!(seen, IpAddr::from([198, 51, 100, 7]));
        // While it holds its only place, no other connection gets in or counts. Then its window is used up.
        assert!(visit(front, &named(7)).await.is_none());
        drop(place);
        assert!(visit(front, &named(7)).await.is_some());
        assert!(visit(front, &named(7)).await.is_none());
        // A LOCAL probe names nobody. A header from elsewhere is no TLS, and charges the one who sent it.
        assert!(visit(front, &header(0x20, 0, &[])).await.is_none());
        for _ in 0..3 {
            assert!(visit(direct, &named(9)).await.is_none());
        }
        assert!(visit(direct, &[22]).await.is_none());
        assert!(visit(front, &named(9)).await.is_some());
        assert!(visit("203.0.113.6:1".parse().unwrap(), &[22]).await.is_some());
    }
}
