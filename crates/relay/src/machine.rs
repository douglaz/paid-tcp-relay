//! What the relay takes from the machine it runs on. A test puts its own in place of any of these, so
//! that it needs no network, no privilege and no real time.

use std::{future::Future, io, net::IpAddr, net::Ipv4Addr, net::SocketAddr, path::PathBuf, pin::Pin};
use tokio::net::TcpStream;

pub type Connecting = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

pub struct Machine {
    /// Unix seconds. A clock that cannot be read is past every expiry.
    pub clock: Box<dyn Fn() -> u64 + Send + Sync>,
    /// A fresh challenge (`WIR-4`).
    pub challenge: Box<dyn Fn() -> String + Send + Sync>,
    /// The PEM bundle the relay's own certificate must chain to, in place of the system's.
    pub trust: Option<PathBuf>,
    /// The validating resolver every name is asked at (`DST-5`).
    pub resolver: SocketAddr,
    /// Every address on this machine's own interfaces (`DST-4`), or `None` when they cannot be read.
    pub interfaces: Box<dyn Fn() -> Option<Vec<IpAddr>> + Send + Sync>,
    /// One dial, which starts when it is first polled. The relay polls it at once, in the step that counts it
    /// (`DST-3`).
    pub connect: Box<dyn Fn(SocketAddr) -> Connecting + Send + Sync>,
}

impl Default for Machine {
    fn default() -> Self {
        Self {
            clock: Box::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(u64::MAX, |since| since.as_secs())
            }),
            challenge: Box::new(|| {
                let mut bytes = [0; 32];
                getrandom::fill(&mut bytes).expect("the operating system gives randomness");
                data_encoding::BASE64URL_NOPAD.encode(&bytes)
            }),
            trust: None,
            resolver: (Ipv4Addr::LOCALHOST, 1053).into(),
            interfaces: Box::new(interfaces),
            connect: Box::new(|address| Box::pin(TcpStream::connect(address))),
        }
    }
}

fn interfaces() -> Option<Vec<IpAddr>> {
    let found: Vec<IpAddr> = nix::ifaddrs::getifaddrs()
        .ok()?
        .filter_map(|interface| interface.address)
        .filter_map(|address| {
            let v4 = address.as_sockaddr_in().map(|v4| v4.ip().into());
            v4.or_else(|| address.as_sockaddr_in6().map(|v6| v6.ip().into()))
        })
        .collect();
    // A machine that can serve has an address, so none at all means that they were not listed.
    (!found.is_empty()).then_some(found)
}

#[cfg(test)]
mod tests {
    #[test]
    fn this_machine_lists_its_addresses() {
        let found = super::interfaces().unwrap();
        assert!(found.iter().any(|address| address.is_loopback()), "{found:?}");
    }
}
