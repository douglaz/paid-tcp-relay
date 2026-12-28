use crate::{
    net::Io,
    policy::Cidr,
    testing::{Lab, Served, StoppedClock, URL, next},
};
use std::net::IpAddr;
use tokio::{io::AsyncWriteExt, net::TcpStream};

async fn at(served: &Served<'_>, address: &str) -> std::io::Result<Box<dyn Io>> {
    let mut socket = TcpStream::connect(served.address).await?;
    let (family, mut body, length) = match address.parse::<IpAddr>().unwrap() {
        IpAddr::V4(ip) => (0x11, ip.octets().to_vec(), 12),
        IpAddr::V6(ip) => (0x21, ip.octets().to_vec(), 36),
    };
    body.resize(usize::from(length), 0);
    socket.write_all(b"\r\n\r\n\0\r\nQUIT\n").await?;
    socket.write_all(&[0x21, family, 0, length]).await?;
    socket.write_all(&body).await?;
    served.try_tls_over(socket).await
}

#[tokio::test(start_paused = true)]
async fn new_connections_share_network_places_and_leave_the_last_for_new_networks() {
    let _clock = StoppedClock::new();
    let mut lab = Lab::new();
    lab.config.paid.proxy_front_networks = vec![Cidr::parse("127.0.0.1/32").unwrap()];
    let limits = &mut lab.config.limits;
    limits.unauthenticated_connections = 6;
    limits.unauthenticated_per_visitor = 1;
    limits.unauthenticated_per_network = 2;
    limits.unauthenticated_reserve = 2;
    let served = lab.serve().await;
    let open = async |address| {
        let stream = at(&served, address).await.unwrap();
        let (mut ws, _) =
            tokio_tungstenite::client_async(format!("{URL}v2/tcp/8.8.8.8/22"), stream).await.unwrap();
        assert!(next(&mut ws).await.unwrap()["challenge"].is_string());
        ws
    };
    let _held = [open("192.0.2.1").await, open("192.0.2.2").await];
    assert!(at(&served, "192.0.2.3").await.is_err());
    let _held_v6 = [open("2001:db8::1").await, open("2001:db8:0:1::1").await];
    assert!(at(&served, "2001:db8:0:2::1").await.is_err());
    let _first = open("198.51.100.1").await;
    assert!(at(&served, "198.51.100.2").await.is_err());
    let _other = open("2001:db8:1::1").await;
    assert!(at(&served, "203.0.113.1").await.is_err());
}
