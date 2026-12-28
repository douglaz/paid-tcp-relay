use crate::{
    net::Io,
    policy::Cidr,
    testing::{HOST, Held, Lab, Name, Node, Served, Signer, StoppedClock, URL, next, pass, resolver},
};
use std::{net::IpAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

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

#[tokio::test(start_paused = true)]
async fn complete_posts_have_their_own_places_and_leave_room_for_a_handshake() {
    let _clock = StoppedClock::new();
    let (mut lab, dns) = (Lab::new(), Arc::new(Held::default()));
    lab.config.paid.proxy_front_networks = vec![Cidr::parse("127.0.0.1/32").unwrap()];
    let limits = &mut lab.config.limits;
    (limits.total_connections, limits.unauthenticated_connections, limits.unauthenticated_reserve) =
        (3, 1, 0);
    (limits.control_connections, limits.control_per_visitor, limits.control_per_network) = (3, 1, 2);
    lab.world.resolver = resolver(&[("slow.example", Name::Later(dns.clone(), HOST))]).await;
    let relay = lab.relay(Node::default());
    for n in 1..=4 {
        relay.update(&Signer::new(n).public(), |_, _| Ok(pass(&[]))).await.unwrap();
    }
    drop(relay);
    let served = lab.serve().await;
    let post = async |address, n, host| {
        let mut tls = at(&served, address).await.unwrap();
        let body = Signer::new(n).control(&["record", host]).to_string();
        let request = format!(
            "POST /pass HTTP/1.1\r\nHost: relay.example\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        tls.write_all(request.as_bytes()).await.unwrap();
        let mut reply = String::new();
        let _ = tls.read_to_string(&mut reply).await;
        reply.split_once("\r\n\r\n").map(|(_, body)| body.to_owned())
    };
    let start = async |n, address| {
        dns.asked(2 * (usize::from(n) - 1)).await;
        assert_eq!(post(address, n, "slow.example").await.unwrap(), r#"{"status":"recorded"}"#);
    };
    let (third, proceed) = tokio::sync::oneshot::channel();
    let check = async {
        dns.asked(4).await;
        assert_eq!(post("192.0.2.3", 4, HOST).await, None);
        third.send(()).unwrap();
        dns.asked(6).await;
        assert_eq!(post("203.0.113.1", 4, HOST).await, None);
        let stream = at(&served, "192.0.2.1").await.unwrap();
        let (mut ws, _) =
            tokio_tungstenite::client_async(format!("{URL}v2/tcp/{HOST}/22"), stream).await.unwrap();
        assert!(next(&mut ws).await.unwrap()["challenge"].is_string());
        dns.permits.add_permits(6);
    };
    let second = async {
        dns.asked(2).await;
        assert_eq!(post("192.0.2.1", 4, HOST).await, None);
        start(2, "192.0.2.2").await;
    };
    let last = async {
        proceed.await.unwrap();
        start(3, "198.51.100.1").await;
    };
    tokio::join!(start(1, "192.0.2.1"), second, last, check);
}
