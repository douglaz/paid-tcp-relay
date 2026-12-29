//! Whole connections: over TLS on loopback through the program as it is started, and over memory where a
//! test has to choose the moment.

use crate::{
    admin::{Admin, send},
    auth::Refusal,
    limits::Usage,
    lnd::tests::{Fault, at, peer},
    net::Io,
    operations::RotatingTls,
    relay::held,
    testing::{
        HOST, Held, Lab, NOW, Name, Node, Outside, Served, Signer, StoppedClock, URL, attempt, authorize,
        destination, next, pass, places, resolver, sockets,
    },
    timing::timing,
};
use futures_util::{FutureExt, SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{cell::Cell, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    time::{Instant, advance},
};
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{
        Message,
        protocol::{
            CloseFrame,
            frame::{
                Frame,
                coding::{Data, OpCode},
            },
        },
    },
};

#[tokio::test(start_paused = true)]
async fn data_message_limit_counts_all_fragments_after_ok() {
    let _clock = StoppedClock::new();
    let (lab, holder) = (Lab::new(), Signer::new(1));
    lab.relay(Node::default()).update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
    let (listener, outside) = destination().await;
    *lab.world.outside.lock().unwrap() = outside;
    let served = lab.serve().await;
    advance(timing().window).await;
    let limit = timing().data_max_bytes;
    for fragmented in [false, true] {
        let (mut ws, answer) = served.tunnel(&holder, HOST, 22).await;
        assert_eq!(answer, json!({"ok": true}));
        let (mut destination, _) = listener.accept().await.unwrap();
        for size in [limit, limit + 1] {
            if fragmented {
                let first = Frame::message(vec![7; size / 2], OpCode::Data(Data::Binary), false);
                let last = Frame::message(vec![7; size - size / 2], OpCode::Data(Data::Continue), true);
                ws.send(Message::Frame(first)).await.unwrap();
                ws.send(Message::Frame(last)).await.unwrap();
            } else {
                ws.send(Message::binary(vec![7; size])).await.unwrap();
            }
            if size == limit {
                let mut bytes = vec![0; size];
                destination.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, vec![7; size]);
            }
        }
        assert_eq!(next(&mut ws).await, Err((1009, String::new())));
        assert_eq!(destination.read(&mut [0]).await.unwrap(), 0);
        advance(timing().min_spacing).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_waiting_upload_distinguishes_transport_eof_from_a_client_close() {
    let _clock = StoppedClock::new();
    for close in [false, true] {
        let (mut lab, holder) = (Lab::new(), Signer::new(1));
        let burst = 2 * lab.config.limits.message_min_bytes;
        lab.config.limits.session_bytes_per_second = burst;
        lab.relay(Node::default()).update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let (listener, outside) = destination().await;
        *lab.world.outside.lock().unwrap() = outside;
        let served = lab.serve().await;
        advance(timing().window).await;
        let (mut ws, answer) = served.tunnel(&holder, HOST, 22).await;
        assert_eq!(answer, json!({"ok": true}));
        let (mut destination, _) = listener.accept().await.unwrap();
        ws.send(Message::binary(vec![1; burst])).await.unwrap();
        let mut prefix = vec![0; burst];
        destination.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, vec![1; burst]);
        ws.send(Message::binary(vec![2])).await.unwrap();
        if close {
            ws.send(Message::Close(Some(CloseFrame { code: 1000.into(), reason: "".into() }))).await.unwrap();
            assert_eq!(next(&mut ws).await, Err((1000, String::new())));
        }
        drop(ws);
        // Without a Close the tunnel ends while the byte still waits for bandwidth.
        if close {
            advance(Duration::from_secs(1)).await;
        }
        let mut remaining = Vec::new();
        destination.read_to_end(&mut remaining).await.unwrap();
        destination.shutdown().await.unwrap();
        assert_eq!(remaining, if close { &[2][..] } else { &[] });
    }
}

/// Asks until the relay sells, which is once it has heard from its node.
async fn selling(served: &Served<'_>) -> Value {
    loop {
        let (head, body) = served.request("GET /pass HTTP/1.1\r\nHost: relay.example\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        let offer: Value = serde_json::from_str(&body).unwrap();
        if offer["status"] == "none" {
            return offer;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_pass_is_bought_and_carries_a_tunnel_until_it_is_taken_back() {
    let mut lab = Lab::new();
    let node = peer(&lab).await;
    at(&mut lab, &node);
    lab.world.resolver = resolver(&[("shell.example", Name::Has(vec![HOST]))]).await;
    let (listener, outside) = destination().await;
    *lab.world.outside.lock().unwrap() = outside;
    let served = lab.serve().await;
    let holder = Signer::new(1);

    let offer = selling(&served).await;
    let ask = async |operation: &[&str]| served.post(&holder.control(operation)).await;
    let (code, quote) = ask(&["buy", &offer["terms"].to_string()]).await;
    assert_eq!((code, &quote["status"]), (402, &json!("pending")));
    *node.paid.lock().unwrap() = NOW as i64;
    assert_eq!(ask(&["status"]).await.1["status"], "active");
    assert_eq!(ask(&["record", "shell.example"]).await, (200, json!({"status": "recorded"})));

    // AUTH, dial and bytes both ways. The destination's EOF comes after its last bytes.
    let (mut ws, answer) = served.tunnel(&holder, "shell.example", 22).await;
    assert_eq!(answer, json!({"ok": true}));
    assert_eq!(lab.world.dialed(), [format!("{HOST}:22")]);
    let (mut shell, _) = listener.accept().await.unwrap();
    ws.send(Message::binary(b"up".to_vec())).await.unwrap();
    let mut up = [0; 2];
    shell.read_exact(&mut up).await.unwrap();
    assert_eq!(&up, b"up");
    shell.write_all(b"down").await.unwrap();
    drop(shell);
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::binary(b"down".to_vec()));
    assert_eq!(next(&mut ws).await, Err((1000, String::new())));

    // The operator takes the host off the pass, and later the holder revokes it. Each ends the tunnel
    // that is open at the time.
    let command =
        async |command| send(&lab.config.paid.state_dir, &command, Duration::from_secs(5)).await.unwrap();
    let (key, host) = (holder.public(), "shell.example".to_owned());
    let reopened = async || {
        tokio::time::sleep(timing().min_spacing).await;
        let (ws, answer) = served.tunnel(&holder, "shell.example", 22).await;
        assert_eq!(answer, json!({"ok": true}));
        (ws, listener.accept().await.unwrap().0)
    };
    let (mut ws, _shell) = reopened().await;
    command(Admin::Remove { pass: key.clone(), host: host.clone() }).await;
    assert_eq!(next(&mut ws).await, Err((1008, "destination".into())));
    assert_eq!(served.tunnel(&holder, "shell.example", 22).await.1["reason"], "destination");
    assert_eq!(ask(&["record", "shell.example"]).await, (403, json!({"status": "refused"})));
    command(Admin::Allow { pass: key, host }).await;
    assert_eq!(ask(&["record", "shell.example"]).await.0, 200);
    let (mut ws, _shell) = reopened().await;
    assert_eq!(ask(&["revoke"]).await, (200, json!({"status": "revoked"})));
    assert_eq!(next(&mut ws).await, Err((1008, "pass".into())));
    assert_eq!(served.tunnel(&holder, "shell.example", 22).await.1["reason"], "pass");
}

#[tokio::test]
async fn another_node_stops_the_sales_and_nothing_that_was_sold() {
    let mut lab = Lab::new();
    let node = peer(&lab).await;
    at(&mut lab, &node);
    lab.config.limits.settlement_poll = Duration::from_millis(20);
    *lab.world.outside.lock().unwrap() = crate::testing::echo().await;
    let served = lab.serve().await;
    let ask = async |n: u8, operation: &[&str]| served.post(&Signer::new(n).control(operation)).await.1;
    let terms = selling(&served).await["terms"].to_string();
    assert_eq!(ask(1, &["buy", &terms]).await["status"], "pending");
    *node.paid.lock().unwrap() = NOW as i64;
    assert_eq!(ask(1, &["status"]).await["status"], "active");
    *node.paid.lock().unwrap() = 0;
    assert_eq!(ask(1, &["record", HOST]).await["status"], "recorded");
    assert_eq!(ask(2, &["buy", &terms]).await["status"], "pending");
    let (mut ws, answer) = served.tunnel(&Signer::new(1), HOST, 22).await;
    assert_eq!(answer, json!({"ok": true}));

    *node.fault.lock().unwrap() = Fault::OtherIdentity;
    while ask(3, &["status"]).await["reason"] != "sales-paused" {}
    // Not before the relay has noticed, because a question to the right node may still be under way.
    *node.paid.lock().unwrap() = NOW as i64;
    // What that node says about the second key's invoice does not count, and it makes none.
    for operation in [&["status"][..], &["buy", &terms]] {
        assert_eq!(ask(2, operation).await["reason"], "payment-unavailable");
    }
    let issued = || node.calls.lock().unwrap().iter().filter(|call| call.ends_with("AddInvoice")).count();
    assert_eq!((ask(3, &["buy", &terms]).await["reason"].take(), issued()), (json!("sales-paused"), 2));
    assert_eq!(ask(1, &["status"]).await["status"], "active");
    ws.send(Message::binary(b"on".to_vec())).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::binary(b"on".to_vec()));

    *node.fault.lock().unwrap() = Fault::Honest;
    selling(&served).await;
    assert_eq!(ask(2, &["status"]).await["status"], "active");
}

#[tokio::test]
async fn only_the_known_paths_are_served() {
    let lab = Lab::new();
    let served = lab.serve().await;
    for path in [
        "",
        "v1/tcp/8.8.8.8/22",
        "v2/tcp/8.8.8.8",
        "v2/tcp/8.8.8.8/022",
        "v2/tcp/8.8.8.8/0",
        "v2/tcp/A.example/22",
        "v2/tcp/8.8.8.8/22?x",
        "healthz",
    ] {
        let mut ws = served.open(path).await;
        assert_eq!(next(&mut ws).await, Err((1008, String::new())), "{path}");
    }
    // Another authority is not this relay, and what is no upgrade gets no answer.
    let upgrade = |host: &str| {
        format!(
            "GET /v2/tcp/8.8.8.8/22 HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                   Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
    };
    let mut stream = served.tls().await;
    stream.write_all(upgrade("other.example").as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply)).await;
    assert!(reply.ends_with(&[0x88, 2, 3, 0xf0]), "{}", String::from_utf8_lossy(&reply));
    // Nothing opens for a request with a frame right behind it.
    for (more, answered) in [(&b""[..], true), (b"\x82", false), (b"\x89\x8e\x01\x02\x03\x04", false)] {
        let mut stream = served.tls().await;
        stream.write_all(&[upgrade("relay.example").as_bytes(), more].concat()).await.unwrap();
        let mut reply = [0; 12];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await.unwrap();
        assert_eq!(read.is_ok() && reply == *b"HTTP/1.1 101", answered, "{more:?}");
    }
    for path in ["/readyz", "/healthz?x", "/"] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: relay.example\r\n\r\n");
        assert_eq!(served.request(&request).await, Default::default(), "{path}");
    }
    // This says that the relay answers, whatever name it was asked by, and nothing about its state.
    let (head, body) = served.request("GET /healthz HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n").await;
    assert_eq!((&head[9..12], body.as_str()), ("200", r#"{"alive":true}"#));
    assert!(head.contains("\r\nContent-Length: 14\r\n"), "{head}");

    // The body of a POST has one length and no coding.
    let event = Signer::new(1).control(&["status"]).to_string();
    let length = format!("Content-Length: {}\r\n", event.len());
    for (headers, code) in [
        (length.clone(), "200"),
        (format!("{length}{length}"), "403"),
        (format!("{length}Transfer-Encoding: chunked\r\n"), "403"),
        (String::new(), "403"),
        (format!("Content-Length: +{}\r\n", event.len()), "403"),
        (format!("Content-Length: {}\r\n", timing().control_max_bytes + 1), "403"),
    ] {
        let request = format!("POST /pass HTTP/1.1\r\nHost: relay.example\r\n{headers}\r\n{event}");
        let (head, _) = served.request(&request).await;
        assert_eq!(&head[9..12], code, "{headers}");
    }
    // An event that says a member twice.
    let twice = event.replacen('{', r#"{"content":"","#, 1);
    let request = format!("Host: relay.example\r\nContent-Length: {}\r\n\r\n{twice}", twice.len());
    let (head, _) = served.request(&format!("POST /pass HTTP/1.1\r\n{request}")).await;
    assert_eq!(&head[9..12], "403");
}

#[tokio::test]
async fn a_connection_without_ok_waits_for_no_bandwidth_of_the_tunnels() {
    let mut lab = Lab::new();
    lab.config.limits.total_bytes_per_second = 1;
    let served = lab.serve().await;
    let (unknown, answer) = served.tunnel(&Signer::new(1), HOST, 22).await;
    assert_eq!(answer["reason"], "pass");
    let (path, target) = tokio::join!(served.open("v1"), served.open("v2/tcp/A.example/22"));
    for mut ws in [unknown, path, target] {
        let start = Instant::now();
        ws.send(Message::binary(vec![1; 50_000])).await.unwrap();
        assert_eq!(next(&mut ws).await.unwrap_err().0, 1008);
        assert!(ws.next().await.is_none_or(|end| end.is_err()));
        assert!(start.elapsed() < lab.config.limits.send_timeout / 2, "{:?}", start.elapsed());
    }
}

#[tokio::test]
async fn a_request_names_this_relay_in_any_spelling_and_no_other() {
    for (url, own, others) in [
        (
            "wss://relay.example/",
            &[
                "relay.example",
                "Relay.EXAMPLE",
                "relay.example:443",
                "relay.example:",
                "%72elay%2eEXAMPLE",
                "relay%2Eexample:443",
            ][..],
            &[
                "other.example",
                "relay.example.",
                "relay.example:8443",
                "relay.example:x",
                "u@relay.example",
                "relay.example%3A443",
                "relay.example:%3443",
                "relay%252eexample",
                "relay.example%",
                "",
            ][..],
        ),
        ("wss://relay.example:8443/", &["relay.example:8443", "RELAY.example:8443"], &["relay.example"]),
    ] {
        let mut lab = Lab::new();
        lab.config.url = url.into();
        let served = lab.serve().await;
        // A record is refused as well, but only for this key, so the answer to a status tells them apart.
        let tags = json!([["relay", url], ["challenge", "pass-control-v1"], ["pass", "status"]]);
        let event = Signer::new(1).event(NOW, tags).to_string();
        let length = format!("Content-Length: {}\r\n", event.len());
        let host = |name: &&str| (format!("Host: {name}\r\n"), true);
        let refused =
            [String::new(), format!("Host: {0}\r\nHost: {0}\r\n", own[0])].map(|line| (line, false));
        let others = others.iter().map(|name| (host(name).0, false)).chain(refused);
        for (line, ours) in own.iter().map(host).chain(others) {
            for request in [
                format!("GET /pass HTTP/1.1\r\n{line}\r\n"),
                format!("POST /pass HTTP/1.1\r\n{line}{length}\r\n{event}"),
            ] {
                let (head, body) = served.request(&request).await;
                assert_eq!(&head[9..12], if ours { "200" } else { "403" }, "{line}");
                assert_eq!(body == r#"{"status":"refused"}"#, !ours, "{line} {body}");
            }
            // The first frame is the challenge, a text, or a Close.
            assert_eq!(first_frame(&served, &line).await, Some(if ours { 0x81 } else { 0x88 }), "{line}");
        }
        // A head that not everybody reads alike is refused, although it names this relay.
        for line in
            ["Host : {}", "Host: {}\r\nX : y", "Host: {}\r\nX: \u{e9}", "Host: {}\r\n X: y", "Host: {}\r\nX"]
        {
            let line = line.replace("{}", own[0]) + "\r\n";
            let (head, body) = served.request(&format!("GET /pass HTTP/1.1\r\n{line}\r\n")).await;
            assert_eq!((&head[9..12], body.as_str()), ("403", r#"{"status":"refused"}"#), "{line}");
            assert_ne!(first_frame(&served, &line).await, Some(0x81), "{line}");
        }
    }
}

#[tokio::test]
async fn a_request_head_over_the_limit_gets_no_answer() {
    let mut lab = Lab::new();
    lab.config.limits.request_max_bytes = 200;
    let served = lab.serve().await;
    // The whole request comes in one read. A body does not count.
    let answers = async |method: &str, bytes: usize| {
        let start = format!("{method} /pass HTTP/1.1\r\nHost: relay.example\r\nContent-Length: 90\r\nX: ");
        let head = format!("{start}{}\r\n\r\n", "x".repeat(bytes - start.len() - 4));
        !served.request(&(head + &" ".repeat(90))).await.0.is_empty()
    };
    for method in ["GET", "POST"] {
        assert!(answers(method, 200).await && !answers(method, 201).await, "{method}");
    }
}

/// The first byte after the answer to an upgrade with these headers, if there is an upgrade.
async fn first_frame(served: &Served<'_>, headers: &str) -> Option<u8> {
    let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let mut stream = served.tls().await;
    let request = format!("GET /v2/tcp/8.8.8.8/22 HTTP/1.1\r\n{headers}{upgrade}\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    loop {
        let end = reply.windows(4).position(|end| end == b"\r\n\r\n");
        if let Some(byte) = end.and_then(|end| reply.get(end + 4)) {
            return Some(*byte);
        }
        if stream.read_buf(&mut reply).await.unwrap_or(0) == 0 {
            return None;
        }
    }
}

#[tokio::test]
async fn the_checks_run_in_their_order_and_nothing_is_dialed_before_the_last() {
    let mut lab = Lab::new();
    let names = [
        ("private.example", Name::Has(vec![HOST, "10.0.0.1"])),
        ("blocked.example", Name::Has(vec!["1.1.1.2"])),
        ("v6.example", Name::Has(vec!["2001:4860::1"])),
        ("empty.example", Name::Has(vec![])),
        ("bogus.example", Name::Bogus),
    ];
    lab.world.resolver = resolver(&names).await;
    let mut relay = lab.relay(Node::default());
    let (holder, expired) = (Signer::new(1), Signer::new(2));
    let recorded = [HOST, "1.1.1.1", "10.0.0.1"].into_iter().chain(names.iter().map(|(name, _)| *name));
    let recorded: Vec<_> = recorded.collect();
    relay.update(&holder.public(), |_, _| Ok(pass(&recorded))).await.unwrap();
    relay
        .update(&expired.public(), |_, _| Ok(crate::ledger::Pass { expires: NOW, ..pass(&[HOST]) }))
        .await
        .unwrap();
    for host in ["1.1.1.1", "1.1.1.2", "9.9.9.8"] {
        relay.administer(Admin::Block(host.into())).await.unwrap();
    }
    let mut slots = Vec::new();
    let address = [
        "1.1.1.1",
        "10.0.0.1",
        "private.example",
        "blocked.example",
        "v6.example",
        "empty.example",
        "bogus.example",
    ];
    for full in [false, true] {
        if full {
            slots.extend(
                (0..relay.limits.sessions_per_pass)
                    .map(|_| relay.usage.session(&holder.public(), []).unwrap()),
            );
        }
        let ask = async |signer, host, port| attempt(&relay, &lab.config, signer, host, port).await;
        assert_eq!(ask(&expired, HOST, 22).await, ("pass".into(), 1008));
        // A blocked host that was never recorded is no more than that.
        assert_eq!(ask(&holder, "9.9.9.8", 22).await, ("destination".into(), 1008));
        for host in address {
            assert_eq!(ask(&holder, host, 22).await, ("address".into(), 1008), "{host} {full}");
        }
        for port in [53, 80] {
            assert_eq!(ask(&holder, HOST, port).await, ("address".into(), 1008));
        }
        let wanted = if full { ("pace", 1008) } else { ("dial", 1011) };
        assert_eq!(ask(&holder, HOST, 22).await, (wanted.0.into(), wanted.1));
        assert_eq!(lab.world.dialed().len(), 1);
    }
    drop(slots);
    // Recording asks the same of an address, and says so (`WIR-18`).
    let buyer = Signer::new(4);
    relay.update(&buyer.public(), |_, _| Ok(pass(&[]))).await.unwrap();
    for host in ["9.9.9.8", "10.0.0.1", "private.example", "blocked.example"] {
        let answer = relay.action(&buyer.control(&["record", host]), crate::testing::VISITOR).await;
        assert_eq!(answer, Ok((403, json!({"status": "refused", "reason": "address"}))), "{host}");
    }
    relay.usage = Usage::new(&relay.limits);
    assert_eq!(attempt(&relay, &lab.config, &Signer::new(3), HOST, 22).await.0, "pass");
    // An AUTH for another port than the path names.
    let (server, mut client) = sockets(&lab.config, 4096).await;
    let answer = async {
        authorize(&mut client, &holder, HOST, 443).await;
        let reason = next(&mut client).await.unwrap()["reason"].take();
        drop(client);
        reason
    };
    assert_eq!(
        tokio::join!(answer, relay.tunnel(server, HOST, "22", places(&relay))).0,
        Refusal::Auth.reason()
    );
    // An AUTH may say more than it has to, but nothing twice. Without a pass it gets one check further.
    for (repeat, wanted) in [(false, Refusal::Pass), (true, Refusal::Auth)] {
        let (server, mut client) = sockets(&lab.config, 4096).await;
        let answer = async {
            let challenge = next(&mut client).await.unwrap()["challenge"].take();
            let tags =
                json!([["relay", URL], ["challenge", challenge], ["destination", HOST, "22"], ["x", "y"]]);
            let mut text = Signer::new(3).event(NOW, tags).to_string();
            if repeat {
                text = text.replacen('{', r#"{"kind":22242,"#, 1);
            }
            client.send(Message::text(text)).await.unwrap();
            let reason = next(&mut client).await.unwrap()["reason"].take();
            drop(client);
            reason
        };
        assert_eq!(tokio::join!(answer, relay.tunnel(server, HOST, "22", places(&relay))).0, wanted.reason());
    }
}

#[tokio::test(start_paused = true)]
async fn each_wait_before_ok_has_its_deadline() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    let holder = Signer::new(1);
    relay.update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
    *lab.world.outside.lock().unwrap() = Outside::Silent;
    for (silent, reason, code, limit) in
        [(true, "auth", 1008, timing().auth_timeout), (false, "dial", 1011, timing().dial_timeout)]
    {
        let (server, mut client) = sockets(&lab.config, 4096).await;
        let start = Instant::now();
        let client = async {
            if silent {
                next(&mut client).await.unwrap();
            } else {
                authorize(&mut client, &holder, HOST, 22).await;
            }
            let answer = next(&mut client).await.unwrap();
            assert_eq!(answer, json!({"ok": false, "reason": reason}));
            assert_eq!(next(&mut client).await, Err((code, String::new())));
        };
        tokio::join!(client, relay.tunnel(server, HOST, "22", places(&relay)));
        assert!(
            (limit..limit + Duration::from_millis(50)).contains(&start.elapsed()),
            "{:?}",
            start.elapsed()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn the_lookup_takes_nothing_from_the_time_of_the_dial() {
    let _clock = StoppedClock::new();
    let (mut lab, slow, brief) = (Lab::new(), Arc::new(Held::default()), Duration::from_millis(2));
    lab.world.resolver = resolver(&[("slow.example", Name::Later(slow.clone(), HOST))]).await;
    *lab.world.outside.lock().unwrap() = Outside::Silent;
    let relay = lab.relay(Node::default());
    let holder = Signer::new(1);
    relay.update(&holder.public(), |_, _| Ok(pass(&["slow.example"]))).await.unwrap();
    let (server, client) = sockets(&lab.config, 4096).await;
    let client = async {
        // Gone when this ends, so that the relay waits for no Close.
        let mut client = client;
        authorize(&mut client, &holder, "slow.example", 22).await;
        slow.asked(2).await;
        advance(timing().dns_timeout - brief).await;
        slow.permits.add_permits(2);
        while lab.world.dialed().is_empty() {
            tokio::task::yield_now().await;
        }
        let mut answer = std::pin::pin!(next(&mut client));
        advance(timing().dial_timeout - brief).await;
        tokio::task::yield_now().await;
        assert!(answer.as_mut().now_or_never().is_none());
        advance(2 * brief).await;
        assert_eq!(answer.await, Ok(json!({"ok": false, "reason": "dial"})));
    };
    tokio::join!(client, relay.tunnel(server, "slow.example", "22", places(&relay)));
}

/// The header of a message that no limit has room for.
fn huge(opcode: u8) -> [u8; 14] {
    [0x80 | opcode, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// When a client sends its first byte too many.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Moment {
    WithTheAuth,
    WhileTheNameIsLookedUp,
    WhileTheDialIsOpen,
}

#[tokio::test]
async fn the_first_fragment_of_a_message_before_ok_ends_the_connection() {
    let mut lab = Lab::new();
    lab.world.resolver = resolver(&[("slow.example", Name::Silent)]).await;
    *lab.world.outside.lock().unwrap() = Outside::Silent;
    let holder = Signer::new(1);
    let fragment = |opcode| Message::Frame(Frame::message(vec![1], OpCode::Data(opcode), false));
    for moment in [Moment::WithTheAuth, Moment::WhileTheNameIsLookedUp, Moment::WhileTheDialIsOpen] {
        let frames =
            [fragment(Data::Binary), fragment(Data::Text), Message::binary(vec![1]), Message::text("{}")];
        for (frame, header) in frames.map(|frame| (Some(frame), 0)).into_iter().chain([(None, 1), (None, 2)])
        {
            let lab = &lab;
            lab.world.dials.lock().unwrap().clear();
            let _ = std::fs::remove_file(lab.state("passes.json"));
            let relay = lab.relay(Node::default());
            relay.update(&holder.public(), |_, _| Ok(pass(&[HOST, "slow.example"]))).await.unwrap();
            let host = if moment == Moment::WhileTheNameIsLookedUp { "slow.example" } else { HOST };
            let (server, mut client) = sockets(&lab.config, 4096).await;
            let client = async {
                authorize(&mut client, &holder, host, 22).await;
                match moment {
                    Moment::WithTheAuth => {}
                    Moment::WhileTheNameIsLookedUp => tokio::time::sleep(Duration::from_millis(30)).await,
                    Moment::WhileTheDialIsOpen => {
                        while lab.world.dialed().is_empty() {
                            tokio::task::yield_now().await;
                        }
                    }
                }
                match &frame {
                    Some(frame) => client.send(frame.clone()).await.unwrap(),
                    None => client.get_mut().write_all(&huge(header)).await.unwrap(),
                }
                let seen = next(&mut client).await;
                drop(client);
                seen
            };
            let (seen, ()) = tokio::join!(client, relay.tunnel(server, host, "22", places(&relay)));
            assert_eq!(seen, Err((1002, String::new())), "{moment:?} {frame:?}");
            let dialed = usize::from(moment == Moment::WhileTheDialIsOpen);
            assert_eq!(lab.world.dialed().len(), dialed, "{moment:?}");
        }
    }
    // Before the AUTH a binary message has no place either, from its first fragment on and at any size. Only
    // the AUTH itself can be too large.
    let relay = lab.relay(Node::default());
    for (bytes, code) in [(&[0x02, 0x81, 0, 0, 0, 0, 1][..], 1002), (&huge(2), 1002), (&huge(1), 1009)] {
        let (server, mut client) = sockets(&lab.config, 4096).await;
        let client = async {
            next(&mut client).await.unwrap();
            client.get_mut().write_all(bytes).await.unwrap();
            let seen = next(&mut client).await;
            drop(client);
            seen
        };
        let (seen, ()) = tokio::join!(client, relay.tunnel(server, HOST, "22", places(&relay)));
        assert_eq!(seen, Err((code, String::new())));
    }
}

#[tokio::test]
async fn a_pass_that_ends_while_its_dial_is_open_gets_no_ok() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    let holder = Signer::new(1);
    relay.update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
    *lab.world.outside.lock().unwrap() = Outside::Silent;
    let (server, mut client) = sockets(&lab.config, 4096).await;
    let client = async {
        authorize(&mut client, &holder, HOST, 22).await;
        while lab.world.dialed().is_empty() {
            tokio::task::yield_now().await;
        }
        relay.administer(Admin::Block(HOST.into())).await.unwrap();
        (next(&mut client).await.unwrap(), next(&mut client).await.unwrap_err())
    };
    let (seen, ()) = tokio::join!(client, relay.tunnel(server, HOST, "22", places(&relay)));
    assert_eq!(seen, (json!({"ok": false, "reason": "destination"}), (1008, "destination".into())));
    assert!(held(&relay.state).allowed(&holder.public(), HOST, NOW).is_err());
}

#[tokio::test]
async fn what_the_machine_says_is_read_while_nobody_waits_for_the_state() {
    let lab = Lab::new();
    let mut relay = lab.relay(Node::default());
    let holder = Signer::new(1);
    relay.update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
    let (state, looks) = (relay.state.clone(), Arc::new(std::sync::Mutex::new(Vec::new())));
    let seen = looks.clone();
    relay.machine.interfaces = Box::new(move || {
        seen.lock().unwrap().push(state.try_lock().is_ok());
        Some(vec![])
    });
    assert_eq!(attempt(&relay, &lab.config, &holder, HOST, 22).await.0, "dial");
    assert!(relay.action(&holder.control(&["record", "1.1.1.1"]), crate::testing::VISITOR).await.is_ok());
    // Twice for the dial, before its lookup counts and when it starts, and once for the record.
    assert_eq!(*looks.lock().unwrap(), [true; 3]);
}

#[tokio::test]
async fn a_block_right_before_the_dial_is_a_refused_address_unless_the_pass_ended_too() {
    for (revoked, wanted) in [(false, "address"), (true, "pass")] {
        let lab = Lab::new();
        let mut relay = lab.relay(Node::default());
        let holder = Signer::new(1);
        relay.update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let (state, looks) = (relay.state.clone(), std::sync::atomic::AtomicUsize::new(0));
        relay.machine.interfaces = Box::new(move || {
            // The second look is the one of the dial.
            if looks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 1 {
                let mut state = held(&state);
                Arc::make_mut(&mut state.records.blocked).insert(HOST.into());
                Arc::make_mut(&mut state.records.passes).values_mut().for_each(|pass| pass.revoked = revoked);
            }
            Some(vec![])
        });
        assert_eq!(attempt(&relay, &lab.config, &holder, HOST, 22).await, (wanted.into(), 1008));
        assert!(lab.world.dialed().is_empty());
    }
}

#[tokio::test]
async fn a_pass_has_only_so_many_names_looked_up_at_once() {
    let (mut lab, slow) = (Lab::new(), Arc::new(Held::default()));
    let names = ["a.example", "b.example", "c.example", "d.example"];
    let answers = names.map(|name| (name, Name::Later(slow.clone(), HOST)));
    lab.world.resolver = resolver(&answers).await;
    let relay = lab.relay(Node::default());
    let [one, other] = [1, 2].map(|n| Signer::new(n).public());
    let most = relay.limits.lookups_per_pass;
    let all = async {
        tokio::join!(
            relay.lookup(&one, names[0], 22),
            relay.lookup(&one, names[1], 22),
            relay.lookup(&one, names[2], 22),
            relay.lookup(&one, names[3], 22),
        )
    };
    let watch = async {
        // Each takes two questions, and no more come.
        slow.asked(2 * most).await;
        assert!(tokio::time::timeout(Duration::from_millis(50), slow.asked(2 * most + 1)).await.is_err());
        // Neither an address nor another pass waits for them.
        assert!(relay.lookup(&one, HOST, 22).await.is_ok());
        let more = async {
            slow.asked(2 * most + 2).await;
            slow.permits.add_permits(100);
        };
        assert!(tokio::join!(relay.lookup(&other, names[0], 22), more).0.is_ok());
    };
    let ((a, b, c, d), ()) = tokio::join!(all, watch);
    assert!([a, b, c, d].iter().all(Result::is_ok));
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_a_turn_counts_as_time_of_the_lookup() {
    let mut lab = Lab::new();
    lab.world.resolver = resolver(&[("slow.example", Name::Silent)]).await;
    let relay = lab.relay(Node::default());
    let (key, start) = (Signer::new(1).public(), Instant::now());
    let lookups = (0..3 * relay.limits.lookups_per_pass).map(|_| relay.lookup(&key, "slow.example", 22));
    for answer in futures_util::future::join_all(lookups).await {
        assert_eq!(answer, Err(Refusal::ResolverTimeout));
    }
    assert!(start.elapsed() < timing().dns_timeout * 3 / 2, "{:?}", start.elapsed());

    // The same when no turn comes at all.
    let of = format!("names of {key}");
    let turns = (0..relay.limits.lookups_per_pass).map(|_| relay.turn(&of, relay.limits.lookups_per_pass));
    let _turns = futures_util::future::join_all(turns).await;
    let lookup = relay.lookup(&key, "slow.example", 22);
    let answer = tokio::time::timeout(timing().dns_timeout * 3 / 2, lookup).await;
    assert_eq!(answer, Ok(Err(Refusal::ResolverTimeout)));
}

#[tokio::test]
async fn a_state_volume_that_hangs_holds_up_no_tunnel() {
    let lab = Lab::new();
    *lab.world.outside.lock().unwrap() = crate::testing::echo().await;
    let tls = RotatingTls::new(&lab.config.tls, &lab.config.url, Some(&lab.world.trust)).unwrap();
    let mut relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let holder = Signer::new(1);
    let key = holder.public();
    relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
    relay.limits.ledger_timeout = Duration::from_millis(50);
    let (server, mut client) = sockets(&lab.config, 4096).await;
    let client = async {
        authorize(&mut client, &holder, HOST, 22).await;
        assert_eq!(next(&mut client).await, Ok(json!({"ok": true})));
        // Opening this for writing waits until somebody reads.
        let pipe = lab.state("passes.json.new");
        nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let mut revoke = std::pin::pin!(relay.revoke(&key));
        assert!(revoke.as_mut().now_or_never().is_none());
        client.send(Message::binary(b"on".to_vec())).await.unwrap();
        let back = tokio::select! { biased; back = client.next() => back, _ = &mut revoke => None };
        assert_eq!(back.unwrap().unwrap(), Message::binary(b"on".to_vec()));
        // The revocation is not acknowledged, and nothing is sold meanwhile.
        assert!(revoke.await.is_err());
        let report = relay.health_details(&tls);
        assert_eq!(
            (report.0, &report.1["ledger"], &report.1["sales"]),
            (200, &json!("slow"), &json!("paused"))
        );
        let buy = relay.purchase(&Signer::new(2).public(), true, crate::testing::VISITOR).await;
        assert_eq!(buy.unwrap().1["reason"], "sales-paused");
        assert_eq!(relay.invoices.issued.load(std::sync::atomic::Ordering::Relaxed), 0);
        // The write ends in a failure, because a pipe cannot be synced. The next one can be made.
        let reader = pipe.clone();
        tokio::task::spawn_blocking(|| std::fs::read(reader)).await.unwrap().unwrap();
        std::fs::remove_file(&pipe).unwrap();
        while relay.revoke(&key).await.is_err() {}
        assert_eq!(next(&mut client).await, Err((1008, "pass".into())));
        assert_eq!(relay.health_details(&tls).1["ledger"], "ok");
    };
    tokio::join!(relay.tunnel(server, HOST, "22", places(&relay)), client);
}

#[tokio::test(start_paused = true)]
async fn a_file_that_hangs_holds_up_no_tunnel_and_an_old_inventory_starts_no_dial() {
    let holder = Signer::new(1);
    for inventory_hangs in [true, false] {
        let mut lab = Lab::new();
        let poll = Duration::from_secs(5);
        lab.config.limits.maintenance_poll = poll;
        let tls = RotatingTls::new(&lab.config.tls, &lab.config.url, Some(&lab.world.trust)).unwrap();
        *lab.world.outside.lock().unwrap() = crate::testing::echo().await;
        let relay = lab.relay(Node::default());
        relay.update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let shown = || relay.health_details(&tls).1["inventory"].take();
        let reads = async |wanted: &str| {
            while shown() != wanted {
                tokio::task::yield_now().await;
            }
        };
        let (server, mut client) = sockets(&lab.config, 4096).await;
        let work = async {
            authorize(&mut client, &holder, HOST, 22).await;
            assert_eq!(next(&mut client).await, Ok(json!({"ok": true})));
            // Opening this for reading waits until somebody writes.
            let path = if inventory_hangs { &lab.config.paid.inventory_file } else { &lab.config.tls.cert };
            std::fs::remove_file(path).unwrap();
            nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRWXU).unwrap();
            let (release, released) = std::sync::mpsc::channel();
            let pipe = path.clone();
            let writer = std::thread::spawn(move || {
                let _ = released.recv_timeout(Duration::from_secs(10));
                // Whoever reads it now gets nothing, and the next one finds no file. Opened both ways, it waits for
                // nobody.
                let both = std::fs::File::options().read(true).write(true).open(&pipe);
                std::fs::remove_file(pipe).unwrap();
                drop(both.unwrap());
            });
            for _ in 0..3 {
                advance(poll).await;
                client.send(Message::binary(b"on".to_vec())).await.unwrap();
                assert_eq!(client.next().await.unwrap().unwrap(), Message::binary(b"on".to_vec()));
            }
            assert!(!writer.is_finished(), "the relay waited for the file");
            *lab.world.outside.lock().unwrap() = Outside::Refused;
            reads(if inventory_hangs { "cannot be read in time" } else { "current" }).await;
            // The clock stands still while a thread waits for the file.
            let clock = async {
                loop {
                    for _ in 0..100 {
                        tokio::task::yield_now().await;
                    }
                    advance(timing().dns_timeout / 10).await;
                }
            };
            let dial = tokio::select! {
                dial = attempt(&relay, &lab.config, &holder, HOST, 22) => dial,
                () = clock, if inventory_hangs => unreachable!(),
            };
            assert_eq!(dial.0, if inventory_hangs { "address" } else { "dial" });
            release.send(()).unwrap();
            writer.join().unwrap();
            // One that the operator puts there counts after the next round.
            for (until, wanted) in [(NOW, "expired"), (NOW + 90 * 86400, "current")] {
                lab.inventory(until);
                advance(poll).await;
                reads(wanted).await;
            }
            assert_eq!(attempt(&relay, &lab.config, &holder, HOST, 22).await.0, "dial");
            // A dial waits for no round.
            advance(timing().min_spacing).await;
            lab.inventory(NOW);
            assert_eq!(attempt(&relay, &lab.config, &holder, HOST, 22).await.0, "address");
        };
        tokio::select! {
            _ = relay.refresh(&tls) => {}
            _ = relay.tunnel(server, HOST, "22", places(&relay)) => panic!("the tunnel ended"),
            _ = work => {}
        }
    }
}

type Client = WebSocketStream<Box<dyn Io>>;

/// A tunnel through a relay on loopback, and the destination's end of it. Neither end has much room for what it does
/// not read.
async fn through<'a>(lab: &'a Lab, holder: &Signer) -> (Served<'a>, Client, TcpStream) {
    let (listener, outside) = destination().await;
    socket2::SockRef::from(&listener).set_recv_buffer_size(4096).unwrap();
    *lab.world.outside.lock().unwrap() = outside;
    lab.relay(Node::default()).update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
    let served = lab.serve().await;
    // The ledger is that of a restart, so nothing is dialed for a window.
    advance(timing().window + Duration::from_secs(1)).await;
    let near = TcpSocket::new_v4().unwrap();
    near.set_recv_buffer_size(4096).unwrap();
    let tls = served.tls_over(near.connect(served.address).await.unwrap()).await;
    let mut ws = client_async(format!("{URL}v2/tcp/{HOST}/22"), tls).await.unwrap().0;
    authorize(&mut ws, holder, HOST, 22).await;
    assert_eq!(next(&mut ws).await, Ok(json!({"ok": true})));
    (served, ws, listener.accept().await.unwrap().0)
}

fn numbered(bytes: usize) -> Vec<u8> {
    (0..bytes).map(|n| (n % 251) as u8).collect()
}

#[tokio::test(start_paused = true)]
async fn what_came_before_a_close_reaches_a_destination_that_goes_on_reading() {
    let (_clock, lab, holder, sent) = (StoppedClock::new(), Lab::new(), Signer::new(1), numbered(60_000));
    let (_served, mut ws, mut tcp) = through(&lab, &holder).await;
    tcp.write_all(b"unread").await.unwrap();
    ws.send(Message::binary(sent.clone())).await.unwrap();
    ws.close(None).await.unwrap();
    while ws.next().await.is_some() {}
    // The client has its answer and is gone. The destination takes its time, and talks.
    drop(ws);
    let (start, mut arrived, mut piece) = (Instant::now(), Vec::<u8>::new(), [0; 5000]);
    loop {
        match tcp.read(&mut piece).await.unwrap() {
            0 => break,
            read => arrived.extend(&piece[..read]),
        }
        tcp.write_all(b"more").await.unwrap();
        advance(lab.config.limits.write_stall / 10).await;
    }
    assert!(arrived == sent, "{}", arrived.len());
    assert!(start.elapsed() > lab.config.limits.write_stall, "{:?}", start.elapsed());
}

#[tokio::test(start_paused = true)]
async fn what_came_before_the_end_of_a_destination_reaches_a_client_that_goes_on_reading() {
    let (_clock, lab, holder, sent) = (StoppedClock::new(), Lab::new(), Signer::new(1), numbered(200_000));
    let (_served, mut ws, mut tcp) = through(&lab, &holder).await;
    let far = async {
        let (mut from, mut to) = tcp.split();
        let write = async {
            to.write_all(&sent).await.unwrap();
            to.shutdown().await.unwrap();
        };
        let mut late = Vec::new();
        tokio::join!(write, from.read_to_end(&mut late)).1.unwrap();
        Instant::now()
    };
    let near = async {
        let mut arrived = Vec::new();
        loop {
            advance(lab.config.limits.send_timeout).await;
            match ws.next().await.unwrap().unwrap() {
                Message::Binary(data) => arrived.extend(data),
                close => {
                    let done = CloseFrame { code: 1000.into(), reason: "".into() };
                    assert_eq!((close, arrived.len()), (Message::Close(Some(done)), sent.len()));
                    break assert!(arrived == sent);
                }
            }
            // It is in no hurry, and still talks.
            let _ = ws.send(Message::binary(b"more".to_vec())).await;
        }
        Instant::now()
    };
    let (ended, read) = tokio::join!(far, near);
    assert!(read - ended > 2 * lab.config.limits.send_timeout, "{:?}", read - ended);
}

#[tokio::test(start_paused = true)]
async fn the_last_bytes_keep_a_place_for_a_while_and_not_past_the_pass() {
    let holder = Signer::new(1);
    for (client_ends, revoked) in [(true, false), (true, true), (false, false)] {
        let (_clock, mut lab) = (StoppedClock::new(), Lab::new());
        lab.config.limits.sessions_per_pass = 1;
        let (served, mut ws, mut tcp) = through(&lab, &holder).await;
        if client_ends {
            ws.send(Message::binary(numbered(60_000))).await.unwrap();
            ws.close(None).await.unwrap();
            while ws.next().await.is_some() {}
        } else {
            tcp.write_all(&numbered(60_000)).await.unwrap();
            tcp.shutdown().await.unwrap();
            // The relay has read it all and let go.
            assert_eq!(tcp.read(&mut [0]).await.unwrap(), 0);
        }
        // Enough time for the next dial, so that only the place is missing.
        advance(timing().min_spacing).await;
        assert_eq!(served.tunnel(&holder, HOST, 22).await.1["reason"], "pace");
        if revoked {
            assert_eq!(served.post(&holder.control(&["revoke"])).await.1["status"], "revoked");
        } else {
            // Nobody takes anything.
            advance(lab.config.limits.write_stall + timing().min_spacing).await;
            // There is a place for the next one, which finds no listener any more.
            assert_eq!(served.tunnel(&holder, HOST, 22).await.1["reason"], "dial");
        }
        if client_ends {
            // Nobody is there any more to take this.
            tcp.write_all(b"late").await.unwrap();
            let reset = tcp.read_to_end(&mut Vec::new()).await.unwrap_err();
            assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn all_bytes_arrive_both_ways_after_every_buffer_on_the_way_was_full() {
    let (lab, holder) = (Lab::new(), Signer::new(1));
    let (_served, ws, tcp) = through(&lab, &holder).await;
    let ((mut sink, mut stream), (mut from, mut to)) = (ws.split(), tcp.into_split());
    // How much each side has sent, and whether it still sends.
    let (up, down) = (Cell::new((0, true)), Cell::new((0, true)));
    let full = Cell::new(false);
    let piece = |at: usize| (at..at + 10_000).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    let from_client = async {
        while up.get().1 {
            sink.send(Message::binary(piece(up.get().0))).await.unwrap();
            up.set((up.get().0 + 10_000, !full.get()));
        }
    };
    let from_destination = async {
        while down.get().1 {
            to.write_all(&piece(down.get().0)).await.unwrap();
            down.set((down.get().0 + 10_000, !full.get()));
        }
    };
    let readers = async {
        let mut before = None;
        while before.replace((up.get(), down.get())) != Some((up.get(), down.get())) {
            tokio::time::sleep(lab.config.limits.write_stall / 4).await;
        }
        full.set(true);
        let at_client = async {
            let mut arrived = Vec::new();
            while down.get().1 || arrived.len() < down.get().0 {
                arrived.extend(stream.next().await.unwrap().unwrap().into_data());
            }
            assert!(arrived == numbered(down.get().0));
        };
        let at_destination = async {
            let (mut arrived, mut bytes) = (Vec::<u8>::new(), [0; 16384]);
            while up.get().1 || arrived.len() < up.get().0 {
                let read = from.read(&mut bytes).await.unwrap();
                arrived.extend(&bytes[..read]);
            }
            assert!(arrived == numbered(up.get().0));
        };
        tokio::join!(at_client, at_destination)
    };
    tokio::join!(from_client, from_destination, readers);
}

#[tokio::test(start_paused = true)]
async fn text_in_an_open_tunnel_ends_it_from_its_first_frame_on() {
    let whole =
        |first: u8, payload: &[u8]| [&[first, 0x80 | payload.len() as u8, 0, 0, 0, 0], payload].concat();
    for (name, text) in [
        ("short", whole(0x81, b"text")),
        ("empty", whole(0x81, b"")),
        ("no UTF-8", whole(0x81, &[0xff; 4])),
        ("only its first fragment", whole(0x01, b"text")),
        ("in the middle of a binary message", [whole(0x02, b"part"), whole(0x81, b"text")].concat()),
        ("longer than any limit", huge(1).to_vec()),
        ("only its first byte", vec![0x81]),
        ("with a Close behind it", [whole(0x81, b"text"), whole(0x88, b"")].concat()),
    ] {
        let (lab, holder) = (Lab::new(), Signer::new(1));
        let (_served, mut ws, mut tcp) = through(&lab, &holder).await;
        // Both in one piece, so that the relay reads them at once.
        ws.get_mut().write_all(&[whole(0x82, b"before"), text].concat()).await.unwrap();
        assert_eq!(next(&mut ws).await, Err((1002, String::new())), "{name}");
        let mut arrived = Vec::new();
        tcp.read_to_end(&mut arrived).await.unwrap();
        assert_eq!(arrived, b"before", "{name}");
    }
}
