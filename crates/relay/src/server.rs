//! `serve`: the public listener. It answers `/pass` and carries tunnels below `/v2/`, and knows no other
//! path.

use crate::{
    config::Config,
    lnd::Invoices,
    log,
    machine::Machine,
    net::{self, Io, Watched, Ws},
    operations::RotatingTls,
    relay::Relay,
    tunnel::transport,
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::OwnedSemaphorePermit,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

pub async fn serve(config: Config) -> Result<(), String> {
    let listener = TcpListener::bind(config.listen).await.map_err(|e| {
        format!("listen cannot be bound ({e}). Free the port or choose an available address and port.")
    })?;
    let task = start(listener, &config, Machine::default())?;
    log(format_args!("serving"));
    Err(task.await.unwrap_or_else(|e| e.to_string()))
}

/// Serves on `listener` until the task is aborted, or ends by itself and says why.
pub fn start(listener: TcpListener, config: &Config, machine: Machine) -> Result<JoinHandle<String>, String> {
    let tls = RotatingTls::new(&config.tls, &config.url, machine.trust.as_deref())?;
    let relay = Arc::new(Relay::open(&config.url, &config.paid, &config.limits, machine)?);
    let (ready, admin) = relay.local_listeners()?;
    Ok(tokio::spawn(async move {
        let maintenance = async {
            tokio::select! {
                _ = relay.wait_for_wrong_node() => {}
                _ = relay.reconcile() => {}
                _ = relay.admin(admin) => {}
                _ = relay.readiness(ready, &tls) => {}
                _ = relay.refresh(&tls) => {}
                _ = relay.usage.expire() => {}
                _ = relay.backup() => {}
                _ = relay.follow_changes() => {}
            }
        };
        tokio::select! {
            _ = maintenance => "the node at lnd_host is not the one expected_node_pubkey names".into(),
            never = accept(&relay, &listener, &tls) => match never {},
        }
    }))
}

async fn accept(relay: &Arc<Relay>, listener: &TcpListener, tls: &RotatingTls) -> std::convert::Infallible {
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            // Out of file descriptors, for one: wait for connections to end instead of spinning.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let accepted = Instant::now();
        let Ok(total) = relay.usage.total.clone().try_acquire_owned() else { continue };
        let Ok(permit) = relay.usage.handshakes.clone().try_acquire_owned() else { continue };
        let (relay, acceptor) = (relay.clone(), tls.acceptor());
        tokio::spawn(async move {
            let _total = total;
            relay.connection(tcp, (peer, accepted), acceptor, permit).await;
        });
    }
}

impl<B: Invoices> Relay<B> {
    async fn connection(
        &self,
        mut tcp: TcpStream,
        (peer, accepted): (SocketAddr, Instant),
        acceptor: tokio_rustls::TlsAcceptor,
        permit: OwnedSemaphorePermit,
    ) {
        let Some((visitor, guest)) = self.visitor(&mut tcp, peer, accepted).await else { return };
        let Ok(tcp) = transport(tcp, &self.limits) else { return };
        let Ok(Ok(tls)) = timeout(self.limits.handshake_timeout, acceptor.accept(tcp)).await else { return };
        let request = self.request(Box::new(tls), visitor);
        let Ok(Some((mut ws, path))) = timeout(self.limits.request_timeout, request).await else { return };
        let parts: Vec<&str> = path.split('/').collect();
        match parts[..] {
            ["", "v2", "tcp", host, port] => self.tunnel(ws, host, port, (permit, guest)).await,
            _ => net::close(&mut ws, 1008, "", self.limits.send_timeout).await,
        }
    }

    /// Answers a request for `/pass`, or upgrades to a WebSocket and returns it with its path.
    async fn request(&self, mut stream: Box<dyn Io>, visitor: IpAddr) -> Option<(Ws, String)> {
        let mut head = Vec::new();
        let mut searched = 0;
        let end = loop {
            if let Some(end) = head[searched..].windows(4).position(|end| end == b"\r\n\r\n") {
                break searched + end + 4;
            }
            searched = head.len().saturating_sub(3);
            if head.len() >= self.limits.request_max_bytes || stream.read_buf(&mut head).await.ok()? == 0 {
                return None;
            }
        };
        if end > self.limits.request_max_bytes {
            return None;
        }
        if head.starts_with(b"POST /pass HTTP/1.1\r\n") || head.starts_with(b"GET /pass HTTP/1.1\r\n") {
            self.http(&mut stream, &head, visitor).await;
            return None;
        }
        // Any other host, or a query, asks for something that is not here.
        let ours = self.addressed(&head);
        let path = OnceLock::new();
        #[allow(clippy::result_large_err)] // the library's signature
        let callback = |request: &Request, response: Response| {
            let ours = ours && request.uri().query().is_none();
            let _ = path.set(if ours { request.uri().path().to_owned() } else { String::new() });
            Ok(response)
        };
        let (read, write) = tokio::io::split(stream);
        let whole: Box<dyn Io> = Box::new(tokio::io::join(std::io::Cursor::new(head).chain(read), write));
        let config = Some(net::ws_config(&self.limits));
        let mut ws = tokio_tungstenite::accept_hdr_async_with_config(Watched::new(whole), callback, config)
            .await
            .ok()?;
        ws.get_mut().watch();
        Some((ws, path.into_inner().unwrap_or_default()))
    }
}
