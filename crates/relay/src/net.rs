//! Transport plumbing: TLS, and the WebSocket with a watch on what a client has begun to send.

use crate::{
    auth,
    limits::Flow,
    timing::{Limits, timing},
};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::rustls::{
    self, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error, Message,
        protocol::{CloseFrame, WebSocketConfig, frame::Frame},
    },
};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub type Ws = WebSocketStream<Watched<Box<dyn Io>>>;

pub fn ws_config(limits: &Limits) -> WebSocketConfig {
    // An AUTH may be as large as the specification allows, whatever a data message may be.
    let largest = limits.message_max_bytes.max(timing().auth_max_bytes);
    WebSocketConfig::default()
        .max_message_size(Some(largest))
        .max_frame_size(Some(largest))
        .read_buffer_size(16384)
        .write_buffer_size(0)
        .max_write_buffer_size(131_072)
}

/// A client's byte stream, read past on its way to the WebSocket library. The library hands over
/// whole messages; `WIR-8` and `WIR-10` are about a message from its first fragment on. So this
/// follows the frame headers and tells how many data messages have begun.
pub struct Watched<S> {
    inner: S,
    /// Off until the upgrade is done, because the request is not made of frames.
    watching: bool,
    header: Vec<u8>,
    /// Bytes of the current frame still to come after its header.
    payload: u64,
    pub messages: usize,
    pub binary: bool,
    /// Whether a Close has begun.
    closing: bool,
    /// Whether the library gets nothing from the first byte of a text message on. In an open tunnel that byte ends
    /// it, and the library would have its own word for a message that is too long, no UTF-8 or not complete.
    pub no_text: bool,
    /// Whether such a byte is here.
    pub text: bool,
    /// What a smaller frame costs of the bandwidth.
    pub least: usize,
    /// The most that a frame costs, however long its header says it is. A longer one ends the connection.
    most: usize,
    /// How much is read after a Close before OK.
    rest: usize,
    /// What all frames cost whose header is here.
    pub cost: usize,
    /// How many bytes the stream has taken from the library to send.
    pub taken: u64,
    /// In an open tunnel an output error is noted in `output_failed` and not returned. The library also writes when
    /// it reads, to answer a ping, and would stop reading then.
    pub outlives_output: bool,
    /// What the library sends is dropped from then on.
    pub output_failed: bool,
}

impl<S> Watched<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            watching: false,
            header: Vec::new(),
            payload: 0,
            messages: 0,
            binary: false,
            closing: false,
            no_text: false,
            text: false,
            least: 0,
            most: 0,
            rest: 0,
            cost: 0,
            taken: 0,
            outlives_output: false,
            output_failed: false,
        }
    }

    pub fn watch(&mut self, limits: &Limits) {
        self.watching = true;
        self.least = limits.message_min_bytes;
        self.most = limits.message_max_bytes;
        self.rest = limits.refused_read_bytes;
    }

    fn survive(&mut self, error: std::io::Error, cx: &Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.outlives_output {
            return Poll::Ready(Err(error));
        }
        self.output_failed = true;
        // The direction that sends may be waiting for its destination, and has to notice.
        cx.waker().wake_by_ref();
        Poll::Ready(Ok(()))
    }

    /// Whether the client's Close is here to its last byte.
    fn closed(&self) -> bool {
        self.closing && self.header.is_empty() && self.payload == 0
    }

    /// Follows the frames, and returns how many of the bytes the library may have: none after the client's Close.
    fn follow(&mut self, all: &[u8]) -> usize {
        let (mut bytes, mut passed) = (all, all.len());
        while !bytes.is_empty() && !self.closed() {
            if self.payload > 0 {
                let skipped = self.payload.min(bytes.len() as u64);
                self.payload -= skipped;
                bytes = &bytes[skipped as usize..];
                continue;
            }
            let [first, rest @ ..] = bytes else { break };
            if self.no_text && !self.text && self.header.is_empty() && first & 15 == 1 {
                self.text = true;
                passed = all.len() - bytes.len();
            }
            bytes = rest;
            // The first byte already says that a text (1) or binary (2) message begins here.
            if self.header.is_empty() && matches!(first & 15, 1 | 2) {
                self.messages += 1;
                self.binary |= first & 15 == 2;
            }
            self.closing |= self.header.is_empty() && first & 15 == 8;
            self.header.push(*first);
            let Some(second) = self.header.get(1) else { continue };
            let extended = match second & 127 {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            let mask = if second & 128 == 0 { 0 } else { 4 };
            if self.header.len() == 2 + extended + mask {
                self.payload = match extended {
                    0 => u64::from(second & 127),
                    _ => self.header[2..2 + extended].iter().fold(0, |n, byte| n << 8 | u64::from(*byte)),
                };
                self.header.clear();
                self.cost = self.cost.saturating_add((self.payload as usize).min(self.most).max(self.least));
            }
        }
        passed.min(all.len() - bytes.len())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Whoever polls looks at `text` then.
        if self.no_text && self.text {
            return Poll::Pending;
        }
        // Nothing counts after the client's Close, so for the relay the stream ends there.
        if self.closed() {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if self.watching && buf.filled().len() > before {
            let passed = self.follow(&buf.filled()[before..]);
            buf.set_filled(before + passed);
            if passed == 0 {
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.output_failed {
            return Poll::Ready(Ok(bytes.len()));
        }
        match ready!(Pin::new(&mut self.inner).poll_write(cx, bytes)) {
            Ok(taken) => {
                self.taken += taken as u64;
                Poll::Ready(Ok(taken))
            }
            Err(error) => self.survive(error, cx).map_ok(|()| bytes.len()),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.output_failed {
            return Poll::Ready(Ok(()));
        }
        match ready!(Pin::new(&mut self.inner).poll_flush(cx)) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) => self.survive(error, cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// How a connection ends.
#[derive(Debug, PartialEq, Eq)]
pub enum Ending {
    /// The client closed; the library has the answer ready.
    ReplyToClose,
    Close(u16, &'static str),
    Disconnect,
}

/// What it means that `frame` came where only control frames may.
pub fn ended(frame: Option<Result<Message, Error>>) -> Ending {
    match frame {
        Some(Ok(Message::Close(_))) => Ending::ReplyToClose,
        Some(Ok(_)) => Ending::Close(1002, ""),
        Some(Err(Error::Capacity(_))) => Ending::Close(1009, ""),
        _ => Ending::Disconnect,
    }
}

/// Reads whatever has arrived up to the next message that is no ping or pong.
fn poll_message(ws: &mut Ws, cx: &mut Context<'_>) -> Poll<Option<Result<Message, Error>>> {
    loop {
        match ready!(ws.poll_next_unpin(cx)) {
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            other => return Poll::Ready(other),
        }
    }
}

/// The AUTH: one text message. A binary one ends the connection from its first byte on.
pub async fn auth_message(ws: &mut Ws) -> Result<Value, Ending> {
    std::future::poll_fn(|cx| match poll_message(ws, cx) {
        Poll::Pending if ws.get_ref().binary => Poll::Ready(Err(Ending::Close(1002, ""))),
        Poll::Pending => Poll::Pending,
        Poll::Ready(Some(Ok(Message::Text(text)))) if text.len() <= timing().auth_max_bytes => {
            Poll::Ready(Ok(auth::event(text.as_bytes()).unwrap_or(Value::Null)))
        }
        Poll::Ready(Some(Ok(Message::Text(_)))) => Poll::Ready(Err(Ending::Close(1009, ""))),
        // Only an AUTH has a size. A binary message is out of place at any.
        Poll::Ready(Some(Err(Error::Capacity(_)))) if ws.get_ref().binary => {
            Poll::Ready(Err(Ending::Close(1002, "")))
        }
        Poll::Ready(other) => Poll::Ready(Err(ended(other))),
    })
    .await
}

/// Ready once the client closes, or begins any message after its AUTH (`WIR-8`, `WIR-12`).
pub fn poll_early(ws: &mut Ws, cx: &mut Context<'_>) -> Poll<Ending> {
    match poll_message(ws, cx) {
        Poll::Pending if ws.get_ref().messages > 1 => Poll::Ready(Ending::Close(1002, "")),
        Poll::Pending => Poll::Pending,
        // Out of place comes before too large.
        Poll::Ready(Some(Err(Error::Capacity(_)))) => Poll::Ready(Ending::Close(1002, "")),
        Poll::Ready(frame) => Poll::Ready(ended(frame)),
    }
}

pub async fn send_json(ws: &mut Ws, value: Value, within: Duration) -> bool {
    matches!(tokio::time::timeout(within, ws.send(Message::text(value.to_string()))).await, Ok(Ok(())))
}

/// Sends a Close and waits for the client's own, so that the code and the reason arrive: a stream that is dropped
/// with something unread can take back what was sent last. `instead` puts the Close in the place of a message that
/// the library holds and of which the stream has taken nothing. That goes past the library, so that the message
/// never goes out. What still comes is dropped. It costs the bandwidth of a tunnel, its `flow`. Without one, before
/// OK, it costs none, and the relay reads no more than `refused_read_bytes`.
pub async fn close(
    ws: &mut Ws,
    (code, reason): (u16, &'static str),
    instead: bool,
    flow: Option<&Flow<'_>>,
    within: Duration,
) {
    let frame = CloseFrame { code: code.into(), reason: reason.into() };
    let least = ws.get_ref().least;
    let mut left = if flow.is_some() { usize::MAX } else { ws.get_ref().rest };
    ws.get_mut().no_text = false;
    let _ = tokio::time::timeout(within, async {
        if instead {
            let mut bytes = Vec::new();
            Frame::close(Some(frame)).format(&mut bytes)?;
            ws.get_mut().write_all(&bytes).await?;
            ws.get_mut().flush().await?;
        } else {
            ws.send(Message::Close(Some(frame))).await?;
        }
        let mut rest = [0; 4096];
        while left > 0 {
            let most = left.min(rest.len());
            let read = ws.get_mut().read(&mut rest[..most]).await?;
            if read == 0 {
                break;
            }
            let cost = read.max(least);
            match flow {
                Some(flow) => flow.transfer(cost).await,
                None => left = left.saturating_sub(cost),
            }
        }
        Ok::<_, Error>(())
    })
    .await;
}

// The provider without a post-quantum key exchange, for its light build. What a tunnel carries has an
// end-to-end protection of its own (`OVR-2`).
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn acceptor(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<tokio_rustls::TlsAcceptor, rustls::Error> {
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Trust anchors: `bundle`, else the one `SSL_CERT_FILE` names, else the system's.
pub fn roots(bundle: Option<&Path>) -> Result<RootCertStore, String> {
    const SYSTEM: [&str; 3] = [
        "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Arch, Alpine, NixOS
        "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora and its family
        "/etc/ssl/cert.pem",                  // macOS
    ];
    let path = bundle
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("SSL_CERT_FILE").map(PathBuf::from))
        .or_else(|| SYSTEM.map(PathBuf::from).into_iter().find(|path| path.is_file()))
        .ok_or("no system certificate bundle found: set SSL_CERT_FILE")?;
    let pem = std::fs::read(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let mut store = RootCertStore::empty();
    let certs = CertificateDer::pem_slice_iter(&pem).filter_map(Result::ok);
    if store.add_parsable_certificates(certs).0 == 0 {
        return Err(format!("{} holds no usable certificate", path.display()));
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_counts_from_its_first_byte_however_the_stream_is_cut() {
        // A text message in two fragments with a masked ping between them, then binary ones whose
        // lengths take each of the three forms. Every payload is full of bytes that look like headers.
        let frame = |first: u8, masked: bool, payload: usize| {
            let mask = if masked { 128 } else { 0 };
            let mut bytes = vec![first];
            match payload {
                0..126 => bytes.push(mask | payload as u8),
                126..65536 => {
                    bytes.push(mask | 126);
                    bytes.extend((payload as u16).to_be_bytes());
                }
                _ => {
                    bytes.push(mask | 127);
                    bytes.extend((payload as u64).to_be_bytes());
                }
            }
            bytes.extend(vec![0x81; if masked { 4 } else { 0 } + payload]);
            bytes
        };
        let text = [frame(0x01, true, 3), frame(0x89, true, 2), frame(0x80, true, 200)].concat();
        let parts = [text, frame(0x82, true, 0), frame(0x02, true, 70_000), frame(0x80, false, 5)];
        let stream = parts.concat();
        for step in [1, 2, 3, 7, 4096, stream.len()] {
            let mut watched = Watched::new(());
            stream.chunks(step).for_each(|bytes| assert_eq!(watched.follow(bytes), bytes.len()));
            assert_eq!((watched.messages, watched.payload), (3, 0), "{step}");
        }
        let mut watched = Watched::new(());
        watched.follow(&parts[0]);
        assert_eq!((watched.messages, watched.binary), (1, false));
        watched.follow(&[0x02]);
        assert_eq!((watched.messages, watched.binary), (2, true));
        // Nothing counts after a Close, wherever a read ends.
        let close = frame(0x88, true, 2);
        let after = [&close[..], &frame(0x82, true, 9)].concat();
        assert_eq!(Watched::new(()).follow(&after), close.len());
    }
}
