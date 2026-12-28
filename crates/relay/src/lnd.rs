//! Unary LND gRPC with a pinned peer and one verified node per connection.

use crate::{net::provider, settings::Settings, timing::Limits};
use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use prost::{Message, bytes::Bytes};
use std::{io::Read, sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_rustls::{
    TlsConnector,
    rustls::{
        CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
        client::{
            Resumption,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            verify_server_name,
        },
        crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
        server::ParsedCertificate,
    },
};

/// The node that sells the passes' invoices.
pub trait Invoices: Send + Sync {
    /// Checks that it is the expected one. Returns the time of the newest block it knows, in Unix seconds; 0 if it
    /// names none.
    async fn verify(&self) -> Result<u64, InvoiceError>;
    /// A new invoice: its payment hash and its text.
    async fn issue(&self, sats: u64) -> Result<(String, String), InvoiceError>;
    /// When an invoice was paid, in Unix seconds; 0 when it ended unpaid, `None` while it can still be
    /// paid.
    async fn settlement(&self, hash: &str, sats: u64, payment: &str) -> Result<Option<u64>, InvoiceError>;
    /// Whether the node reports that an invoice ended unpaid and can no longer be paid.
    async fn ended(&self, hash: &str) -> Result<bool, InvoiceError>;
}
// LND's default self-signed server certificate has CA:TRUE. Trust the
// configured certificate as a peer pin, with name, time and handshake checks.
#[derive(Debug)]
struct PinnedLnd {
    certificate: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedLnd {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if certificate != &self.certificate {
            return Err(CertificateError::UnknownIssuer.into());
        }
        let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref())
            .map_err(|_| CertificateError::BadEncoding)?;
        let now = i64::try_from(now.as_secs())
            .ok()
            .and_then(|t| x509_parser::time::ASN1Time::from_timestamp(t).ok())
            .ok_or(CertificateError::BadEncoding)?;
        if !parsed.validity().is_valid_at(now) {
            return Err(CertificateError::Expired.into());
        }
        verify_server_name(&ParsedCertificate::try_from(certificate)?, name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

const MAX_MESSAGE: usize = 65536;

/// The same for a looked-up invoice, which lists every part of its payment. A part brings up to 1300 bytes of the
/// payer's records, and LND names them twice, so it takes 3.2 kB at most. This has room for 1300 such parts. LND's own
/// limit is 483 for one channel, and it sends no more than 16 unless told to. It is also what a gRPC client in Go
/// takes by default.
const MAX_LOOKUP: usize = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvoiceError {
    Unavailable,
    WrongNode,
    Invalid,
    /// It says that this very invoice is settled, but not all of the answer can be used.
    Unread,
    Missing,
}
use InvoiceError::{Unavailable, WrongNode};

// The field numbers are from LND's lnrpc/lightning.proto. Only used fields are decoded.
#[derive(Clone, Message)]
struct Empty {}

#[derive(Clone, Message)]
struct Node {
    #[prost(string, tag = "1")]
    identity_pubkey: String,
    #[prost(int64, tag = "13")]
    best_header_timestamp: i64,
}

#[derive(Clone, Message)]
struct NewInvoice {
    #[prost(string, tag = "1")]
    memo: String,
    #[prost(int64, tag = "5")]
    value: i64,
    #[prost(int64, tag = "11")]
    expiry: i64,
}

#[derive(Clone, Message)]
struct Issued {
    #[prost(bytes, tag = "1")]
    r_hash: Vec<u8>,
    #[prost(string, tag = "2")]
    payment_request: String,
}

#[derive(Clone, Message)]
struct PaymentHash {
    #[prost(bytes, tag = "2")]
    r_hash: Vec<u8>,
}

#[derive(Clone, Message)]
struct InvoiceStatus {
    #[prost(bytes, tag = "4")]
    r_hash: Vec<u8>,
    #[prost(int64, tag = "5")]
    value: i64,
    #[prost(int64, tag = "8")]
    settle_date: i64,
    #[prost(string, tag = "9")]
    payment_request: String,
    #[prost(int64, tag = "18")]
    amt_paid: i64,
    #[prost(int64, tag = "20")]
    amt_paid_msat: i64,
    #[prost(int64, tag = "19")]
    amt_paid_sat: i64,
    #[prost(int32, tag = "21")]
    state: i32,
}

fn node_key(key: &str) -> Option<[u8; 33]> {
    let bytes = HEXLOWER_PERMISSIVE.decode(key.as_bytes()).ok()?.try_into().ok()?;
    secp256k1::PublicKey::from_byte_array_compressed(bytes).is_ok().then_some(bytes)
}

fn single<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<Option<&'a str>, InvoiceError> {
    let mut values = headers.get_all(name).into_iter();
    let value = values.next().map(|v| v.to_str()).transpose().map_err(|_| Unavailable)?;
    values.next().is_none().then_some(value).ok_or(Unavailable)
}

fn frame(message: impl Message) -> Bytes {
    let mut frame = vec![0];
    frame.extend_from_slice(&(message.encoded_len() as u32).to_be_bytes());
    message.encode(&mut frame).expect("Vec has room for the message");
    frame.into()
}

pub struct Lnd {
    connector: TlsConnector,
    address: std::net::SocketAddr,
    name: ServerName<'static>,
    authority: String,
    expected_node_pubkey: [u8; 33],
    macaroon: http::HeaderValue,
    /// One exchange, with everything it takes.
    patience: Duration,
    invoice_lifetime: Duration,
}

impl Lnd {
    pub fn open(c: &Settings, limits: &Limits) -> Result<Self, String> {
        let bad_config = "invalid lnd_port, lnd_tls_server_name or macaroon_file";
        let name = ServerName::try_from(c.lnd_tls_server_name.clone()).map_err(|_| bad_config)?;
        if c.lnd_port == 0 {
            return Err(bad_config.into());
        }
        let authority = match &name {
            ServerName::IpAddress(ip) => std::net::SocketAddr::new((*ip).into(), c.lnd_port).to_string(),
            _ => format!("{}:{}", c.lnd_tls_server_name, c.lnd_port),
        };
        let expected_node_pubkey = node_key(&c.expected_node_pubkey)
            .filter(|bytes| c.expected_node_pubkey == HEXLOWER.encode(bytes))
            .ok_or("invalid expected_node_pubkey")?;
        let mut bytes = Vec::new();
        crate::config::mounted_secret(&c.macaroon_file)
            .map_err(|_| "macaroon_file must be a readable file that only its owner can read")?
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|_| "macaroon_file cannot be read")?;
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err(bad_config.into());
        }
        let mut macaroon = http::HeaderValue::from_str(&HEXLOWER.encode(&bytes)).map_err(|_| bad_config)?;
        macaroon.set_sensitive(true);
        let certificate = CertificateDer::from_pem_file(&c.certificate_file)
            .map_err(|_| "certificate_file cannot be read")?;
        ParsedCertificate::try_from(&certificate)
            .map_err(|_| "certificate_file holds no usable certificate")?;
        Ok(Self {
            connector: Self::pinned(certificate)?,
            address: (c.lnd_host, c.lnd_port).into(),
            name,
            authority,
            expected_node_pubkey,
            macaroon,
            patience: limits.node_timeout,
            invoice_lifetime: limits.invoice_lifetime,
        })
    }

    fn pinned(certificate: CertificateDer<'static>) -> Result<TlsConnector, String> {
        let provider = provider();
        let peer =
            Arc::new(PinnedLnd { certificate, algorithms: provider.signature_verification_algorithms });
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| "invoice TLS unavailable")?
            .dangerous()
            .with_custom_certificate_verifier(peer)
            .with_no_client_auth();
        tls.resumption = Resumption::disabled();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        Ok(TlsConnector::from(Arc::new(tls)))
    }

    async fn checked<R>(
        &self,
        call: impl AsyncFnOnce(h2::client::SendRequest<Bytes>, Node) -> Result<R, InvoiceError>,
    ) -> Result<R, InvoiceError> {
        let mut verified = false;
        let result = timeout(self.patience, async {
            let tcp = tokio::net::TcpStream::connect(self.address).await.map_err(|_| Unavailable)?;
            let tls = self.connector.connect(self.name.clone(), tcp).await.map_err(|_| Unavailable)?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(Unavailable);
            }
            let (sender, connection) = h2::client::Builder::new()
                .max_header_list_size(MAX_MESSAGE as u32)
                // Otherwise a long answer takes a round trip for each 64 KiB.
                .initial_window_size(MAX_LOOKUP as u32)
                .initial_connection_window_size(MAX_LOOKUP as u32)
                .handshake(tls)
                .await
                .map_err(|_| Unavailable)?;
            let operation = async {
                let node: Node = self.unary(sender.clone(), "GetInfo", Empty {}).await?;
                let identity = node_key(&node.identity_pubkey).ok_or(Unavailable)?;
                if identity != self.expected_node_pubkey {
                    return Err(WrongNode);
                }
                verified = true;
                call(sender, node).await
            };
            tokio::select! {
                biased;
                result = operation => result,
                _ = connection => Err(Unavailable),
            }
        })
        .await
        .unwrap_or(Err(Unavailable));
        match result {
            Err(Unavailable) if verified => Err(InvoiceError::Invalid),
            other => other,
        }
    }

    async fn unary<R: Message + Default>(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        method: &str,
        message: impl Message,
    ) -> Result<R, InvoiceError> {
        let (reply, whole) = self.exchange(sender, method, message, MAX_MESSAGE).await?;
        whole.then_some(reply).ok_or(Unavailable)
    }

    /// One call, and whether its reply is whole. Of one longer than `most` only the beginning is read.
    async fn exchange<R: Message + Default>(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        method: &str,
        message: impl Message,
        most: usize,
    ) -> Result<(R, bool), InvoiceError> {
        let request = http::Request::post(format!("https://{}/lnrpc.Lightning/{method}", self.authority))
            .version(http::Version::HTTP_2)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("grpc-timeout", format!("{}S", self.patience.as_secs()))
            .header("macaroon", self.macaroon.clone())
            .body(())
            .map_err(|_| Unavailable)?;
        let mut sender = sender.ready().await.map_err(|_| Unavailable)?;
        let (response, mut body) = sender.send_request(request, false).map_err(|_| Unavailable)?;
        body.send_data(frame(message), true).map_err(|_| Unavailable)?;
        let response = response.await.map_err(|_| Unavailable)?;
        let headers = response.headers();
        if response.status() != http::StatusCode::OK
            || !single(headers, "content-type")?
                .is_some_and(|v| v == "application/grpc" || v == "application/grpc+proto")
            || single(headers, "grpc-encoding")?.is_some_and(|v| v != "identity")
            || headers.contains_key("grpc-status-details-bin")
        {
            return Err(Unavailable);
        }
        let length = single(headers, "content-length")?
            .map(str::parse::<usize>)
            .transpose()
            .map_err(|_| Unavailable)?;
        // A gRPC error may be trailers-only. Never combine two status blocks.
        let (parts, mut body) = response.into_parts();
        let headers = parts.headers;
        let trailers_only = body.is_end_stream();
        if !trailers_only && (headers.contains_key("grpc-status") || headers.contains_key("grpc-message")) {
            return Err(Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|_| Unavailable)?;
            bytes.extend_from_slice(&chunk);
            if bytes.len() > most {
                let mut reply = R::default();
                // An error, because the end is missing. The fields before it are there.
                let _ = reply.merge(&bytes[5..]);
                return Ok((reply, false));
            }
            body.flow_control().release_capacity(chunk.len()).map_err(|_| Unavailable)?;
        }
        let status = if trailers_only {
            headers
        } else {
            let trailers = body.trailers().await.map_err(|_| Unavailable)?.ok_or(Unavailable)?;
            if ["content-type", "content-length", "grpc-encoding"]
                .iter()
                .any(|name| trailers.contains_key(*name))
            {
                return Err(Unavailable);
            }
            trailers
        };
        if length.is_some_and(|n| n != bytes.len()) || status.contains_key("grpc-status-details-bin") {
            return Err(Unavailable);
        }
        let detail = single(&status, "grpc-message")?.unwrap_or_default();
        match single(&status, "grpc-status")? {
            Some("0") if detail.is_empty() => (),
            Some("5") if method == "LookupInvoice" && bytes.is_empty() => {
                return Err(InvoiceError::Missing);
            }
            _ => return Err(Unavailable),
        }
        let [0, a, b, c, d, message @ ..] = bytes.as_slice() else {
            return Err(Unavailable);
        };
        if u32::from_be_bytes([*a, *b, *c, *d]) as usize != message.len() {
            return Err(Unavailable);
        }
        R::decode(message).map(|reply| (reply, true)).map_err(|_| Unavailable)
    }

    async fn status(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        hash: &[u8],
    ) -> Result<(InvoiceStatus, bool), InvoiceError> {
        let request = PaymentHash { r_hash: hash.to_vec() };
        let (status, whole): (InvoiceStatus, _) =
            self.exchange(sender, "LookupInvoice", request, MAX_LOOKUP).await?;
        if status.r_hash != hash
            || (status.state == 2
                && [status.settle_date, status.amt_paid, status.amt_paid_sat, status.amt_paid_msat] != [0; 4])
        {
            return Err(Unavailable);
        }
        Ok((status, whole))
    }

    async fn lookup(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        hash: &[u8],
        sats: u64,
        payment: &str,
    ) -> Result<InvoiceStatus, InvoiceError> {
        let (status, whole) = self.status(sender, hash).await?;
        let paid = status.state == 1 && u64::try_from(status.amt_paid_sat).is_ok_and(|paid| paid >= sats);
        match u64::try_from(status.value) == Ok(sats) && status.payment_request == payment {
            true if paid && !(whole && status.settle_date > 0) => Err(InvoiceError::Unread),
            true if whole && (paid || status.state != 1) => Ok(status),
            _ => Err(Unavailable),
        }
    }
}

impl Invoices for Lnd {
    async fn verify(&self) -> Result<u64, InvoiceError> {
        self.checked(async |_, node| Ok(node.best_header_timestamp.try_into().unwrap_or(0))).await
    }

    async fn issue(&self, sats: u64) -> Result<(String, String), InvoiceError> {
        let invoice = NewInvoice {
            value: i64::try_from(sats).map_err(|_| Unavailable)?,
            expiry: self.invoice_lifetime.as_secs() as i64,
            memo: "paid-tcp-relay pass".into(),
        };
        self.checked(async |sender, _| {
            let issued: Issued = self.unary(sender.clone(), "AddInvoice", invoice).await?;
            let payment = issued.payment_request;
            if issued.r_hash.len() != 32
                || !payment.starts_with("lnbc")
                || !(101..4096).contains(&payment.len())
                || !payment.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(Unavailable);
            }
            let status = self.lookup(sender, &issued.r_hash, sats, &payment).await?;
            Ok((HEXLOWER.encode(&status.r_hash), payment))
        })
        .await
    }

    async fn settlement(&self, hash: &str, sats: u64, payment: &str) -> Result<Option<u64>, InvoiceError> {
        let r_hash = HEXLOWER.decode(hash.as_bytes()).map_err(|_| InvoiceError::Invalid)?;
        let v = self.checked(async |sender, _| self.lookup(sender, &r_hash, sats, payment).await).await?;
        match v.state {
            0 | 3 => Ok(None),
            2 => Ok(Some(0)),
            // `lookup` has seen that it is paid.
            1 => Ok(u64::try_from(v.settle_date).ok()),
            _ => Err(InvoiceError::Invalid),
        }
    }

    async fn ended(&self, hash: &str) -> Result<bool, InvoiceError> {
        let r_hash = HEXLOWER.decode(hash.as_bytes()).map_err(|_| InvoiceError::Invalid)?;
        match self.checked(async |sender, _| self.status(sender, &r_hash).await).await? {
            (status, true) => Ok(status.state == 2),
            _ => Err(InvoiceError::Invalid),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::testing::{Lab, NOW};
    use Fault::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::pki_types::PrivateKeyDer;

    /// One way each in which a node's answer is not the one asked for.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub enum Fault {
        Honest,
        NoIdentity,
        BadIdentity,
        UppercaseIdentity,
        OtherIdentity,
        TwoStatuses,
        TwoTypes,
        OtherText,
        OtherAmount,
        Unknown,
        Underpaid,
        /// Settled, but it is not said when.
        Undated,
        /// Settled by a payment in so many parts, each as large as it can be.
        Parts(usize),
        /// Cancelled, but with a trace of a payment.
        CancelledWithDate,
        CancelledWithAmount,
        Cancelled,
    }

    /// A node that speaks gRPC over loopback, with the certificate and the key in `dir`.
    pub struct Peer {
        pub port: u16,
        pub fault: Arc<Mutex<Fault>>,
        /// When its invoices were paid; 0 while they are open.
        pub paid: Arc<Mutex<i64>>,
        pub calls: Arc<Mutex<Vec<String>>>,
    }

    const OTHER: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const IDENTITY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn answer(method: &str, data: &[u8], fault: Fault, paid: i64, number: u8) -> Bytes {
        match method {
            "/lnrpc.Lightning/GetInfo" => {
                assert_eq!(data, [0; 5]);
                let identity_pubkey = match fault {
                    NoIdentity => String::new(),
                    BadIdentity => "02".to_owned() + &"ff".repeat(32),
                    UppercaseIdentity => IDENTITY.to_uppercase(),
                    OtherIdentity => OTHER.into(),
                    _ => IDENTITY.into(),
                };
                frame(Node { identity_pubkey, best_header_timestamp: NOW as i64 })
            }
            "/lnrpc.Lightning/AddInvoice" => {
                let request = NewInvoice::decode(&data[5..]).unwrap();
                assert_eq!((request.value, request.expiry), (5000, 900));
                assert_eq!(request.memo, "paid-tcp-relay pass");
                frame(Issued { r_hash: vec![number; 32], payment_request: text(number) })
            }
            "/lnrpc.Lightning/LookupInvoice" => {
                let r_hash = PaymentHash::decode(&data[5..]).unwrap().r_hash;
                let cancelled = matches!(fault, CancelledWithDate | CancelledWithAmount | Cancelled);
                let parts = if let Parts(count) = fault { count } else { 0 };
                let status = InvoiceStatus {
                    value: if fault == OtherAmount { 4999 } else { 5000 },
                    payment_request: text(r_hash[0]) + if fault == OtherText { "x" } else { "" },
                    settle_date: match fault {
                        Undated => 0,
                        _ if cancelled => i64::from(fault == CancelledWithDate),
                        _ => paid,
                    },
                    amt_paid_sat: if paid == 0 || cancelled {
                        0
                    } else {
                        5000 - i64::from(fault == Underpaid)
                    },
                    amt_paid_msat: i64::from(fault == CancelledWithAmount),
                    amt_paid: 0,
                    state: if cancelled { 2 } else { i32::from(paid != 0) },
                    r_hash,
                };
                // LND's field 22, once for each part, after those above.
                let part = [&[0xb2, 1, 0x80, 25][..], &[7; 3200]].concat();
                let message = [status.encode_to_vec(), part.repeat(parts)].concat();
                [&[0][..], &(message.len() as u32).to_be_bytes(), &message].concat().into()
            }
            _ => panic!("{method} is none of the three methods the credential allows"),
        }
    }

    /// The invoice of which the peer knows this payment hash.
    pub fn text(hash: u8) -> String {
        format!("lnbc50u1{}", char::from(b'a' + hash % 26).to_string().repeat(300))
    }

    pub async fn peer(lab: &Lab) -> Peer {
        let read = |name: &str| std::fs::read(lab.dir.0.join(name)).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(&read("cert.pem")).unwrap()];
        let key = PrivateKeyDer::from_pem_slice(&read("key.pem")).unwrap();
        let mut config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = Peer {
            port: listener.local_addr().unwrap().port(),
            fault: Arc::new(Mutex::new(Honest)),
            paid: Arc::default(),
            calls: Arc::default(),
        };
        let (fault, paid, calls) = (peer.fault.clone(), peer.paid.clone(), peer.calls.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (tls, fault, paid, calls) = (tls.clone(), fault.clone(), paid.clone(), calls.clone());
                tokio::spawn(async move {
                    let Ok(stream) = tls.accept(tcp).await else { return };
                    let mut connection = h2::server::handshake(stream).await.unwrap();
                    while let Some(Ok((request, mut reply))) = connection.accept().await {
                        assert_eq!(request.headers()["macaroon"], "0000");
                        assert_eq!(request.uri().host(), Some("relay.example"));
                        let method = request.uri().path().to_owned();
                        let issued = {
                            let mut calls = calls.lock().unwrap();
                            calls.push(method.clone());
                            calls.iter().filter(|call| call.ends_with("AddInvoice")).count() as u8
                        };
                        let (fault, paid) = (*fault.lock().unwrap(), *paid.lock().unwrap());
                        tokio::spawn(async move {
                            let (mut body, mut data) = (request.into_body(), Vec::new());
                            while let Some(chunk) = body.data().await {
                                data.extend_from_slice(&chunk.unwrap());
                            }
                            let lookup = method.ends_with("/LookupInvoice");
                            let mut head = http::Response::new(());
                            head.headers_mut().insert("content-type", "application/grpc".parse().unwrap());
                            if lookup && fault == TwoTypes {
                                head.headers_mut().append("content-type", "text/plain".parse().unwrap());
                            }
                            if lookup && fault == Unknown {
                                head.headers_mut().insert("grpc-status", "5".parse().unwrap());
                                let _ = reply.send_response(head, true);
                                return;
                            }
                            // The client may be gone once it has what it wanted.
                            let Ok(mut out) = reply.send_response(head, false) else { return };
                            let _ = out.send_data(answer(&method, &data, fault, paid, issued), false);
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            if lookup && fault == TwoStatuses {
                                trailers.append("grpc-status", "13".parse().unwrap());
                            }
                            let _ = out.send_trailers(trailers);
                        });
                    }
                });
            }
        });
        peer
    }

    /// Points the relay's settings at the peer.
    pub fn at(lab: &mut Lab, peer: &Peer) {
        lab.config.paid.lnd_host = std::net::Ipv4Addr::LOCALHOST;
        lab.config.paid.lnd_service_range = crate::policy::Cidr::parse("127.0.0.0/8").unwrap();
        lab.config.paid.lnd_port = peer.port;
    }

    #[tokio::test]
    async fn the_client_talks_only_to_the_pinned_node_and_believes_only_a_whole_answer() {
        let mut lab = Lab::new();
        let peer = peer(&lab).await;
        at(&mut lab, &peer);
        let open = |lab: &Lab| Lnd::open(&lab.config.paid, &lab.config.limits).unwrap();
        let client = open(&lab);
        let fault = |fault| *peer.fault.lock().unwrap() = fault;
        let methods = || -> Vec<_> {
            let calls = std::mem::take(&mut *peer.calls.lock().unwrap());
            calls.iter().map(|call| call.rsplit('/').next().unwrap().to_owned()).collect()
        };
        assert_eq!(client.verify().await, Ok(NOW));
        // LND's number for the field, which the peer here would not contradict.
        let node = Node { identity_pubkey: String::new(), best_header_timestamp: 1 };
        assert_eq!(node.encode_to_vec(), [13 << 3, 1]);
        methods();
        let (hash, text) = client.issue(5000).await.unwrap();
        assert_eq!(hash, "01".repeat(32));
        assert_eq!(client.settlement(&hash, 5000, &text).await, Ok(None));
        assert_eq!(methods(), ["GetInfo", "AddInvoice", "LookupInvoice", "GetInfo", "LookupInvoice"]);
        fault(Cancelled);
        assert_eq!(client.settlement(&hash, 5000, &text).await, Ok(Some(0)));
        assert_eq!(client.ended(&hash).await, Ok(true));
        *peer.paid.lock().unwrap() = NOW as i64;
        for (spoiled, wanted) in [
            (Honest, Ok(false)),
            (CancelledWithDate, Err(InvoiceError::Invalid)),
            (Unknown, Err(InvoiceError::Missing)),
            (OtherIdentity, Err(WrongNode)),
        ] {
            fault(spoiled);
            assert_eq!(client.ended(&hash).await, wanted, "{spoiled:?}");
        }
        fault(UppercaseIdentity);
        assert_eq!(client.settlement(&hash, 5000, &text).await, Ok(Some(NOW)));
        // As many parts as two channels can hold at most, and more than there is room for.
        for (parts, wanted) in [(966, Ok(Some(NOW))), (1400, Err(InvoiceError::Unread))] {
            fault(Parts(parts));
            assert_eq!(client.settlement(&hash, 5000, &text).await, wanted, "{parts}");
            // What can be read of it has to be about this invoice.
            assert_eq!(client.settlement(&hash, 5001, &text).await, Err(InvoiceError::Invalid));
        }
        fault(Undated);
        assert_eq!(client.settlement(&hash, 5000, &text).await, Err(InvoiceError::Unread));
        for spoiled in [NoIdentity, BadIdentity] {
            fault(spoiled);
            assert_eq!(client.verify().await, Err(Unavailable), "{spoiled:?}");
        }
        for spoiled in
            [TwoStatuses, TwoTypes, OtherText, OtherAmount, Underpaid, CancelledWithDate, CancelledWithAmount]
        {
            fault(spoiled);
            let answer = client.settlement(&hash, 5000, &text).await;
            assert_eq!(answer, Err(InvoiceError::Invalid), "{spoiled:?}");
        }
        fault(Unknown);
        assert_eq!(client.settlement(&hash, 5000, &text).await, Err(InvoiceError::Missing));
        fault(Honest);
        methods();

        // Another identity than the expected one gets no further than GetInfo.
        fault(OtherIdentity);
        assert_eq!(client.issue(5000).await, Err(WrongNode));
        assert_eq!(client.settlement(&hash, 5000, &text).await, Err(WrongNode));
        assert_eq!(methods(), ["GetInfo", "GetInfo"]);
        // Another certificate, or another name on it, gets nothing at all.
        lab.config.paid.lnd_tls_server_name = "other.example".into();
        assert_eq!(open(&lab).verify().await, Err(Unavailable));
        lab.config.paid.lnd_tls_server_name = "relay.example".into();
        let pair = rcgen::generate_simple_self_signed(vec!["relay.example".into()]).unwrap();
        lab.config.paid.certificate_file = lab.dir.0.join("other.pem");
        std::fs::write(&lab.config.paid.certificate_file, pair.cert.pem()).unwrap();
        assert_eq!(open(&lab).verify().await, Err(Unavailable));
        assert!(methods().is_empty());
    }
}
