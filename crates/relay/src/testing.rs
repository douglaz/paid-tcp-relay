//! What the tests put around a relay: a holder, a client, and stand-ins for the Lightning node, the
//! resolver and the public internet. Nothing here leaves the loopback interface or needs a privilege.

use crate::{
    auth::event_id,
    bolt11::tests::invoice,
    config::Config,
    ledger::Pass,
    lnd::{InvoiceError, Invoices},
    machine::Machine,
    net::{Io, Watched, Ws, provider, ws_config},
    relay::Relay,
    server,
};
use data_encoding::HEXLOWER;
use futures_util::{SinkExt, StreamExt};
use hickory_proto::{
    op::{Edns, Message as Dns, OpCode, ResponseCode},
    rr::{RData, Record, RecordType, rdata::opt::EdnsOption},
};
use secp256k1::{Keypair, schnorr};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::Role},
};

pub const NOW: u64 = 1_800_000_000;
/// How long the stand-in node lets an invoice be paid, in seconds from `NOW`.
pub const INVOICE_LIFETIME: u64 = 900;
pub const URL: &str = "wss://relay.example/";
/// Public by its class, and dialed by nobody: the stand-in for the internet takes the dial.
pub const HOST: &str = "8.8.8.8";
pub const VISITOR: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// A holder's relay key. The program only verifies, so signing is here.
pub struct Signer(Keypair);

impl Signer {
    pub fn new(number: u8) -> Self {
        Self(Keypair::from_secret_bytes([number; 32]).unwrap())
    }

    pub fn public(&self) -> String {
        self.0.x_only_public_key().0.to_string()
    }

    pub fn event(&self, created_at: u64, tags: Value) -> Value {
        let public = self.public();
        let mut event =
            json!({"pubkey": public, "created_at": created_at, "kind": 22242, "tags": tags, "content": ""});
        let id = event_id(&event);
        event["id"] = HEXLOWER.encode(&id).into();
        event["sig"] = self.sign(&id).into();
        event
    }

    pub fn sign(&self, id: &[u8; 32]) -> String {
        schnorr::sign_with_aux_rand(id, &self.0, &[0; 32]).to_string()
    }

    /// A control event at `URL` and `NOW`.
    pub fn control(&self, operation: &[&str]) -> Value {
        let pass = [&["pass"], operation].concat();
        self.event(NOW, json!([["relay", URL], ["challenge", "pass-control-v1"], pass]))
    }
}

pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new() -> Self {
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let name = format!("ptr-{}-{}", std::process::id(), NUMBER.fetch_add(1, Relaxed));
        let dir = Self(std::env::temp_dir().join(name));
        let _ = std::fs::remove_dir_all(&dir.0);
        dir.folder("");
        dir
    }

    pub fn folder(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&path).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Waits a little until the lock of a relay that is gone is free. A child process that another test starts holds
/// a copy of every open file until it runs its own program.
pub fn vacated(state_dir: &Path) {
    let dir = std::fs::File::open(state_dir).unwrap();
    for _ in 0..1000 {
        if dir.try_lock().is_ok() {
            // For every copy of this one, too.
            return dir.unlock().unwrap();
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub fn write_private(path: &Path, bytes: impl AsRef<[u8]>) {
    let mut options = std::fs::File::options();
    let mut file = options.write(true).create(true).truncate(true).mode(0o600).open(path).unwrap();
    file.write_all(bytes.as_ref()).unwrap();
}

/// What a dial to the outside comes to.
#[derive(Clone, Copy)]
pub enum Outside {
    Refused,
    Silent,
    /// Every address leads to this listener.
    At(SocketAddr),
}

/// Everything `Machine` stands for, with the ends in a test's hands.
#[derive(Clone)]
pub struct World {
    pub now: Arc<AtomicU64>,
    pub interfaces: Arc<Mutex<Option<Vec<IpAddr>>>>,
    pub outside: Arc<Mutex<Outside>>,
    /// Every dial that started, with its time.
    pub dials: Arc<Mutex<Vec<(tokio::time::Instant, SocketAddr)>>>,
    pub resolver: SocketAddr,
    pub trust: PathBuf,
}

impl World {
    pub fn machine(&self) -> Machine {
        let (clock, own, world) = (self.now.clone(), self.interfaces.clone(), self.clone());
        Machine {
            clock: Box::new(move || clock.load(Relaxed)),
            trust: Some(self.trust.clone()),
            resolver: self.resolver,
            interfaces: Box::new(move || own.lock().unwrap().clone()),
            connect: Box::new(move |address| {
                let world = world.clone();
                // Nothing in here runs before the first poll, and neither does a real dial.
                Box::pin(async move {
                    world.dials.lock().unwrap().push((tokio::time::Instant::now(), address));
                    let outside = *world.outside.lock().unwrap();
                    match outside {
                        Outside::Refused => Err(std::io::ErrorKind::ConnectionRefused.into()),
                        Outside::Silent => std::future::pending().await,
                        Outside::At(listener) => TcpStream::connect(listener).await,
                    }
                })
            }),
            ..Machine::default()
        }
    }

    pub fn dialed(&self) -> Vec<String> {
        self.dials.lock().unwrap().iter().map(|(_, address)| address.to_string()).collect()
    }
}

pub struct Lab {
    pub dir: Dir,
    pub config: Config,
    pub world: World,
}

impl Lab {
    /// A configured relay's files, with a certificate for `relay.example` that signs for itself.
    pub fn new() -> Self {
        let dir = Dir::new();
        let path = |name: &str| dir.0.join(name);
        for folder in ["state", "copies"] {
            dir.folder(folder);
        }
        let pair = rcgen::generate_simple_self_signed(vec!["relay.example".into()]).unwrap();
        std::fs::write(path("cert.pem"), pair.cert.pem()).unwrap();
        write_private(&path("key.pem"), pair.signing_key.serialize_pem());
        write_private(&path("macaroon"), [0, 0]);
        let mut config = Config::parse(&LIVE.replace("/run/relay", dir.0.to_str().unwrap())).unwrap();
        config.listen = (Ipv4Addr::LOCALHOST, 0).into();
        config.paid.readiness_listen = (Ipv4Addr::LOCALHOST, 0).into();
        // A test changes the node's answer and asks again at once.
        config.limits.answer_reuse = Duration::ZERO;
        // Many a test moves the clock past everything, and nobody reads the inventory again meanwhile.
        config.limits.maintenance_poll = Duration::from_secs(86400);
        let world = World {
            now: Arc::new(NOW.into()),
            interfaces: Arc::new(Mutex::new(Some(vec!["8.8.4.4".parse().unwrap()]))),
            outside: Arc::new(Mutex::new(Outside::Refused)),
            dials: Arc::default(),
            resolver: (Ipv4Addr::LOCALHOST, 1).into(),
            trust: path("cert.pem"),
        };
        let lab = Self { dir, config, world };
        lab.inventory(NOW + 90 * 86400);
        lab
    }

    pub fn inventory(&self, valid_until: u64) {
        let inventory =
            json!({"valid_until": valid_until, "own": ["1.0.0.1"], "environment": ["9.9.9.0/24"]});
        std::fs::write(&self.config.paid.inventory_file, inventory.to_string()).unwrap();
    }

    pub fn state(&self, name: &str) -> PathBuf {
        self.config.paid.state_dir.join(name)
    }

    pub fn relay<B: Invoices>(&self, invoices: B) -> Relay<B> {
        let Config { url, paid, limits, .. } = &self.config;
        vacated(&paid.state_dir);
        Relay::load(url, paid, limits, self.world.machine(), invoices).unwrap()
    }

    /// Starts the whole program on a loopback port.
    pub async fn serve(&self) -> Served<'_> {
        self.serve_until(std::future::pending()).await
    }

    pub async fn serve_until(&self, stop: impl Future<Output = ()> + Send + 'static) -> Served<'_> {
        let listener = TcpListener::bind(self.config.listen).await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = server::start(listener, &self.config, self.world.machine(), stop).unwrap();
        Served { address, trust: &self.world.trust, task: Some(task) }
    }
}

/// The configuration of a running relay, before this program had a name of its own.
pub const LIVE: &str = include_str!("../tests/live/paid.toml");

pub fn pass(hosts: &[&str]) -> Pass {
    let hosts = hosts.iter().map(|host| host.to_string()).collect();
    Pass { expires: NOW + 86400, hosts, ..Pass::default() }
}

/// A node without a network: every invoice it makes gets the answer it holds.
pub struct Node {
    pub issued: AtomicUsize,
    /// Whether it makes no invoice now.
    pub failing: AtomicBool,
    pub answer: Mutex<Result<Option<u64>, InvoiceError>>,
    /// How long it takes for an answer.
    pub delay: Mutex<Duration>,
    /// The time of the newest block it knows.
    pub block: AtomicU64,
    /// Whether it leaves the question who it is without an answer.
    pub silent: AtomicBool,
    /// When it was asked about an invoice.
    pub asked: Mutex<Vec<tokio::time::Instant>>,
}

impl Default for Node {
    fn default() -> Self {
        Self {
            issued: AtomicUsize::new(0),
            failing: false.into(),
            answer: Mutex::new(Ok(None)),
            delay: Mutex::default(),
            block: NOW.into(),
            silent: false.into(),
            asked: Mutex::default(),
        }
    }
}

impl Node {
    pub fn answering(answer: Result<Option<u64>, InvoiceError>) -> Self {
        Self { answer: Mutex::new(answer), ..Self::default() }
    }

    pub fn answers(&self, answer: Result<Option<u64>, InvoiceError>) {
        *self.answer.lock().unwrap() = answer;
    }

    async fn takes_its_time(&self) {
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

impl Invoices for Node {
    async fn verify(&self) -> Result<u64, InvoiceError> {
        self.takes_its_time().await;
        match self.silent.load(Relaxed) {
            true => Err(InvoiceError::Unavailable),
            false => Ok(self.block.load(Relaxed)),
        }
    }

    async fn issue(&self, _: u64) -> Result<(String, String), InvoiceError> {
        self.takes_its_time().await;
        if self.failing.load(Relaxed) {
            return Err(InvoiceError::Invalid);
        }
        let hash = format!("{:064x}", self.issued.fetch_add(1, Relaxed) + 1);
        Ok((hash, invoice(NOW, INVOICE_LIFETIME)))
    }

    async fn settlement(&self, _: &str, _: u64, _: &str) -> Result<Option<u64>, InvoiceError> {
        let answer = *self.answer.lock().unwrap();
        self.asked.lock().unwrap().push(tokio::time::Instant::now());
        self.takes_its_time().await;
        // On its way, for as long as a test polls nothing.
        tokio::task::yield_now().await;
        answer
    }

    async fn ended(&self, _: &str) -> Result<bool, InvoiceError> {
        self.asked.lock().unwrap().push(tokio::time::Instant::now());
        self.answer.lock().unwrap().map(|answer| answer == Some(0))
    }
}

#[derive(Clone)]
pub enum Name {
    Has(Vec<&'static str>),
    Fails(ResponseCode),
    /// A validating resolver's word for a signature that does not hold.
    Bogus,
    Silent,
    /// Each question takes one permit, in the order they came, and waits for it.
    Later(Arc<Held>, &'static str),
}

pub struct Held {
    pub permits: Semaphore,
    count: AtomicUsize,
}

impl Default for Held {
    fn default() -> Self {
        Self { permits: Semaphore::new(0), count: AtomicUsize::new(0) }
    }
}

impl Held {
    /// Ready once this many questions have come.
    pub async fn asked(&self, wanted: usize) {
        while self.count.load(Relaxed) < wanted {
            tokio::task::yield_now().await;
        }
    }
}

/// A resolver that knows `names`, and the root unless they have it, and nothing else.
pub async fn resolver(names: &[(&str, Name)]) -> SocketAddr {
    let names: HashMap<_, _> = [(".".to_owned(), Name::Has(vec![]))]
        .into_iter()
        .chain(names.iter().map(|(name, answer)| (format!("{name}."), answer.clone())))
        .collect();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let names = names.clone();
            tokio::spawn(async move {
                let mut wire = vec![0; usize::from(stream.read_u16().await.unwrap())];
                stream.read_exact(&mut wire).await.unwrap();
                let query = Dns::from_vec(&wire).unwrap();
                let question = query.queries[0].clone();
                let mut reply = Dns::response(query.metadata.id, OpCode::Query);
                reply.add_query(question.clone());
                let addresses = match names[&question.name.to_ascii()].clone() {
                    Name::Has(addresses) => addresses,
                    Name::Silent => std::future::pending().await,
                    Name::Fails(code) => {
                        reply.metadata.response_code = code;
                        vec![]
                    }
                    Name::Bogus => {
                        reply.metadata.response_code = ResponseCode::ServFail;
                        let mut edns = Edns::new();
                        edns.options_mut().insert(EdnsOption::Unknown(15, vec![0, 6]));
                        reply.set_edns(edns);
                        vec![]
                    }
                    Name::Later(held, address) => {
                        held.count.fetch_add(1, Relaxed);
                        held.permits.acquire().await.unwrap().forget();
                        vec![address]
                    }
                };
                for address in addresses {
                    let data = match (address.parse().unwrap(), question.query_type()) {
                        (IpAddr::V4(ip), RecordType::A) => RData::A(ip.into()),
                        (IpAddr::V6(ip), RecordType::AAAA) => RData::AAAA(ip.into()),
                        _ => continue,
                    };
                    reply.add_answer(Record::from_rdata(question.name.clone(), 1, data));
                }
                let wire = reply.to_vec().unwrap();
                stream.write_u16(wire.len() as u16).await.unwrap();
                stream.write_all(&wire).await.unwrap();
            });
        }
    });
    address
}

/// A WebSocket over memory, from the relay's side and from a client's.
pub async fn sockets(config: &Config, size: usize) -> (Ws, WebSocketStream<DuplexStream>) {
    let (relay, client) = tokio::io::duplex(size);
    (
        relay_socket(config, Box::new(relay)).await,
        WebSocketStream::from_raw_socket(client, Role::Client, None).await,
    )
}

pub async fn relay_socket(config: &Config, io: Box<dyn Io>) -> Ws {
    let mut ws =
        WebSocketStream::from_raw_socket(Watched::new(io), Role::Server, Some(ws_config(&config.limits)))
            .await;
    ws.get_mut().watch(&config.limits);
    ws
}

/// The next text frame, or the code and reason of the Close, which it answers.
pub async fn next<S: Io>(ws: &mut WebSocketStream<S>) -> Result<Value, (u16, String)> {
    loop {
        match ws.next().await.expect("an ending without a Close").unwrap() {
            Message::Text(text) => return Ok(serde_json::from_str(&text).unwrap()),
            Message::Close(close) => {
                let _ = ws.flush().await;
                let close = close.map(|close| (close.code.into(), close.reason.to_string()));
                return Err(close.unwrap_or((1005, String::new())));
            }
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Reads the challenge and answers it.
pub async fn authorize<S: Io>(ws: &mut WebSocketStream<S>, signer: &Signer, host: &str, port: u16) {
    let challenge = next(ws).await.unwrap()["challenge"].take();
    let destination = ["destination", host, &port.to_string()];
    let event = signer.event(NOW, json!([["relay", URL], ["challenge", challenge], destination]));
    ws.send(Message::text(event.to_string())).await.unwrap();
}

/// Runs one connection over memory with an AUTH for `host`, up to its Close: the relay's answer and the code.
/// `dial` with 1011 says that a dial started.
pub async fn attempt<B: Invoices>(
    relay: &Relay<B>,
    config: &Config,
    signer: &Signer,
    host: &str,
    port: u16,
) -> (String, u16) {
    let (server, mut client) = sockets(config, 4096).await;
    let port_text = port.to_string();
    let client = async {
        authorize(&mut client, signer, host, port).await;
        let answer = next(&mut client).await.unwrap();
        (answer["reason"].as_str().unwrap().to_owned(), next(&mut client).await.unwrap_err().0)
    };
    tokio::join!(client, relay.tunnel(server, host, &port_text, places(relay))).0
}

/// The places a connection holds before its OK.
pub fn places<B: Invoices>(relay: &Relay<B>) -> (tokio::sync::OwnedSemaphorePermit, crate::limits::Guest) {
    let permit = relay.usage.handshakes.clone().try_acquire_owned().unwrap();
    (permit, relay.usage.guest(VISITOR).unwrap())
}

/// Keeps a paused clock from moving by itself. It then moves only when a test says so, even while the test
/// waits for a socket.
pub struct StoppedClock(#[allow(dead_code)] std::sync::mpsc::Sender<()>);

impl StoppedClock {
    pub fn new() -> Self {
        let (keep, wait) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || wait.recv());
        Self(keep)
    }
}

/// A listener that a dial can lead to.
pub async fn destination() -> (TcpListener, Outside) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, Outside::At(address))
}

/// Sends back whatever it gets.
pub async fn echo() -> Outside {
    let (listener, outside) = destination().await;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut input, mut output) = socket.split();
                let _ = tokio::io::copy(&mut input, &mut output).await;
            });
        }
    });
    outside
}

/// How a whole relay is reached. It stops when this is dropped.
pub struct Served<'a> {
    pub address: SocketAddr,
    pub trust: &'a Path,
    pub task: Option<tokio::task::JoinHandle<Result<(), String>>>,
}

impl Drop for Served<'_> {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Served<'_> {
    pub async fn tls(&self) -> Box<dyn Io> {
        self.tls_over(TcpStream::connect(self.address).await.unwrap()).await
    }

    pub async fn tls_over(&self, tcp: TcpStream) -> Box<dyn Io> {
        self.try_tls_over(tcp).await.unwrap()
    }

    pub async fn try_tls_over(&self, tcp: TcpStream) -> std::io::Result<Box<dyn Io>> {
        let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(crate::net::roots(Some(self.trust)).unwrap())
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        Ok(Box::new(connector.connect("relay.example".try_into().unwrap(), tcp).await?))
    }

    pub async fn open(&self, path: &str) -> WebSocketStream<Box<dyn Io>> {
        tokio_tungstenite::client_async(format!("{URL}{path}"), self.tls().await).await.unwrap().0
    }

    /// Opens a tunnel up to the relay's answer.
    pub async fn tunnel(
        &self,
        signer: &Signer,
        host: &str,
        port: u16,
    ) -> (WebSocketStream<Box<dyn Io>>, Value) {
        let mut ws = self.open(&format!("v2/tcp/{host}/{port}")).await;
        authorize(&mut ws, signer, host, port).await;
        let answer = next(&mut ws).await.unwrap();
        (ws, answer)
    }

    /// Sends one request as it stands and returns the head and the body of the answer.
    pub async fn request(&self, request: &str) -> (String, String) {
        let mut stream = self.tls().await;
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply).await;
        let reply = String::from_utf8(reply).unwrap();
        reply.split_once("\r\n\r\n").map(|(head, body)| (head.into(), body.into())).unwrap_or_default()
    }

    pub async fn post(&self, event: &Value) -> (u16, Value) {
        let event = event.to_string();
        let length = event.len();
        let (head, body) = self
            .request(&format!(
                "POST /pass HTTP/1.1\r\nHost: relay.example\r\nContent-Length: {length}\r\n\r\n{event}"
            ))
            .await;
        assert!(head.contains("\r\nAccess-Control-Allow-Origin: *\r\n"), "{head}");
        (head[9..12].parse().unwrap(), serde_json::from_str(&body).unwrap())
    }
}
