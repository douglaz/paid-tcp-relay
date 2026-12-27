//! The relay as a process of its own, full, and what it leaves behind.

use crate::{
    admin::{Admin, Why, send},
    config::Config,
    lnd::tests::{Peer, peer},
    testing::{Lab, NOW, Outside, Served, Signer, World, echo, next, pass},
    timing::timing,
};
use futures_util::{SinkExt, StreamExt};
use nix::{
    sys::{
        resource::{Resource, getrlimit, setrlimit},
        signal::{Signal, kill},
    },
    unistd::Pid,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::File,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_tungstenite::tungstenite::Message;

/// The program under test. It does nothing unless a test below starts it with a directory to serve.
#[tokio::test(start_paused = true)]
async fn child() {
    let Some(dir) = std::env::var_os("PAID_TCP_RELAY_TEST_CHILD").map(PathBuf::from) else { return };
    let config = Config::load(&dir.join("paid.toml")).unwrap();
    let outside: SocketAddr = std::fs::read_to_string(dir.join("outside")).unwrap().parse().unwrap();
    let world = World {
        now: std::sync::Arc::new(NOW.into()),
        interfaces: std::sync::Arc::new(Some(vec![]).into()),
        outside: std::sync::Arc::new(Outside::At(outside).into()),
        dials: Default::default(),
        resolver: (Ipv4Addr::LOCALHOST, 1).into(),
        trust: dir.join("cert.pem"),
    };
    let listener = TcpListener::bind(config.listen).await.unwrap();
    let stop = crate::server::signals().unwrap();
    let task = crate::server::start(listener, &config, world.machine(), stop).unwrap();
    // The ledger is that of a restart, so nothing is dialed for a window. Skip it.
    tokio::time::advance(timing().window).await;
    tokio::time::resume();
    task.await.unwrap().unwrap();
}

pub struct Process {
    pub child: Child,
    pub lab: Lab,
    /// The stand-in for the Lightning node, if there is one.
    pub node: Option<Peer>,
    address: SocketAddr,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    /// Starts the program with a pass for each host, the first for signer 1 and so on.
    async fn start(hosts: &[String], front: bool) -> Self {
        let passes = hosts.iter().zip(1..).map(|(host, n)| (Signer::new(n).public(), pass(&[host])));
        Self::with(passes.collect(), front, false, "backup_interval = \"1s\"").await
    }

    pub async fn with(book: crate::ledger::Book, front: bool, node: bool, limits: &str) -> Self {
        let mut lab = Lab::new();
        let port = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (address, ready) = (port(), port());
        let dir = &lab.dir.0;
        let front = if front { "127.0.0.1/32" } else { "192.0.2.0/24" };
        let node = if node { Some(peer(&lab).await) } else { None };
        let mut text = crate::testing::LIVE
            .replace("/run/relay", dir.to_str().unwrap())
            .replace("0.0.0.0:8443", &address.to_string())
            .replace("127.0.0.1:9080", &ready.to_string())
            .replace("192.0.2.0/24", front)
            + "\n[limits]\n"
            + limits;
        if let Some(node) = &node {
            text = text
                .replace("198.51.100.15", "127.0.0.1")
                .replace("198.51.100.0/24", "127.0.0.0/8")
                .replace("10009", &node.port.to_string());
        }
        std::fs::write(dir.join("paid.toml"), &text).unwrap();
        lab.config = Config::parse(&text).unwrap();
        let Outside::At(outside) = echo().await else { unreachable!() };
        std::fs::write(dir.join("outside"), outside.to_string()).unwrap();
        crate::testing::write_private(&lab.state("passes.json"), serde_json::to_vec(&book).unwrap());
        let output = |name: &str| File::create(dir.join(name)).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::load::child", "--nocapture"])
            .env("PAID_TCP_RELAY_TEST_CHILD", dir)
            .stdin(Stdio::null())
            .stdout(output("stdout"))
            .stderr(output("stderr"))
            .spawn()
            .unwrap();
        let process = Self { child, lab, node, address };
        let up = async {
            let settled = |report: &str| report.contains("\"copies\":\"ok\"") && !report.contains("pending");
            while !settled(&process.ready().await) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        if timeout(Duration::from_secs(20), up).await.is_err() {
            panic!("no start: {:?}", process.output());
        }
        process
    }

    pub fn served(&self) -> Served<'_> {
        Served { address: self.address, trust: &self.lab.world.trust, task: None }
    }

    /// A connection of a front that names `visitor`.
    async fn through_front(&self, visitor: Ipv4Addr) -> TcpStream {
        let mut tcp = TcpStream::connect(self.address).await.unwrap();
        let mut header = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c".to_vec();
        header.extend([visitor.octets(), [127, 0, 0, 1], [0, 80, 1, 187]].concat());
        tcp.write_all(&header).await.unwrap();
        tcp
    }

    async fn ready(&self) -> String {
        let mut reply = String::new();
        if let Ok(mut stream) = TcpStream::connect(self.lab.config.paid.readiness_listen).await {
            let _ = stream.write_all(b"GET /readyz HTTP/1.1\r\n\r\n").await;
            let _ = stream.read_to_string(&mut reply).await;
        }
        reply
    }

    fn output(&self) -> [String; 2] {
        ["stdout", "stderr"].map(|name| std::fs::read_to_string(self.lab.dir.0.join(name)).unwrap())
    }

    /// The most memory the process has held, in KiB.
    #[cfg(target_os = "linux")]
    fn peak(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:")).unwrap();
        line.split_whitespace().next().unwrap().parse().unwrap()
    }
}

#[tokio::test]
async fn a_full_relay_stays_within_its_limits_and_starves_nobody() {
    // Some systems start with fewer open files than two ends of every connection take.
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
    setrlimit(Resource::RLIMIT_NOFILE, soft.max(hard.min(4096)), hard).unwrap();
    let limits = Config::parse(crate::testing::LIVE).unwrap().limits;
    let count = limits.total_connections - limits.unauthenticated_connections;
    let hosts: Vec<_> = (0..count).map(|n| format!("8.8.8.{n}")).collect();
    let process = Process::start(&hosts, false).await;
    let served = process.served();
    let mut tunnels = Vec::new();
    for (host, n) in hosts.iter().zip(1..) {
        let (ws, answer) = served.tunnel(&Signer::new(n), host, 22).await;
        assert_eq!(answer, json!({"ok": true}));
        tunnels.push(ws);
    }
    // One more is refused until one of the others leaves. Control requests still get their answer, as many at
    // once as one visitor may have.
    let extra = &Signer::new(count as u8);
    assert_eq!(served.tunnel(extra, &hosts[count - 1], 22).await.1, json!({"ok": false, "reason": "pace"}));
    let mut waiting = Vec::new();
    for _ in 1..limits.unauthenticated_per_visitor {
        waiting.push(served.tls().await);
    }
    assert_eq!(served.post(&Signer::new(1).control(&["status"])).await.1["status"], "active");
    drop(waiting);
    let mut leaving = tunnels.pop().unwrap();
    leaving.close(None).await.unwrap();
    while leaving.next().await.is_some() {}
    drop(leaving);
    tokio::time::sleep(timing().min_spacing).await;
    let (ws, answer) = served.tunnel(extra, &hosts[count - 1], 22).await;
    assert_eq!(answer, json!({"ok": true}));
    tunnels.push(ws);

    // Every tunnel echoes for a while, a third of them in small messages.
    let (start, run) = (Instant::now(), Duration::from_secs(3));
    let jobs: Vec<_> = tunnels
        .into_iter()
        .enumerate()
        .map(|(n, mut ws)| {
            tokio::spawn(async move {
                let (mut moved, mut rounds) = (0, 0_u32);
                while start.elapsed() < run {
                    let data: Vec<u8> = [n as u32, rounds].map(u32::to_be_bytes).concat();
                    let data = data.repeat(if n % 3 == 0 { 128 } else { 2048 });
                    ws.send(Message::binary(data.clone())).await.unwrap();
                    let mut rest = &data[..];
                    while !rest.is_empty() {
                        let frame = timeout(Duration::from_secs(5), ws.next())
                            .await
                            .expect("starved")
                            .unwrap()
                            .unwrap();
                        rest = rest.strip_prefix(&*frame.into_data()).expect("other bytes than were sent");
                    }
                    (moved, rounds) = (moved + 2 * data.len(), rounds + 1);
                }
                assert!(rounds > 1, "tunnel {n} was starved");
                moved
            })
        })
        .collect();
    let mut moved = Vec::new();
    for job in jobs {
        moved.push(job.await.unwrap());
    }
    // Each rate allows one second's worth at once.
    let seconds = start.elapsed().as_secs_f64() + 1.0;
    let limits = &process.lab.config.limits;
    assert!(moved.iter().sum::<usize>() as f64 <= limits.total_bytes_per_second as f64 * seconds);
    assert!(moved.iter().all(|bytes| *bytes as f64 <= limits.session_bytes_per_second as f64 * seconds));
    #[cfg(target_os = "linux")]
    assert!(process.peak() < 512 * 1024, "{} KiB", process.peak());
}

fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            found.append(&mut files(&entry.path()));
        } else {
            match if kind.is_file() { std::fs::read(entry.path()) } else { Ok(vec![]) } {
                Ok(bytes) => drop(found.insert(entry.path(), bytes)),
                // The relay renames and retires copies while this looks.
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound),
            }
        }
    }
    found
}

#[tokio::test]
async fn a_connection_leaves_nothing_behind() {
    const VISITOR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    let process = Process::start(&["8.8.8.8".into()], true).await;
    let served = process.served();
    let connect = async || process.through_front(VISITOR).await;
    let numbered = |path: &Path| path.file_name().unwrap().to_string_lossy().starts_with("ledger-");
    let copies = || {
        let mut all = files(&process.lab.config.paid.backup_dir);
        // Not the one being written, which gets its name when it is complete.
        all.retain(|path, _| numbered(path) && path.extension().is_some_and(|end| end == "json"));
        all
    };
    let steady = || {
        let mut all = files(&process.lab.dir.0);
        all.retain(|path, _| !numbered(path));
        all
    };
    let (before, health, begun) = (steady(), process.ready().await, std::time::SystemTime::now());
    let tunnel = async |host: &str| {
        let tls = served.tls_over(connect().await).await;
        let url = format!("wss://relay.example/v2/tcp/{host}/22");
        let mut ws = tokio_tungstenite::client_async(url, tls).await.unwrap().0;
        crate::testing::authorize(&mut ws, &Signer::new(1), host, 22).await;
        let answer = next(&mut ws).await.unwrap();
        (ws, answer)
    };
    let (mut ws, answer) = tunnel("8.8.8.8").await;
    assert_eq!(answer, json!({"ok": true}));
    ws.send(Message::binary(b"payload".to_vec())).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap().into_data(), &b"payload"[..]);
    ws.close(None).await.unwrap();
    assert_eq!(tunnel("8.8.4.8").await.1["reason"], "destination");
    drop(connect().await);

    // Two more copies are made after all of that.
    let last = copies().len();
    timeout(Duration::from_secs(10), async {
        while copies().len() < last + 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    // Every file, both outputs among them, and the readiness report are what they were, to the byte. That
    // leaves no room for an address, a key, a host or a time in any spelling.
    assert_eq!(steady(), before);
    assert_eq!(process.ready().await, health);
    let ledger = std::fs::read(process.lab.state("passes.json")).unwrap();
    let book: crate::ledger::Book = serde_json::from_slice(&ledger).unwrap();
    let year = Duration::from_secs(365 * 86400);
    for (path, bytes) in copies() {
        let copy: crate::ledger::Snapshot = serde_json::from_slice(&bytes).unwrap();
        assert!(*copy.passes == book && copy.blocked.is_empty(), "{}", path.display());
        assert_eq!(bytes.len(), serde_json::to_vec(&copy).unwrap().len());
        // The name counts copies. It is no time.
        let name = path.file_stem().unwrap().to_str().unwrap().trim_start_matches("ledger-").to_owned();
        let since = begun.duration_since(std::time::UNIX_EPOCH).unwrap() - year;
        assert!(u128::from(name.parse::<u64>().unwrap()) < since.as_secs().into());
    }
}

#[tokio::test]
async fn the_last_places_behind_a_front_go_to_visitors_that_hold_none() {
    let process = Process::start(&[], true).await;
    let (served, limits) = (process.served(), &process.lab.config.limits);
    let visitor = |n: usize| Ipv4Addr::new(198, 51, 100, n as u8);
    // A connection that got a place and says nothing ends too, but not as soon.
    let soon = limits.proxy_timeout / 2;
    let mut held = Vec::new();
    for n in 0..limits.unauthenticated_connections - limits.unauthenticated_reserve {
        let named = visitor(n / limits.unauthenticated_per_visitor);
        held.push(served.tls_over(process.through_front(named).await).await);
    }
    // From here on everybody gets one place.
    for n in 0..limits.unauthenticated_reserve {
        let mut tls = served.tls_over(process.through_front(visitor(100 + n)).await).await;
        let mut second = process.through_front(visitor(100 + n)).await;
        let refused = timeout(soon, second.read_u8()).await;
        assert!(refused.expect("a second place").is_err());
        // The last one gets its answer, too, and gives its place back.
        tls.write_all(b"GET /pass HTTP/1.1\r\nHost: relay.example\r\n\r\n").await.unwrap();
        let mut reply = String::new();
        let _ = tls.read_to_string(&mut reply).await;
        assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
        held.push(served.tls_over(process.through_front(visitor(100 + n)).await).await);
    }
    let mut late = process.through_front(visitor(200)).await;
    assert!(timeout(soon, late.read_u8()).await.expect("no place is left").is_err());
}

/// How the program ends, which it has to do in time.
async fn ended(child: &mut Child, within: Duration) -> std::process::ExitStatus {
    let ended = async {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(within, ended).await.unwrap()
}

#[tokio::test]
async fn a_signal_ends_every_connection_and_then_the_program() {
    for signal in [Signal::SIGTERM, Signal::SIGINT] {
        let mut process = Process::start(&["8.8.8.8".into()], false).await;
        let address = process.address;
        let id = Pid::from_raw(process.child.id() as i32);
        let served = Served { address, trust: &process.lab.world.trust, task: None };
        let (mut open, answer) = served.tunnel(&Signer::new(1), "8.8.8.8", 22).await;
        assert_eq!(answer, json!({"ok": true}));
        // One that has not sent its AUTH, and one that has not said what it wants.
        let mut early = served.open("v2/tcp/8.8.8.8/22").await;
        next(&mut early).await.unwrap();
        let _silent = served.tls().await;
        kill(id, signal).unwrap();
        for ws in [&mut open, &mut early] {
            assert_eq!(next(ws).await, Err((1001, String::new())));
        }
        let status = ended(&mut process.child, process.lab.config.limits.stop_timeout).await;
        assert!(status.success(), "{signal} {status}");
        assert!(TcpStream::connect(address).await.is_err());
    }
}

#[tokio::test]
async fn a_stop_answers_the_command_in_hand_and_fails_when_the_copy_is_missing() {
    let mut process = Process::start(&["8.8.8.8".into()], false).await;
    let state = process.lab.config.paid.state_dir.clone();
    // Opening this for writing waits until somebody reads, and then the write fails, because a pipe cannot be
    // synced.
    let pipe = process.lab.config.paid.backup_dir.join("newest.json.new");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let revoke = Admin::Revoke(Signer::new(1).public());
    let command = tokio::spawn(async move { send(&state, &revoke, Duration::from_secs(20)).await });
    let stored = process.lab.state("passes.json");
    while !std::fs::read_to_string(&stored).unwrap().contains("\"revoked\":true") {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    kill(Pid::from_raw(process.child.id() as i32), Signal::SIGTERM).unwrap();
    while TcpStream::connect(process.address).await.is_ok() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    std::thread::spawn(move || while std::fs::read(&pipe).is_ok() {});
    assert_eq!(command.await.unwrap().unwrap_err().why, Why::Uncopied);
    let status = ended(&mut process.child, process.lab.config.limits.stop_timeout).await;
    assert!(!status.success());
}
