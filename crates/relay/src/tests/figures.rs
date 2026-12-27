//! What one relay carries on this machine. It proves nothing and passes always; `crates/relay/load.sh` runs it.

use super::load::Process;
use crate::{
    auth::public_key,
    ledger::{Book, Invoice, Pass},
    lnd::tests::{Fault, text},
    testing::{NOW, Served, Signer, pass},
    timing::Limits,
};
use futures_util::{SinkExt, StreamExt, future::join_all};
use serde_json::json;
use std::{
    ops::RangeInclusive,
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::Message;

/// How many tunnels the driver opens at a time.
const TOGETHER: usize = 128;

impl Process {
    /// The seconds of processor time that the relay has used, and the MiB it holds.
    fn used(&self) -> (f64, f64) {
        let read = |name| std::fs::read_to_string(format!("/proc/{}/{name}", self.child.id())).unwrap();
        let (stat, status) = (read("stat"), read("status"));
        // The fields after the name; Linux counts these two in hundredths of a second.
        let fields: Vec<&str> = stat.rsplit(')').next().unwrap().split_whitespace().collect();
        let ticks: f64 = fields[11..13].iter().map(|field| field.parse::<f64>().unwrap()).sum();
        let memory = status.lines().find_map(|line| line.strip_prefix("VmRSS:")).unwrap();
        (ticks / 100.0, memory.split_whitespace().next().unwrap().parse::<f64>().unwrap() / 1024.0)
    }

    /// The MiB it has written to disks.
    fn written(&self) -> f64 {
        let counts = std::fs::read_to_string(format!("/proc/{}/io", self.child.id())).unwrap();
        let written = counts.lines().find_map(|line| line.strip_prefix("write_bytes: ")).unwrap();
        written.parse::<f64>().unwrap() / 1048576.0
    }
}

async fn tunnels(count: usize) {
    let hosts: Vec<String> = (0..count).map(|n| format!("8.8.{}.{}", n / 250, n % 250 + 1)).collect();
    let passes = hosts.chunks(4).zip(1..).map(|(hosts, n)| {
        (Signer::new(n).public(), pass(&hosts.iter().map(String::as_str).collect::<Vec<_>>()))
    });
    // Every pass opens as many as it can, so two more tunnels than that have to be there.
    let limits = format!(
        "first_tunnels = 1\ntotal_connections = {}\nunauthenticated_connections = {}\n\
         unauthenticated_per_visitor = {TOGETHER}\n\
         visitor_connections = 1000000\nsession_bytes_per_second = 4000000000\n\
         total_bytes_per_second = 4000000000",
        count + 2 + 2 * TOGETHER,
        2 * TOGETHER
    );
    let process = Process::with(passes.collect(), false, false, &limits).await;
    let served = &process.served();
    let ((used, idle), start) = (process.used(), Instant::now());
    let mut open = Vec::new();
    let every: Vec<_> = hosts.iter().enumerate().collect();
    for some in every.chunks(TOGETHER) {
        let opened = some.iter().map(async |(n, host)| {
            let (ws, answer) = served.tunnel(&Signer::new((n / 4 + 1) as u8), host, 22).await;
            assert_eq!(answer, json!({"ok": true}));
            ws
        });
        open.extend(join_all(opened).await);
    }
    let took = start.elapsed().as_secs_f64();
    let (spent, quiet) = process.used();
    println!(
        "{count} tunnels: opened {:.0}/s, {:.2} ms of processor time each, {:.0} KiB of memory each",
        count as f64 / took,
        (spent - used) * 1000.0 / count as f64,
        (quiet - idle) * 1024.0 / count as f64
    );

    // Every tunnel sends as fast as it gets the echo, and the relay carries each byte twice.
    let (start, run) = (Instant::now(), Duration::from_secs(5));
    let jobs = open.into_iter().map(|mut ws| {
        tokio::spawn(async move {
            let (data, mut moved) = (Message::binary(vec![7; 16384]), 0);
            while start.elapsed() < run {
                ws.send(data.clone()).await.unwrap();
                let mut left = 16384;
                while left > 0 {
                    left -= ws.next().await.unwrap().unwrap().len();
                }
                moved += 2 * 16384;
            }
            moved
        })
    });
    let moved: usize = join_all(jobs).await.into_iter().map(Result::unwrap).sum();
    let took = start.elapsed().as_secs_f64();
    let (busy, full) = process.used();
    let mib = moved as f64 / 1048576.0;
    println!(
        "{count} tunnels: carried {:.0} MiB/s with {:.0} % of one processor, {:.0} MiB for each second of it; \
         {idle:.0} MiB of memory at the start, {full:.0} MiB then",
        mib / took,
        (busy - spent) * 100.0 / took,
        mib / (busy - spent)
    );
}

async fn requests(rows: usize) {
    const ASKED: u8 = 200;
    let old = Pass { expires: NOW - 1, ..pass(&["8.8.8.8", "two.example"]) };
    // Small numbers that are keys: about every other one is.
    let keys = (1_u64..).map(|n| format!("{n:064x}")).filter(|key| public_key(key).is_some());
    let ended = keys.map(|key| (key.clone(), Pass { bound_invoice: Some(key), ..old.clone() }));
    let active = (1..=ASKED).map(|n| (Signer::new(n).public(), pass(&[])));
    let book: Book = ended.take(rows - usize::from(ASKED)).chain(active).collect();
    let process = Process::with(book, false, false, "visitor_connections = 1000000").await;
    let served = process.served();
    let what = format!("{rows} rows");
    ask(&served, &what, 1..=ASKED, &["status"], 200).await;
    ask(&served, &what, 1..=ASKED, &["record", "8.8.8.8"], 200).await;
    println!("{what}: {:.0} MiB of memory", process.used().1);
}

/// One request of each signer after the other, and how long they took.
async fn ask(served: &Served<'_>, what: &str, signers: RangeInclusive<u8>, operation: &[&str], code: u16) {
    let mut took = Vec::new();
    for n in signers {
        let event = Signer::new(n).control(operation);
        let start = Instant::now();
        assert_eq!(served.post(&event).await.0, code);
        took.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    took.sort_by(f64::total_cmp);
    let at = |part: usize| took[took.len() * part / 100];
    println!("{what}: {}, median {:.1} ms, 99 of 100 within {:.1} ms", operation[0], at(50), at(99));
}

/// As many open quotes as there can be, and a node that answers. Then all of them are paid, or none.
async fn quotes(paid: bool) {
    let most = Limits::with(Default::default()).unwrap().max_pending;
    let quote = |n: usize| {
        let (operator, hash) = ("Example operator".into(), format!("{n:064x}"));
        let pending = Some(Invoice { operator, hash, invoice: text(0), sats: 5000, length: 2_592_000 });
        Pass { pending, ..Pass::default() }
    };
    let keys = (1_u64..).map(|n| format!("{n:064x}")).filter(|key| public_key(key).is_some());
    let holders = (1..=50).map(|n| Signer::new(n).public());
    let open = holders.chain(keys).take(most).enumerate().map(|(n, key)| (key, quote(n)));
    let active = (51..=150).map(|n| (Signer::new(n).public(), pass(&[])));
    let book: Book = open.chain(active).collect();
    let process = Process::with(book, false, true, "visitor_connections = 1000000").await;
    let (served, node) = (process.served(), process.node.as_ref().unwrap());
    let what = format!("{most} open quotes");
    let stored = std::fs::metadata(process.lab.state("passes.json")).unwrap().len();
    println!("{what}: a ledger of {:.1} MiB", stored as f64 / 1048576.0);
    // Each question begins with one for the node's identity.
    let questions = || node.calls.lock().unwrap().iter().filter(|call| call.ends_with("/GetInfo")).count();
    let quiet = async |what: &str| {
        let (before, (used, _), start) = (questions(), process.used(), Instant::now());
        let written = process.written();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let took = start.elapsed().as_secs_f64();
        println!(
            "{what}: {:.0} questions to the node per second, {:.0} % of one processor, {:.1} MiB written per second",
            (questions() - before) as f64 / took,
            (process.used().0 - used) * 100.0 / took,
            (process.written() - written) / took
        );
    };
    if paid {
        quiet(&what).await;
        ask(&served, &what, 1..=50, &["status"], 402).await;
        ask(&served, &what, 51..=100, &["record", "8.8.8.8"], 200).await;
    }
    // From here on each question ends one.
    let end = if paid { "paid" } else { "ended unpaid" };
    let what = format!("{most} quotes, all {end} at once");
    if paid {
        *node.paid.lock().unwrap() = NOW as i64;
        ask(&served, &what, 1..=50, &["status"], 200).await;
    } else {
        *node.fault.lock().unwrap() = Fault::Cancelled;
    }
    ask(&served, &what, 101..=150, &["record", "8.8.8.8"], 200).await;
    quiet(&what).await;
    println!("{what}: {:.0} MiB of memory", process.used().1);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "it measures and proves nothing"]
async fn figures() {
    let read = |name| std::fs::read_to_string(name).unwrap();
    let (processor, load) = (read("/proc/cpuinfo"), read("/proc/loadavg"));
    let processor = processor.lines().find_map(|line| line.strip_prefix("model name")?.split_once(": "));
    println!(
        "{} threads of {}, at a load of {}",
        std::thread::available_parallelism().unwrap(),
        processor.map_or("a processor without a name", |(_, name)| name),
        load.split(' ').next().unwrap()
    );
    for count in [128, 1000] {
        tunnels(count).await;
    }
    for rows in [1_000, 10_000] {
        requests(rows).await;
    }
    quotes(true).await;
    quotes(false).await;
}
