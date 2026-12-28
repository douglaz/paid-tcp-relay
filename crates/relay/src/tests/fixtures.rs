//! Every file under `fixtures/` against this relay. A file this test does not know fails it.

use crate::{
    auth::{Refusal, connection, public_key, signed},
    lnd::InvoiceError,
    testing::{
        Lab, Name, Node, Outside, Signer, World, authorize, next, pass, places, resolver, sockets, vacated,
    },
};
use futures_util::SinkExt;
use hickory_proto::op::ResponseCode;
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};
use tokio_tungstenite::tungstenite::Message;

const BASE: &str = "wss://relay.example.net/";
const CLOCK: u64 = 1_758_672_000;

struct Fixtures(BTreeSet<String>);

impl Fixtures {
    fn all() -> Self {
        fn walk(dir: &Path, root: &Path, found: &mut BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => walk(&path, root, found),
                    false => {
                        found.insert(path.strip_prefix(root).unwrap().to_str().unwrap().into());
                    }
                }
            }
        }
        let (root, mut found) = (root(), BTreeSet::new());
        walk(&root, &root, &mut found);
        assert!(found.remove("README.md"));
        Self(found)
    }

    fn take(&mut self, name: &str) -> Value {
        assert!(self.0.remove(name), "{name} is missing or was read twice");
        serde_json::from_slice(&std::fs::read(root().join(name)).unwrap()).unwrap()
    }
}

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn lab(base: &str, challenge: &Value) -> (Lab, impl Fn(&World) -> crate::machine::Machine) {
    let mut lab = Lab::new();
    lab.config.url = base.into();
    lab.config.paid.operator = "Exämple \"Relay\"".into();
    lab.config.paid.price_sat = 250_000;
    lab.config.paid.allowed_ports = [22, 443].into();
    lab.world.now.store(CLOCK, std::sync::atomic::Ordering::Relaxed);
    let challenge = challenge["challenge"].as_str().unwrap().to_owned();
    let machine = move |world: &World| {
        let challenge = challenge.clone();
        let mut machine = world.machine();
        machine.challenge = Box::new(move || challenge.clone());
        machine
    };
    (lab, machine)
}

/// Sends an AUTH as it stands on a connection to its own path, and returns the relay's first frame, its
/// answer and its Close.
async fn connect(base: &str, frame: &Value, auth: &Value, holds: &[&str]) -> [Value; 3] {
    let (lab, machine) = lab(base, frame);
    let config = &lab.config;
    let relay = crate::relay::Relay::load(
        &config.url,
        &config.paid,
        &config.limits,
        machine(&lab.world),
        Node::default(),
    );
    let relay = relay.unwrap();
    let mut recorded = pass(holds);
    recorded.expires = CLOCK + 60;
    relay.update(auth["pubkey"].as_str().unwrap(), |_, _| Ok(recorded)).await.unwrap();
    let (server, mut client) = sockets(config, 4096).await;
    let client = async {
        let challenge = next(&mut client).await.unwrap();
        client.send(Message::text(auth.to_string())).await.unwrap();
        let answer = next(&mut client).await.unwrap();
        let (code, reason) = next(&mut client).await.unwrap_err();
        [challenge, answer, json!([code, reason])]
    };
    let destination =
        &auth["tags"].as_array().unwrap().iter().find(|tag| tag[0] == "destination").unwrap()[1];
    let (seen, ()) =
        tokio::join!(client, relay.tunnel(server, destination.as_str().unwrap(), "22", places(&relay)));
    assert!(lab.world.dialed().is_empty());
    seen
}

#[tokio::test]
async fn every_fixture_has_the_outcome_its_readme_states() {
    let mut fixtures = Fixtures::all();

    // The connection, under each base. The AUTH passes checks 1 to 4 where its host is recorded, and check
    // 5 refuses the documentation address.
    let refused = fixtures.take("wire/refused.json");
    assert_eq!(refused["ok"], false);
    let refusal = |reason: &str| json!({"ok": false, "reason": reason});
    let shape = |frame: &Value| frame.as_object().unwrap().keys().cloned().collect::<BTreeSet<_>>();
    assert_eq!(shape(&refused), shape(&refusal("auth")));
    for (challenge, auth) in [
        ("wire/challenge.json", "wire/auth.json"),
        ("wire/v2/primary-challenge.json", "wire/v2/primary-auth.json"),
        ("wire/v2/alternate-challenge.json", "wire/v2/alternate-auth.json"),
    ] {
        let (challenge, auth) = (fixtures.take(challenge), fixtures.take(auth));
        let base = challenge["relay"].as_str().unwrap();
        let admitted = connect(base, &challenge, &auth, &["203.0.113.10"]).await;
        assert_eq!(admitted, [challenge.clone(), refusal("address"), json!([1008, ""])]);
        let unrecorded = connect(base, &challenge, &auth, &[]).await;
        assert_eq!(unrecorded[1..], [refusal("destination"), json!([1008, "destination"])]);
    }
    let altered = fixtures.take("refusals/altered-auth.json");
    let challenge = json!({"challenge": "c2VydmVyLWNoYWxsZW5nZS0zMi1ieXRlcy0wMDAwMDE", "relay": BASE});
    let answer = connect(BASE, &challenge, &altered, &["203.0.113.10"]).await;
    assert_eq!(answer, [challenge.clone(), refusal("auth"), json!([1008, ""])]);
    // A relayed challenge is a client's to refuse. The relay's part is that it never sends one that names
    // another base than its own.
    let relayed = fixtures.take("refusals/relayed-challenge.json");
    assert_eq!(relayed["challenge"], challenge);
    for dialed in relayed["dialed"].as_array().unwrap() {
        assert_ne!(dialed, &challenge["relay"]);
        assert!(!dialed.as_str().unwrap().contains("//relay.example.net/"));
    }

    opened(fixtures.take("wire/ok.json"), fixtures.take("wire/dial-failed.json")).await;
    addresses(&fixtures.take("refusals/addresses.json")).await;
    control(&mut fixtures, &challenge).await;
    let events =
        ["listed", "withdrawn", "renewed"].map(|name| fixtures.take(&format!("discovery/{name}.json")));
    for (event, later) in events.iter().zip(events.iter().skip(1)) {
        assert!(event["created_at"].as_u64() < later["created_at"].as_u64());
    }
    for event in &events {
        assert_eq!(signed(event), Some(true));
        // An announcement is no AUTH.
        assert!(connection(event, BASE, "", CLOCK, ["destination", "203.0.113.10", "22"]).is_err());
    }
    assert!(fixtures.0.is_empty(), "no test for {:?}", fixtures.0);
}

async fn opened(ok: Value, failed: Value) {
    let lab = Lab::new();
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let holder = &Signer::new(1);
    for (outside, wanted) in [(Outside::Refused, failed), (Outside::At(listener.local_addr().unwrap()), ok)] {
        let relay = lab.relay(Node::default());
        crate::relay::held(&relay.state).pace = crate::policy::Pace::new(false, 8);
        *lab.world.outside.lock().unwrap() = outside;
        relay.update(&holder.public(), |_, _| Ok(pass(&["8.8.8.8"]))).await.unwrap();
        let (server, mut client) = sockets(&lab.config, 4096).await;
        // The client leaves once it has its answer, which ends a tunnel that opened.
        let client = async move {
            authorize(&mut client, holder, "8.8.8.8", 22).await;
            assert_eq!(next(&mut client).await.unwrap(), wanted);
        };
        tokio::join!(client, relay.tunnel(server, "8.8.8.8", "22", places(&relay)));
    }
}

async fn addresses(fixture: &Value) {
    let lab = Lab::new();
    let settings = &lab.config.paid;
    let inventory = crate::policy::Inventory::load(&settings.inventory_file).unwrap();
    assert_eq!(fixture["reason"], Refusal::Address.reason());
    for address in fixture["addresses"].as_array().unwrap() {
        let address = (address.as_str().unwrap().parse::<std::net::IpAddr>().unwrap(), 22).into();
        let eligible = "8.8.8.8:22".parse().unwrap();
        for answers in [vec![address], vec![eligible, address]] {
            let admitted = settings.admit(&answers, Some(&inventory), Some(vec![]), crate::testing::NOW);
            assert_eq!(admitted, Err(Refusal::Address), "{address}");
        }
    }
}

async fn control(fixtures: &mut Fixtures, challenge: &Value) {
    let [status, buy, record, revoke] =
        ["status", "buy", "record", "revoke"].map(|name| fixtures.take(&format!("control/{name}.json")));
    let key = status["pubkey"].as_str().unwrap().to_owned();
    assert!(public_key(&key).is_some());
    let mut answers =
        Answers(serde_json::from_value(fixtures.take("control/answers.json")).unwrap(), BTreeSet::new());
    let visitor = [127, 0, 0, 1].into();
    let names = [
        ("v6.example", Name::Has(vec!["2001:4860::1"])),
        ("missing.example", Name::Fails(ResponseCode::NXDomain)),
        ("bogus.example", Name::Bogus),
        ("slow.example", Name::Silent),
    ];
    let (mut lab, machine) = lab(BASE, challenge);
    lab.world.resolver = resolver(&names).await;
    let config = lab.config.clone();
    let relay = |sales: bool, world: &World| {
        let mut paid = config.paid.clone();
        paid.sales_enabled = sales;
        vacated(&paid.state_dir);
        crate::relay::Relay::load(BASE, &paid, &config.limits, machine(world), Node::default()).unwrap()
    };

    let closed = relay(false, &lab.world);
    answers.has("GET", Ok(closed.published()));
    answers.has("status", closed.action(&status, visitor).await);
    drop(closed);
    let relay = relay(true, &lab.world);
    answers.has("buy", relay.action(&buy, visitor).await);
    relay.reconcile_once().await.unwrap();
    let offer = relay.published();
    assert_eq!(buy["tags"][2][2], offer.1["terms"].to_string());
    answers.has("GET", Ok(offer));

    // What a relay at this base must refuse, and that nothing of it stays.
    for name in ["altered", "stale", "wrong-challenge", "wrong-relay", "wrong-terms"] {
        let event = fixtures.take(&format!("refusals/control/{name}.json"));
        assert_eq!(relay.action(&event, visitor).await, Err(()), "{name}");
    }
    answers.has("record", relay.action(&record, visitor).await);
    answers.has("revoke", relay.action(&revoke, visitor).await);
    assert!(crate::relay::held(&relay.state).records.passes.is_empty());

    // The published example invoice is what this node issues.
    let quote = answers.body("pending").clone();
    let issued = crate::ledger::Invoice {
        operator: config.paid.operator.clone(),
        hash: quote["id"].as_str().unwrap().into(),
        invoice: quote["invoice"].as_str().unwrap().into(),
        sats: 250_000,
        length: config.paid.length_secs,
    };
    let pending = crate::ledger::Pass { pending: Some(issued), ..Default::default() };
    relay.update(&key, |_, _| Ok(pending.clone())).await.unwrap();
    answers.has("buy", relay.action(&buy, visitor).await);
    relay.invoices.answers(Err(InvoiceError::Missing));
    answers.has("buy", relay.action(&buy, visitor).await);
    relay.invoices.answers(Ok(Some(0)));
    answers.has("buy", relay.action(&buy, visitor).await);

    // An active pass with one host, as the examples count it.
    let set = async |edit: &dyn Fn(&mut crate::ledger::Pass)| {
        let mut held = pass(&["a.example"]);
        held.expires = 1_761_264_000;
        edit(&mut held);
        relay.update(&key, |_, _| Ok(held)).await.unwrap();
    };
    set(&|_| ()).await;
    answers.has("buy", relay.action(&buy, visitor).await);
    answers.has("record", relay.action(&record, visitor).await);
    let holder = Signer::new(1);
    relay.update(&holder.public(), |_, _| Ok(pass(&["a.example"]))).await.unwrap();
    let ask = async |host: &str| {
        let tags = json!([["relay", BASE], ["challenge", "pass-control-v1"], ["pass", "record", host]]);
        relay.action(&holder.event(CLOCK, tags), visitor).await
    };
    for host in ["8.8.8.8", "v6.example", "missing.example", "bogus.example", "slow.example"] {
        answers.has("record", ask(host).await);
    }
    lab.world.now.store(1_761_264_000, std::sync::atomic::Ordering::Relaxed);
    answers.has("status", relay.purchase(&key, false, visitor).await);
    lab.world.now.store(CLOCK, std::sync::atomic::Ordering::Relaxed);
    answers.has("revoke", relay.action(&revoke, visitor).await);
    answers.has("status", relay.action(&status, visitor).await);
    drop(relay);

    // The ones that need a relay in a state of its own.
    let mut world = lab.world.clone();
    world.resolver = (std::net::Ipv4Addr::LOCALHOST, 1).into();
    let mut limited = config.limits.clone();
    limited.visitor_purchases = 1;
    vacated(&config.paid.state_dir);
    let relay = crate::relay::Relay::load(BASE, &config.paid, &limited, machine(&world), Node::default());
    let relay = relay.unwrap();
    relay.reconcile_once().await.unwrap();
    let down = holder.event(
        CLOCK,
        json!([["relay", BASE], ["challenge", "pass-control-v1"], ["pass", "record", "a.b.example"]]),
    );
    answers.has("record", relay.action(&down, visitor).await);
    let others = [7, 8].map(|n| Signer::new(n).public());
    crate::relay::held(&relay.state).issuing.insert(others[0].clone());
    answers.has("buy", relay.purchase(&others[0], true, visitor).await);
    crate::relay::held(&relay.state).issuing.clear();
    relay.invoices.failing.store(true, std::sync::atomic::Ordering::Relaxed);
    answers.has("buy", relay.purchase(&others[0], true, visitor).await);
    relay.reconcile_once().await.unwrap();
    answers.has("buy", relay.purchase(&others[1], true, visitor).await);

    // Left over are the offers of a relay with other limits and of one that publishes none.
    let given = |n: &usize| answers.1.contains(n);
    let rest: Vec<_> = (0..answers.0.len()).filter(|n| !given(n)).map(|n| &answers.0[n]["body"]).collect();
    assert!(rest.len() == 2 && rest.iter().all(|body| body["status"] == "none"), "never given: {rest:#?}");
}

/// The answers of `answers.json`, and which of them this relay has given.
struct Answers(Vec<Value>, BTreeSet<usize>);

impl Answers {
    fn body(&self, status: &str) -> &Value {
        &self.0.iter().find(|answer| answer["body"]["status"] == status).unwrap()["body"]
    }

    /// Checks that `answer` is one of them, whole.
    fn has(&mut self, to: &str, answer: Result<(u16, Value), ()>) {
        let (code, body) = answer.unwrap_or((403, json!({"status": "refused"})));
        assert!(body.to_string().len() <= crate::timing::timing().control_answer_max_bytes);
        let same = |answer: &Value| {
            answer["code"] == code
                && answer["body"] == body
                && answer["to"].as_array().unwrap().iter().any(|operation| operation == to)
        };
        let place = self.0.iter().position(same);
        self.1.insert(place.unwrap_or_else(|| panic!("{to} is not to get {code} {body}")));
    }
}
