//! How a pass comes to be, and what stops it (`PAS-1` to `PAS-11`).

use crate::{
    admin::{Admin, Why},
    ledger::{self, Invoice, NEWEST, Newest, STARTS, load},
    lnd::{InvoiceError, Invoices},
    operations::Round,
    relay::{NodeState, Relay, held},
    testing::{HOST, Lab, NOW, Node, Signer, VISITOR, pass, vacated, write_private},
    timing::timing,
};
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Duration,
};
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn attempts_to_record_share_a_window_only_with_their_own_pass() {
    let mut lab = Lab::new();
    lab.config.limits.record_attempts_per_pass = 3;
    let relay = lab.relay(Node::default());
    let (holder, other) = (Signer::new(1), Signer::new(2));
    for signer in [&holder, &other] {
        relay.update(&signer.public(), |_, _| Ok(pass(&[]))).await.unwrap();
    }
    let record =
        async |signer: &Signer, host| relay.action(&signer.control(&["record", host]), VISITOR).await;
    for _ in 0..2 {
        assert_eq!(record(&holder, "192.0.2.1").await.unwrap().1["reason"], "address");
    }
    assert_eq!(record(&holder, HOST).await.unwrap().1["status"], "recorded");
    assert_eq!(record(&holder, "8.8.4.5").await, Err(()));
    assert_eq!(record(&holder, HOST).await.unwrap().1["status"], "recorded");
    assert_eq!(record(&other, "8.8.4.5").await.unwrap().1["status"], "recorded");
    tokio::time::advance(relay.limits.record_window).await;
    assert_eq!(record(&holder, "8.8.4.5").await.unwrap().1["status"], "recorded");
}

#[tokio::test]
async fn revoke_checks_an_open_quote_even_after_a_recent_answer() {
    let mut lab = Lab::new();
    lab.config.limits.answer_reuse = Duration::from_secs(60);
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let holder = Signer::new(1);
    assert_eq!(relay.purchase(&holder.public(), true, VISITOR).await.unwrap().0, 402);
    let revoke = holder.control(&["revoke"]);
    assert_eq!(relay.action(&revoke, VISITOR).await, Err(()));
    relay.invoices.answers(Ok(Some(NOW)));
    assert_eq!(relay.action(&revoke, VISITOR).await, Ok((200, json!({"status":"revoked"}))));
}

#[tokio::test]
async fn a_pass_is_bought_used_revoked_and_never_comes_back() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let holder = Signer::new(1);
    let key = holder.public();
    let terms = relay.config.terms().to_string();
    let buy = holder.control(&["buy", &terms]);
    let (code, quote) = relay.action(&buy, VISITOR).await.unwrap();
    assert_eq!((code, &quote["terms"]), (402, &relay.config.terms()));
    let refused = async |operation: &[&str]| relay.action(&holder.control(operation), VISITOR).await.is_err();
    assert!(refused(&["revoke"]).await && refused(&["record", HOST]).await);
    assert_eq!(relay.action(&buy, VISITOR).await.unwrap().1, quote);
    // A time of settlement that is still to come is no settlement, unless the clocks can differ by that much.
    let skew = timing().auth_skew.as_secs();
    relay.invoices.answers(Ok(Some(NOW + skew + 1)));
    assert_eq!(relay.action(&buy, VISITOR).await.unwrap().1["reason"], "payment-unavailable");
    relay.invoices.answers(Ok(Some(NOW + skew)));
    let active = relay.action(&buy, VISITOR).await.unwrap().1;
    assert_eq!(active, json!({"status": "active", "expires": NOW + skew + 2_592_000, "remaining": 4}));

    for n in 1..=timing().max_destinations {
        let answer = relay.action(&holder.control(&["record", &format!("1.1.1.{n}")]), VISITOR).await;
        assert_eq!(answer.unwrap().1["status"], "recorded");
    }
    assert!(refused(&["record", HOST]).await);
    // One the full pass already holds is acknowledged, even while nothing could be checked.
    *lab.world.interfaces.lock().unwrap() = None;
    assert!(!refused(&["record", "1.1.1.1"]).await);
    *lab.world.interfaces.lock().unwrap() = Some(vec![]);
    let status = relay.purchase(&key, false, VISITOR).await.unwrap().1;
    assert_eq!((&status["status"], &status["remaining"]), (&json!("active"), &json!(0)));

    assert!(!refused(&["revoke"]).await);
    // A repeat is answered the same and writes nothing: here it could not.
    let blocker = lab.state("passes.json.new");
    fs::create_dir(&blocker).unwrap();
    assert_eq!(
        relay.action(&holder.control(&["revoke"]), VISITOR).await,
        Ok((200, json!({"status": "revoked"})))
    );
    fs::remove_dir(blocker).unwrap();
    assert!(refused(&["record", "1.1.1.1"]).await);
    drop(relay);
    // An interrupted replacement has no authority. The last commit does.
    fs::write(lab.state("passes.json.new"), "{").unwrap();
    let relay = lab.relay(Node::answering(Ok(Some(NOW))));
    relay.reconcile_once().await.unwrap();
    assert_eq!(relay.action(&buy, VISITOR).await.unwrap().1["status"], "revoked");
    // The invoice that paid for it pays for no other key.
    let second = Signer::new(2).public();
    assert!(relay.purchase(&second, true, VISITOR).await.is_err());
}

#[tokio::test]
async fn sales_stop_without_touching_what_was_bought() {
    let mut lab = Lab::new();
    let keys = [1, 2, 3].map(|n| Signer::new(n).public());
    let reason = |answer: Result<(u16, Value), ()>| answer.unwrap().1["reason"].take();
    let relay = lab.relay(Node::default());
    // Nothing is sold before the node was asked about everything that is pending.
    assert_eq!(reason(relay.purchase(&keys[0], true, VISITOR).await), "sales-paused");
    relay.reconcile_once().await.unwrap();
    assert_eq!(relay.purchase(&keys[0], true, VISITOR).await.unwrap().0, 402);
    for (stop, start) in [
        (
            Box::new(|| lab.inventory(NOW)) as Box<dyn Fn()>,
            Box::new(|| lab.inventory(NOW + 60)) as Box<dyn Fn()>,
        ),
        (
            Box::new(|| *lab.world.interfaces.lock().unwrap() = None),
            Box::new(|| *lab.world.interfaces.lock().unwrap() = Some(vec![])),
        ),
    ] {
        stop();
        relay.read_inventory().await;
        assert_eq!(reason(relay.purchase(&keys[1], true, VISITOR).await), "sales-paused");
        start();
        relay.read_inventory().await;
    }
    relay.invoice_result::<()>(Err(InvoiceError::Unavailable)).unwrap_err();
    assert_eq!(reason(relay.purchase(&keys[1], true, VISITOR).await), "sales-paused");
    assert_eq!(relay.invoices.issued.load(Relaxed), 1);
    drop(relay);

    lab.config.paid.sales_enabled = false;
    let relay = lab.relay(Node::answering(Ok(Some(NOW))));
    assert_eq!(reason(relay.purchase(&keys[1], true, VISITOR).await), "sales-off");
    relay.reconcile_once().await.unwrap();
    assert_eq!(relay.purchase(&keys[0], false, VISITOR).await.unwrap().1["status"], "active");
}

#[tokio::test]
async fn too_many_purchases_are_refused() {
    let mut lab = Lab::new();
    let limits = &mut lab.config.limits;
    (limits.max_pending, limits.pending_reserve) = (4, 1);
    (limits.visitor_purchases, limits.network_purchases) = (1, 3);
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let buy = async |n: u8, [network, visitor]: [u8; 2]| {
        relay.purchase(&Signer::new(n).public(), true, [192, 0, network, visitor].into()).await.unwrap().1
    };
    assert_eq!(buy(1, [2, 1]).await["status"], "pending");
    assert_eq!(buy(2, [2, 1]).await["reason"], "purchase-limit");
    assert_eq!(buy(2, [2, 2]).await["status"], "pending");
    assert_eq!(buy(3, [3, 1]).await["status"], "pending");
    // The last place is for a network that asked for none yet.
    for network in [2, 3] {
        assert_eq!(buy(4, [network, 3]).await["reason"], "purchase-limit");
    }
    assert_eq!(buy(4, [4, 1]).await["status"], "pending");
    assert_eq!(buy(5, [5, 1]).await["reason"], "sales-paused");
    // A quote the node lost is the operator's to settle and takes no buyer's place.
    relay.invoices.answers(Err(InvoiceError::Missing));
    relay.reconcile_once().await.unwrap();
    relay.invoices.answers(Ok(None));
    assert_eq!(buy(5, [5, 1]).await["status"], "pending");
}

#[tokio::test]
async fn only_paid_passes_hold_places_and_each_finds_its_first_tunnel() {
    let mut lab = Lab::new();
    let limits = &mut lab.config.limits;
    // Six tunnels, for at most three passes.
    (limits.total_connections, limits.unauthenticated_connections) = (10, 4);
    limits.unauthenticated_reserve = 1;
    (limits.active_passes, limits.sessions_per_pass, limits.first_tunnels) = (3, 4, 1);
    let mut relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let signers = [1, 2, 3, 4].map(Signer::new);
    let keys = signers.each_ref().map(Signer::public);
    for key in &keys[..2] {
        relay.update(key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
    }
    // Quotes that nobody has paid stop no sale, and take nothing from the passes.
    for key in &keys[2..] {
        assert_eq!(relay.purchase(key, true, VISITOR).await.unwrap().0, 402);
    }
    assert!(relay.sales_open());
    let take = |n: usize| {
        let state = held(&relay.state);
        relay.usage.session(&keys[n], state.active(NOW)).ok()
    };
    let mut taken: Vec<_> = (0..4).map(|_| take(0).unwrap()).collect();
    assert!(take(0).is_none());
    taken.push(take(1).unwrap());
    // The last tunnel is for a pass that is yet to be paid, and further tunnels alone stop no sale.
    assert!(take(1).is_none() && relay.sales_open());
    // Both are paid: one pass more than are sold.
    relay.invoices.answers(Ok(Some(NOW)));
    for key in &keys[2..] {
        assert_eq!(relay.purchase(key, false, VISITOR).await.unwrap().1["status"], "active");
    }
    assert_eq!(relay.published().1["reason"], "sales-paused");
    // One of them finds the tunnel that was left, and the other the next one that gets free.
    taken.push(take(2).unwrap());
    relay.update(&keys[3], |_, _| Ok(pass(&[HOST]))).await.unwrap();
    assert_eq!(crate::testing::attempt(&relay, &lab.config, &signers[3], HOST, 22).await.0, "pace");
    drop(taken.remove(0));
    assert!([0, 1, 2].iter().all(|n| take(*n).is_none()));
    taken.push(take(3).unwrap());
    // Who leaves can come back, and nobody else takes that place.
    drop(taken.pop());
    assert!([0, 1, 2].iter().all(|n| take(*n).is_none()));
    taken.push(take(3).unwrap());
    // One more pass could be sold, but there is no tunnel left for it.
    relay.revoke(&keys[2]).await.unwrap();
    relay.revoke(&keys[3]).await.unwrap();
    assert!(!relay.sales_open());
    taken.clear();
    assert!(relay.sales_open());
    relay.limits.active_passes = 2;
    assert!(!relay.sales_open());
    // A pass that has expired counts no more.
    lab.world.now.store(NOW + 86400, Relaxed);
    assert!(relay.sales_open());
}

/// A relay on a ledger of so many quotes, open or lapsed. Each stands under its number.
fn quoted(lab: &Lab, count: usize, open: bool) -> (Relay<Node>, Vec<String>) {
    let keys = (1_u64..).map(|n| format!("{n:064x}")).filter(|key| crate::auth::public_key(key).is_some());
    let keys: Vec<String> = keys.take(count).collect();
    let row = |key: &String| {
        let invoice = crate::bolt11::tests::invoice(NOW, crate::testing::INVOICE_LIFETIME);
        let quote = Invoice { operator: "o".into(), hash: key.clone(), invoice, sats: 1, length: 86400 };
        let lapsed = (!open).then(|| key.clone());
        ledger::Pass { pending: open.then_some(quote), bound_invoice: lapsed, ..Default::default() }
    };
    let book: ledger::Book = keys.iter().map(|key| (key.clone(), row(key))).collect();
    write_private(&lab.state("passes.json"), serde_json::to_vec(&book).unwrap());
    (lab.relay(Node::default()), keys)
}

#[tokio::test(start_paused = true)]
async fn nobody_waits_long_until_the_node_may_be_asked() {
    let mut lab = Lab::new();
    lab.config.limits.node_questions = 1;
    let (holder, buyer) = (Signer::new(1).public(), Signer::new(2).public());
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    assert_eq!(relay.purchase(&holder, true, VISITOR).await.unwrap().0, 402);
    tokio::time::sleep(relay.limits.answer_reuse).await;
    let hash = held(&relay.state).records.passes[&holder].pending.clone().unwrap().hash;
    let long = relay.limits.request_timeout + Duration::from_secs(1);
    for turn in [false, true] {
        let start = Instant::now();
        let others = async {
            let _turn = if turn { Some(relay.turn(&hash, 1).await) } else { None };
            let questions = (0..1000).map(|_| relay.usage.question());
            tokio::time::timeout(long * 2, futures_util::future::join_all(questions)).await
        };
        let asks = async {
            tokio::task::yield_now().await;
            let (status, buy) =
                tokio::join!(relay.purchase(&holder, false, VISITOR), relay.purchase(&buyer, true, VISITOR));
            assert_eq!(status.unwrap().1["reason"], "payment-unavailable");
            assert_eq!(buy.unwrap().1["reason"], "sales-paused");
            assert!(start.elapsed() < long, "{:?}", start.elapsed());
            // The node did nothing wrong, and the buyer can try again.
            assert!(relay.sales_open() && held(&relay.state).issuing.is_empty());
        };
        assert!(tokio::join!(others, asks).0.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn the_node_gets_few_questions_however_many_quotes_are_open() {
    let lab = Lab::new();
    let limits = &lab.config.limits;
    let (relay, keys) = quoted(&lab, limits.max_pending, true);
    let (most, start) = (limits.node_questions, Instant::now());
    let asked = || relay.invoices.asked.lock().unwrap().clone();
    let holder = async {
        tokio::time::sleep(Duration::from_secs(10)).await;
        // In the middle of a round, one is paid and its holder asks.
        let (paid, before) = (keys.last().unwrap(), Instant::now());
        relay.invoices.answers(Ok(Some(NOW)));
        let status = relay.purchase(paid, false, VISITOR).await.unwrap().1;
        relay.invoices.answers(Ok(None));
        assert_eq!(status["status"], "active");
        assert!(before.elapsed() < Duration::from_secs(1), "{:?}", before.elapsed());
    };
    let (round, ()) = tokio::join!(relay.reconcile_once(), holder);
    assert!(round.is_ok() && relay.sales_open());
    assert!(asked().len() >= keys.len() - 10);
    // One second's worth may come at once.
    for (n, at) in asked().iter().enumerate() {
        assert!(n as f64 <= (at.duration_since(start).as_secs_f64() + 1.0) * most as f64);
    }
    // A node that does not answer is not asked about every quote.
    let before = asked().len();
    relay.invoices.answers(Err(InvoiceError::Unavailable));
    assert!(relay.reconcile_once().await.is_err());
    assert!(!relay.sales_open() && asked().len() <= before + limits.node_at_once);
    // Once it answers, sales go on before the next round is over, because every quote was asked about.
    relay.invoices.answers(Ok(None));
    let sells = async {
        while !relay.sales_open() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! { biased; _ = relay.reconcile_once() => panic!("not before its end"), _ = sells => {} }
}

#[tokio::test]
async fn quotes_that_end_unpaid_together_are_stored_together() {
    let lab = Lab::new();
    let (relay, keys) = quoted(&lab, 40, true);
    relay.invoices.answers(Ok(Some(0)));
    let before = held(&relay.state).number();
    // Nothing counts when it turns out meanwhile that another node answers.
    let other = async {
        while relay.invoices.asked.lock().unwrap().len() < 10 {
            tokio::task::yield_now().await;
        }
        relay.node.send_replace(NodeState::WrongNode);
    };
    assert!(tokio::join!(relay.reconcile_once(), other).0.is_err());
    assert_eq!(held(&relay.state).number(), before);
    relay.reconcile_once().await.unwrap();
    let state = held(&relay.state);
    assert!(state.number() <= before + 3, "{} changes", state.number() - before);
    for key in &keys {
        let pass = &state.records.passes[key];
        assert!(pass.pending.is_none() && !pass.began() && pass.bound_invoice.as_ref() == Some(key));
    }
    assert_eq!(state.unanswered(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_answer_about_an_open_quote_is_used_again_for_a_moment() {
    let mut lab = Lab::new();
    let reuse = Duration::from_secs(1);
    lab.config.limits.answer_reuse = reuse;
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let key = Signer::new(1).public();
    for _ in 0..10 {
        assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().0, 402);
    }
    assert_eq!(relay.invoices.asked.lock().unwrap().len(), 1);
    relay.invoices.answers(Ok(Some(NOW)));
    tokio::time::sleep(reuse).await;
    assert_eq!(relay.purchase(&key, false, VISITOR).await.unwrap().1["status"], "active");
}

#[tokio::test(start_paused = true)]
async fn a_thousand_lapsed_quotes_leave_no_thousand_records() {
    let lab = Lab::new();
    let (relay, _) = quoted(&lab, 1000, false);
    assert!(relay.changes_copied().await);
    let before = Files::of(&lab);
    relay.invoices.answers(Ok(Some(0)));
    relay.tidy_once(&mut Round::default()).await.unwrap();
    drop(relay);
    // One stays, because the program takes a file without any for a lost one.
    let stored: ledger::Book = load(&lab.state("passes.json")).unwrap().unwrap();
    assert_eq!(stored.len(), 1);
    // A stop right after the removal, or between it and the copy before it, is no loss.
    assert!(starts(&lab));
    before.put(&lab);
    assert!(starts(&lab));
}

#[tokio::test]
async fn a_commit_that_may_not_last_shows_no_invoice_and_stops_everything() {
    let lab = Lab::new();
    let mut relay = lab.relay(Node::default());
    let holder = Signer::new(2);
    relay.update(&holder.public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
    relay.reconcile_once().await.unwrap();
    // The replacement is written and renamed, but this descriptor cannot be synced.
    relay.directory = std::sync::Arc::new(fs::File::open("/dev/null").unwrap());
    for _ in 0..2 {
        assert!(relay.purchase(&Signer::new(1).public(), true, VISITOR).await.is_err());
    }
    let allowed = held(&relay.state).allowed(&holder.public(), HOST, NOW);
    assert_eq!(allowed, Err(crate::auth::Refusal::Pass));
}

#[tokio::test]
async fn an_invoice_is_shown_only_once_the_copy_volume_holds_its_quote() {
    let mut lab = Lab::new();
    lab.config.limits.copy_timeout = Duration::from_millis(50);
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let key = |n| Signer::new(n).public();
    let ask = async |n, buy| relay.purchase(&key(n), buy, VISITOR).await.unwrap();
    let copies = &lab.config.paid.backup_dir;
    // The copy may take longer on a busy machine.
    let shown = loop {
        match ask(1, true).await {
            shown if shown.0 == 402 => break shown,
            _ => {}
        }
    };
    relay.update(&key(2), |_, _| Ok(pass(&[HOST]))).await.unwrap();

    // A volume that hangs: opening this for writing waits until somebody reads.
    let pipe = copies.join("newest.json.new");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
    for buy in [true, false] {
        assert_eq!(ask(3, buy).await.1["reason"], "payment-unavailable");
    }
    // The quote stands, and nothing else waits: not the ledger, and not a quote that was copied before.
    let quote = held(&relay.state).records.passes[&key(3)].pending.clone().unwrap();
    assert_eq!(ask(1, true).await, shown);
    relay.revoke(&key(2)).await.unwrap();
    tokio::task::spawn_blocking({
        let pipe = pipe.clone();
        move || fs::read(pipe)
    })
    .await
    .unwrap()
    .unwrap();
    // The write that hung ends in a failure, because a pipe cannot be synced. The next one can be made.
    fs::remove_file(&pipe).unwrap();
    while ask(3, false).await.0 != 402 {}
    assert_eq!(relay.invoices.issued.load(Relaxed), 2);

    // The state is lost after the invoice was shown. What the copy volume has is enough to go on.
    drop(relay);
    let last: Newest = load(&copies.join(NEWEST)).unwrap().unwrap();
    assert_eq!(last.passes[&key(3)].pending.as_ref(), Some(&quote));
    assert!(last.passes[&key(2)].revoked);
    write_private(&lab.state("passes.json"), serde_json::to_vec(&last.passes).unwrap());
    let relay = lab.relay(Node::answering(Ok(Some(NOW))));
    relay.reconcile_once().await.unwrap();
    assert_eq!(relay.purchase(&key(3), false, VISITOR).await.unwrap().1["status"], "active");
}

#[tokio::test]
async fn an_invoice_is_not_shown_after_a_change_that_came_while_it_was_copied() {
    for change in 0..4 {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        // The copy waits until a test lets it go.
        let turn = relay.operations.newest_turn.clone().lock_owned().await;
        let key = Signer::new(1).public();
        let mut asking = std::pin::pin!(relay.purchase(&key, true, VISITOR));
        let waits = async {
            while held(&relay.state).answered.is_empty() {
                tokio::task::yield_now().await;
            }
        };
        tokio::select! { _ = &mut asking => panic!("no copy was needed"), _ = waits => {} }
        let quote = held(&relay.state).records.passes[&key].pending.clone().unwrap();
        match change {
            0 => held(&relay.state).durable = false,
            1 => relay.invoice_result::<()>(Err(InvoiceError::WrongNode)).unwrap_err(),
            2 => {
                relay.invoices.answers(Ok(Some(0)));
                relay.settle(&key, &quote, None).await.unwrap();
            }
            _ => {}
        }
        drop(turn);
        let (code, answer) = asking.await.unwrap();
        if change == 3 {
            assert_eq!(code, 402);
        } else {
            assert_eq!((code, &answer["reason"]), (200, &json!("payment-unavailable")), "{change}");
        }
    }
}

#[test]
fn a_change_goes_on_when_nobody_waits_for_it_and_the_next_one_comes_after() {
    // The one thread for blocking work is taken until the test lets it go, as by a slow volume.
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().max_blocking_threads(1).build().unwrap();
    runtime.block_on(async {
        let lab = Lab::new();
        let mut relay = lab.relay(Node::default());
        let keys = [1, 2].map(|n| Signer::new(n).public());
        for key in &keys {
            relay.update(key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        }
        let (taken, wait) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || wait.recv());
        let usual = std::mem::replace(&mut relay.limits.ledger_timeout, Duration::from_millis(50));
        let slow = relay.administer(Admin::Revoke(keys[0].clone())).await.unwrap_err();
        assert!(slow.message.contains("may still take effect"), "{slow:?}");
        // It does not count before it is stored, and nothing overtakes it.
        assert!(relay.revoke(&keys[1]).await.is_err());
        let allowed = |n: usize| held(&relay.state).allowed(&keys[n], HOST, NOW).is_ok();
        assert!(allowed(0) && allowed(1));
        // A relay that stops waits for it as well, but not for ever.
        let usual = std::mem::replace(&mut relay.limits.stop_timeout, usual);
        relay.limits.stop_timeout = Duration::from_millis(50);
        assert!(relay.stop().await.is_err());
        relay.limits.stop_timeout = usual;
        assert!(tokio::join!(relay.stop(), async { drop(taken) }).0.is_ok());
        assert!(!allowed(0) && allowed(1));
        let stored: ledger::Book = load(&lab.state("passes.json")).unwrap().unwrap();
        assert!(stored[&keys[0]].revoked && !stored[&keys[1]].revoked);
    });
}

#[tokio::test]
async fn every_change_reaches_the_copy_volume() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    let key = Signer::new(1).public();
    let last = || load::<Newest>(&lab.config.paid.backup_dir.join(NEWEST)).unwrap();
    let until = async |reached: &dyn Fn(&Newest) -> bool| {
        while !last().is_some_and(|last| reached(&last)) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let changes = async {
        until(&|last| last.passes.is_empty()).await;
        relay.update(&key, |_, _| Ok(pass(&[HOST, "1.1.1.1"]))).await.unwrap();
        until(&|last| last.passes.contains_key(&key)).await;
        relay.administer(Admin::Block("1.1.1.1".into())).await.unwrap();
        until(&|last| last.blocked.contains("1.1.1.1")).await;
        relay.administer(Admin::Remove { pass: key.clone(), host: HOST.into() }).await.unwrap();
        until(&|last| last.removed.contains_key(&key) && !last.passes[&key].hosts.contains(HOST)).await;
        relay.revoke(&key).await.unwrap();
        until(&|last| last.passes[&key].revoked).await;
    };
    tokio::select! { _ = relay.follow_changes() => {}, _ = changes => {} }
}

/// The state directory as it stands, and as somebody puts it back.
struct Files(BTreeMap<&'static str, Vec<u8>>);

const STATE: [&str; 5] = ["passes.json", "blocked.json", "removed.json", "missing.json", STARTS];

impl Files {
    fn of(lab: &Lab) -> Self {
        Self(STATE.into_iter().filter_map(|name| Some((name, fs::read(lab.state(name)).ok()?))).collect())
    }

    /// What the guide makes of `newest.json`.
    fn from(copy: &[u8]) -> Self {
        let copy: Value = serde_json::from_slice(copy).unwrap();
        let part = |name: &str| copy[name.strip_suffix(".json").unwrap()].to_string().into_bytes();
        Self(STATE.into_iter().map(|name| (name, part(name))).collect())
    }

    fn put(&self, lab: &Lab) {
        for name in STATE {
            let _ = fs::remove_file(lab.state(name));
        }
        self.0.iter().for_each(|(name, bytes)| write_private(&lab.state(name), bytes));
    }
}

fn starts(lab: &Lab) -> bool {
    let crate::config::Config { url, paid, limits, .. } = &lab.config;
    vacated(&paid.state_dir);
    let started = Relay::load(url, paid, limits, lab.world.machine(), Node::default()).is_ok();
    assert_eq!(ledger::lost(paid), Ok(!started));
    started
}

#[tokio::test]
async fn a_state_directory_behind_the_copy_does_not_start() {
    let lab = Lab::new();
    let newest = lab.config.paid.backup_dir.join(NEWEST);
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let keys = [1, 2, 3].map(|n| Signer::new(n).public());
    // The first key has a quote that lapsed, the others a pass.
    assert_eq!(relay.purchase(&keys[0], true, VISITOR).await.unwrap().0, 402);
    relay.invoices.answers(Ok(Some(0)));
    relay.purchase(&keys[0], true, VISITOR).await.unwrap();
    relay.invoices.answers(Ok(None));
    for key in &keys[1..] {
        relay.update(key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
    }
    let mut cases = Vec::new();
    for change in 0..3 {
        let older = Files::of(&lab);
        match change {
            0 => assert_eq!(relay.purchase(&keys[0], true, VISITOR).await.unwrap().0, 402),
            1 => drop(
                relay.update(&keys[1], |_, _| Ok(ledger::Pass { expires: NOW + 5, ..pass(&[HOST]) })).await,
            ),
            _ => drop(relay.administer(Admin::Revoke(keys[2].clone())).await.unwrap()),
        }
        assert!(relay.changes_copied().await);
        cases.push((older, fs::read(&newest).unwrap()));
    }
    drop(relay);
    for (older, copy) in cases {
        write_private(&newest, &copy);
        older.put(&lab);
        assert!(!starts(&lab));
        assert_eq!(fs::read(&newest).unwrap(), copy);
        // Without its number, as an earlier version leaves it, a state is no newer.
        fs::remove_file(lab.state(STARTS)).unwrap();
        assert!(!starts(&lab));
        Files::from(&copy).put(&lab);
        assert!(starts(&lab));
    }
}

#[tokio::test]
async fn a_directory_set_aside_for_a_restore_does_not_start_again() {
    let lab = Lab::new();
    let newest = lab.config.paid.backup_dir.join(NEWEST);
    let key = Signer::new(1).public();
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().0, 402);
    relay.invoices.answers(Ok(Some(0)));
    relay.purchase(&key, true, VISITOR).await.unwrap();
    assert!(relay.changes_copied().await);
    let copy = fs::read(&newest).unwrap();
    // The directory goes on for long without a copy.
    for _ in 0..20 {
        relay.update(&Signer::new(2).public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
    }
    drop(relay);
    let aside = Files::of(&lab);
    // Restored from `newest.json`, and from a numbered copy, which knows no start.
    for numbered in [false, true] {
        let mut restored = Files::from(&copy);
        write_private(&newest, &copy);
        if numbered {
            fs::remove_file(&newest).unwrap();
            restored.0.remove(STARTS);
        }
        restored.put(&lab);
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().0, 402);
        // The other pass is sold again, so that both directories have the same keys.
        relay.update(&Signer::new(2).public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
        assert!(relay.changes_copied().await);
        drop(relay);
        let (now, last) = (Files::of(&lab), fs::read(&newest).unwrap());
        aside.put(&lab);
        assert!(!starts(&lab));
        assert_eq!(fs::read(&newest).unwrap(), last);
        now.put(&lab);
        assert!(starts(&lab));
    }
}

#[tokio::test]
async fn any_number_of_starts_without_a_copy_leaves_the_state_good() {
    let lab = Lab::new();
    let change = async |relay: &Relay<Node>| {
        relay.update(&Signer::new(1).public(), |_, _| Ok(pass(&[HOST]))).await.unwrap();
        ledger::starts(&lab.config.paid.state_dir).unwrap().len()
    };
    assert!(lab.relay(Node::default()).changes_copied().await);
    for _ in 0..2 * ledger::STARTS_KEPT {
        vacated(&lab.config.paid.state_dir);
        change(&lab.relay(Node::default())).await;
    }
    assert!(starts(&lab));
    // With a copy that names the present start, the old ones go.
    let relay = lab.relay(Node::default());
    assert_eq!(change(&relay).await, 2 * ledger::STARTS_KEPT + 2);
    assert!(relay.changes_copied().await);
    assert_eq!(change(&relay).await, ledger::STARTS_KEPT);
    assert!(relay.changes_copied().await);
    drop(relay);
    assert!(starts(&lab));
}

#[tokio::test]
async fn a_stop_between_two_writes_never_blocks_the_start() {
    // Each of the writes in turn is the first that does not happen any more.
    for stopped in ["removed.json", "missing.json", "passes.json", STARTS, NEWEST] {
        let lab = Lab::new();
        let copies = &lab.config.paid.backup_dir;
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        let [holder, buyer] = [1, 2].map(|n| Signer::new(n).public());
        relay.update(&holder, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        assert_eq!(relay.purchase(&buyer, true, VISITOR).await.unwrap().0, 402);
        relay.invoices.answers(Err(InvoiceError::Missing));
        relay.reconcile_once().await.unwrap();
        let (older, copy) = (Files::of(&lab), fs::read(copies.join(NEWEST)).unwrap());

        let dir = if stopped == NEWEST { copies } else { &lab.config.paid.state_dir };
        let blocker = dir.join(format!("{stopped}.new"));
        fs::create_dir(&blocker).unwrap();
        // Two writes of the ledger each, with a number after every one.
        let remove = Admin::Remove { pass: holder.clone(), host: HOST.into() };
        assert!(relay.administer(remove).await.is_err() || stopped == "missing.json");
        lab.world.now.fetch_add(3600, Relaxed);
        let _ = relay.administer(Admin::Settle { hash: format!("{:064x}", 1), paid_at: None }).await;
        if [STARTS, NEWEST].contains(&stopped) {
            assert!(!relay.changes_copied().await);
            assert!(!held(&relay.state).records.passes[&holder].hosts.contains(HOST));
            assert_eq!(fs::read(copies.join(NEWEST)).unwrap(), copy);
        }
        drop(relay);
        fs::remove_dir(blocker).unwrap();
        assert!(starts(&lab), "{stopped}");

        // What was stored counts, with its number or without: the state from before is out of date.
        assert!(lab.relay(Node::default()).changes_copied().await);
        older.put(&lab);
        assert!(!starts(&lab), "{stopped}");
    }
}

#[tokio::test]
async fn the_row_of_an_unpaid_invoice_goes_when_the_node_says_that_it_ended() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let keys = [1, 2, 3, 4].map(|n| Signer::new(n).public());
    let row = |relay: &Relay<Node>, n: usize| held(&relay.state).records.passes.get(&keys[n]).cloned();
    // The first two lapse, the third is lost by the node and given up, and the last stays open.
    for (n, ends) in [(0, Ok(Some(0))), (1, Ok(Some(0))), (2, Err(InvoiceError::Missing)), (3, Ok(None))] {
        relay.invoices.answers(Ok(None));
        assert_eq!(relay.purchase(&keys[n], true, VISITOR).await.unwrap().0, 402);
        relay.invoices.answers(ends);
        let _ = relay.purchase(&keys[n], false, VISITOR).await;
    }
    lab.world.now.fetch_add(3600, Relaxed);
    relay.invoices.answers(Err(InvoiceError::Missing));
    let hash = format!("{:064x}", 3);
    relay.administer(Admin::Settle { hash, paid_at: None }).await.unwrap();
    // No other answer of the node lets a row go, and neither does no answer.
    for answer in [Ok(None), Ok(Some(NOW)), Err(InvoiceError::Missing), Err(InvoiceError::Unavailable)] {
        relay.invoices.answers(answer);
        let _ = relay.tidy_once(&mut Round::default()).await;
        assert!((0..4).all(|n| row(&relay, n).is_some()), "{answer:?}");
    }
    relay.reconcile_once().await.unwrap_err();
    assert!(relay.changes_copied().await);
    let before = Files::of(&lab);
    relay.invoices.answers(Ok(Some(0)));
    relay.tidy_once(&mut Round::default()).await.unwrap();
    assert_eq!([0, 1, 2, 3].map(|n| row(&relay, n).is_some()), [false, false, true, true]);
    assert_eq!(relay.purchase(&keys[0], false, VISITOR).await.unwrap().1["reason"], "sales-paused");
    drop(relay);
    // `newest.json` was written before the state, so a stop between the two is no loss either way.
    let after = Files::of(&lab);
    before.put(&lab);
    assert!(starts(&lab));
    after.put(&lab);
    assert!(starts(&lab));

    // A copy does not always say what was given up. The buyer's row still stays, because the node does not know.
    fs::remove_file(lab.state("missing.json")).unwrap();
    fs::remove_file(lab.config.paid.backup_dir.join(NEWEST)).unwrap();
    let relay = lab.relay(Node::answering(Err(InvoiceError::Missing)));
    let mut round = Round::default();
    relay.tidy_once(&mut round).await.unwrap();
    assert!(row(&relay, 2).is_some());
    // The last row stays, so that the file never looks like a lost one.
    relay.invoices.answers(Ok(Some(0)));
    relay.reconcile_once().await.unwrap();
    relay.tidy_once(&mut Round::default()).await.unwrap();
    assert_eq!(held(&relay.state).records.passes.len(), 1);
    relay.copy().await.unwrap();
    drop(relay);
    assert!(starts(&lab));
}

#[tokio::test]
async fn the_destinations_of_an_ended_pass_go_and_its_end_stays() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let keys = [1, 2, 3].map(|n| Signer::new(n).public());
    let long = ledger::Pass { expires: NOW + 100 * 86400, ..pass(&[HOST]) };
    for (key, pass) in keys.iter().zip([pass(&[HOST, "1.1.1.1"]), pass(&[HOST]), long]) {
        relay.update(key, |_, _| Ok(pass)).await.unwrap();
    }
    relay.administer(Admin::Remove { pass: keys[0].clone(), host: "1.1.1.1".into() }).await.unwrap();
    relay.revoke(&keys[1]).await.unwrap();
    let hosts = || keys.each_ref().map(|key| held(&relay.state).records.passes[key].hosts.len());
    let at = async |time: u64, block: u64| {
        lab.world.now.store(time, Relaxed);
        relay.invoices.block.store(block, Relaxed);
        for _ in 0..3 {
            relay.tidy_once(&mut Round::default()).await.unwrap();
        }
        hosts()
    };
    let due = NOW + 86400 + relay.limits.ended_hosts.as_secs();
    assert_eq!(at(due - 1, due).await, [1, 1, 1]);
    // A clock that is wrong takes nothing, however long, as long as the newest block does not say the same.
    for block in [due - 1, 0] {
        assert_eq!(at(due + 1000 * 86400, block).await, [1, 1, 1]);
    }
    relay.invoices.silent.store(true, Relaxed);
    assert_eq!(at(due + 1000 * 86400, due + 1000 * 86400).await, [1, 1, 1]);
    relay.invoices.silent.store(false, Relaxed);
    assert_eq!(at(due, due + 1000 * 86400).await, [0, 0, 1]);
    for (key, status) in keys.iter().zip(["expired", "revoked", "active"]) {
        assert_eq!(relay.purchase(key, true, VISITOR).await.unwrap().1["status"], status);
    }
    assert!(held(&relay.state).is_removed(&keys[0], "1.1.1.1"));
}

#[tokio::test]
async fn no_copy_brings_a_row_back_while_its_removal_is_being_stored() {
    let lab = Lab::new();
    let mut relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let [gone, other] = [1, 2].map(|n| Signer::new(n).public());
    relay.update(&other, |_, _| Ok(pass(&[HOST]))).await.unwrap();
    assert_eq!(relay.purchase(&gone, true, VISITOR).await.unwrap().0, 402);
    relay.invoices.answers(Ok(Some(0)));
    relay.purchase(&gone, false, VISITOR).await.unwrap();
    let copied = || {
        let last: Newest = load(&lab.config.paid.backup_dir.join(NEWEST)).unwrap().unwrap();
        last.passes.contains_key(&gone)
    };
    assert!(relay.changes_copied().await && copied());
    // Opening this for writing waits until somebody reads.
    let pipe = lab.state("passes.json.new");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
    relay.limits.ledger_timeout = Duration::from_millis(50);
    assert!(relay.tidy_once(&mut Round::default()).await.is_err());
    // The state still has the row, and whoever makes a copy now waits.
    let _ = tokio::time::timeout(Duration::from_millis(100), relay.follow_changes()).await;
    let seen = (held(&relay.state).records.passes.contains_key(&gone), copied());
    tokio::task::spawn_blocking(|| fs::read(pipe)).await.unwrap().unwrap();
    assert_eq!(seen, (true, false));
    // The write ended in a failure, because a pipe cannot be synced, and the copies go on.
    let until = async {
        while !copied() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! { _ = relay.follow_changes() => {}, _ = until => {} }
}

#[tokio::test]
async fn an_answer_about_an_old_quote_leaves_the_new_one_alone() {
    let hash = |n: usize| format!("{n:064x}");
    for asked in ["a holder", "a round", "the operator"] {
        for answer in [Ok(None), Ok(Some(0)), Ok(Some(NOW)), Err(InvoiceError::Missing)] {
            let lab = Lab::new();
            let relay = lab.relay(Node::default());
            relay.reconcile_once().await.unwrap();
            let key = Signer::new(1).public();
            assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().0, 402);
            let old = held(&relay.state).records.passes[&key].pending.clone().unwrap();
            if asked == "the operator" {
                held(&relay.state).unknown.insert(hash(1));
            }
            relay.invoices.answers(answer);
            let together = std::sync::Mutex::default();
            let mut late = std::pin::pin!(async {
                match asked {
                    "a holder" => drop(relay.settle(&key, &old, None).await),
                    "a round" => drop(relay.settle(&key, &old, Some(&together)).await),
                    _ => {
                        let by_hand = Admin::Settle { hash: hash(1), paid_at: Some(NOW) };
                        assert!(relay.administer(by_hand).await.is_err());
                    }
                }
            });
            assert!(late.as_mut().now_or_never().is_none());
            // Meanwhile the quote lapses and the key buys again.
            let lapsed = ledger::Pass { bound_invoice: Some(hash(1)), ..Default::default() };
            relay.update(&key, |_, _| Ok(lapsed)).await.unwrap();
            relay.invoices.answers(Ok(None));
            let new = relay.purchase(&key, true, VISITOR).await.unwrap();
            assert_eq!((new.0, &new.1["id"]), (402, &json!(hash(2))));
            let before = held(&relay.state).number();
            late.await;
            assert!(held(&together).is_empty());
            let state = held(&relay.state);
            assert!(state.quoted(&key, &hash(2)) && state.number() == before, "{asked}: {answer:?}");
            assert!(state.unknown.is_empty() && state.answered.keys().eq([&hash(2)]));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_probe_from_before_another_sight_of_the_wrong_node_ends_no_pause() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    let wrong = || relay.invoice_result::<()>(Err(InvoiceError::WrongNode)).unwrap_err();
    wrong();
    *relay.invoices.delay.lock().unwrap() = Duration::from_secs(1);
    let mut probe = std::pin::pin!(relay.reconcile_once());
    assert!(probe.as_mut().now_or_never().is_none());
    wrong();
    assert!(probe.await.is_err() && relay.wrong_node());
    assert!(relay.reconcile_once().await.is_ok() && relay.sales_open());
}

#[tokio::test]
async fn a_settlement_by_hand_is_acknowledged_only_once_it_is_copied_and_can_be_repeated() {
    let lab = Lab::new();
    let mut relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let keys = [1, 2].map(|n| Signer::new(n).public());
    for key in &keys {
        assert_eq!(relay.purchase(key, true, VISITOR).await.unwrap().0, 402);
    }
    let length = std::mem::replace(&mut relay.config.length_secs, 5);
    relay.invoices.answers(Err(InvoiceError::Missing));
    relay.reconcile_once().await.unwrap();
    lab.world.now.fetch_add(crate::testing::INVOICE_LIFETIME + 1, Relaxed);
    let settle = async |n: usize, paid_at: Option<u64>| {
        let command = Admin::Settle { hash: format!("{:064x}", n + 1), paid_at };
        relay.administer(command).await.map(drop).map_err(|failed| failed.why)
    };
    let blockers = [lab.config.paid.backup_dir.join("newest.json.new"), lab.state("passes.json.new")];
    for (n, paid_at) in [(0, Some(NOW)), (1, None)] {
        fs::create_dir(&blockers[0]).unwrap();
        for _ in 0..2 {
            assert_eq!(settle(n, paid_at).await, Err(Why::Uncopied));
        }
        fs::remove_dir(&blockers[0]).unwrap();
        // The repeat writes nothing to the ledger, and here it could not.
        fs::create_dir(&blockers[1]).unwrap();
        assert_eq!(settle(n, paid_at).await, Ok(()));
        for other in [Some(NOW - 1), Some(NOW), None].into_iter().filter(|other| *other != paid_at) {
            assert_eq!(settle(n, other).await, Err(Why::Refused), "{other:?}");
        }
        fs::remove_dir(&blockers[1]).unwrap();
    }
    let last: Newest = load(&lab.config.paid.backup_dir.join(NEWEST)).unwrap().unwrap();
    assert_eq!(last.passes[&keys[0]].expires, NOW + length);
    assert!(last.passes[&keys[1]].pending.is_none() && last.missing.contains(&format!("{:064x}", 2)));
    drop(relay);
    // After a start the length is the one that is sold.
    let relay = lab.relay(Node::default());
    let settle =
        async |paid_at| relay.administer(Admin::Settle { hash: format!("{:064x}", 1), paid_at }).await;
    assert!(settle(Some(NOW)).await.is_ok() && settle(Some(NOW - 1)).await.is_err());
}

#[tokio::test]
async fn a_refusal_is_acknowledged_only_once_the_copy_volume_holds_it() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    let holders = [1, 2, 3, 4].map(Signer::new);
    let hosts = [HOST, "1.1.1.1", HOST, HOST];
    for (holder, host) in holders.iter().zip(hosts) {
        relay.update(&holder.public(), |_, _| Ok(pass(&[host]))).await.unwrap();
    }
    let ask = async |n: usize| {
        let key = holders[n].public();
        let command = match n {
            0 => Admin::Revoke(key),
            1 => Admin::Block(hosts[1].into()),
            2 => Admin::Remove { pass: key, host: HOST.into() },
            _ => {
                let answer = relay.action(&holders[n].control(&["revoke"]), VISITOR).await;
                return answer.map(|(_, answer)| assert_eq!(answer["status"], "revoked")).map_err(|()| None);
            }
        };
        relay.administer(command).await.map(drop).map_err(Some)
    };
    let blockers = [lab.config.paid.backup_dir.join("newest.json.new"), lab.state("passes.json.new")];
    for n in 0..4 {
        fs::create_dir(&blockers[0]).unwrap();
        for _ in 0..2 {
            let error = ask(n).await.unwrap_err();
            assert!(error.is_none_or(|error| error.why == Why::Uncopied));
            assert!(held(&relay.state).allowed(&holders[n].public(), hosts[n], NOW).is_err());
        }
        fs::remove_dir(&blockers[0]).unwrap();
        // The repeat has nothing to write to the ledger, and here it could not.
        let before = Files::of(&lab);
        fs::create_dir(&blockers[1]).unwrap();
        assert_eq!(ask(n).await, Ok(()));
        fs::remove_dir(&blockers[1]).unwrap();
        assert_eq!(Files::of(&lab).0, before.0);
        let last: Newest = load(&lab.config.paid.backup_dir.join(NEWEST)).unwrap().unwrap();
        assert_eq!(serde_json::to_vec(&last.starts).unwrap(), before.0[STARTS]);
    }
    let last: Newest = load(&lab.config.paid.backup_dir.join(NEWEST)).unwrap().unwrap();
    assert!([0, 3].iter().all(|n| last.passes[&holders[*n].public()].revoked));
    assert!(last.blocked.contains(hosts[1]) && last.removed.contains_key(&holders[2].public()));
}

/// A node whose first call to `issue` never ends and whose second fails.
struct Interrupted(AtomicUsize, Node);

impl Invoices for Interrupted {
    async fn verify(&self) -> Result<u64, InvoiceError> {
        self.1.verify().await
    }

    async fn issue(&self, sats: u64) -> Result<(String, String), InvoiceError> {
        match self.0.fetch_add(1, Relaxed) {
            0 => std::future::pending().await,
            1 => Err(InvoiceError::Unavailable),
            _ => self.1.issue(sats).await,
        }
    }

    async fn settlement(&self, hash: &str, sats: u64, text: &str) -> Result<Option<u64>, InvoiceError> {
        self.1.settlement(hash, sats, text).await
    }

    async fn ended(&self, hash: &str) -> Result<bool, InvoiceError> {
        self.1.ended(hash).await
    }
}

#[tokio::test]
async fn an_interrupted_purchase_leaves_the_key_free_to_try_again() {
    let lab = Lab::new();
    let key = Signer::new(1).public();
    let relay = lab.relay(Interrupted(AtomicUsize::new(0), Node::default()));
    relay.reconcile_once().await.unwrap();
    let buy = async || relay.purchase(&key, true, VISITOR).await.map(|(_, answer)| answer);
    {
        let mut first = std::pin::pin!(buy());
        assert!(first.as_mut().now_or_never().is_none());
        assert_eq!(buy().await.unwrap()["reason"], "payment-check-in-progress");
    }
    assert_eq!(buy().await.unwrap()["reason"], "invoice-unconfirmed");
    relay.reconcile_once().await.unwrap();
    // Without a stored quote there is no invoice to show.
    let blocker = lab.state("passes.json.new");
    fs::create_dir(&blocker).unwrap();
    assert!(buy().await.is_err());
    fs::remove_dir(blocker).unwrap();
    let quote = buy().await.unwrap();
    assert_eq!(quote["status"], "pending");
    drop(relay);
    let relay = lab.relay(Node::default());
    assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().1, quote);
}

#[tokio::test]
async fn a_lapsed_invoice_is_reported_once_and_frees_the_key() {
    let lab = Lab::new();
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    let key = Signer::new(1).public();
    assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().0, 402);
    relay.invoices.answers(Ok(Some(0)));
    let lapsed = relay.purchase(&key, true, VISITOR).await.unwrap().1;
    assert_eq!(lapsed, json!({"status": "expired", "expires": 0, "remaining": 4}));
    assert_eq!(relay.purchase(&key, false, VISITOR).await.unwrap().1["status"], "none");
    // Nothing began, so there is nothing to revoke.
    assert!(relay.revoke(&key).await.is_err());
    relay.invoices.answers(Ok(None));
    assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().0, 402);
}
