//! What a relay still does once it was told to stop.

use crate::{
    admin::{Admin, listener, send},
    ledger::{NEWEST, Newest, load},
    lnd::{
        InvoiceError,
        tests::{at, peer},
    },
    relay::Relay,
    testing::{HOST, Held, Lab, NOW, Name, Node, Signer, StoppedClock, VISITOR, pass, resolver},
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    time::{Instant, advance, sleep, timeout},
};

/// One request to `/pass` on a connection of its own, and the answer.
async fn post(relay: &Relay<Node>, signer: &Signer, operation: &[&str]) -> Value {
    let place = relay.usage.total.clone().try_acquire_owned().unwrap();
    let event = signer.control(operation).to_string();
    let length = event.len();
    let request =
        format!("POST /pass HTTP/1.1\r\nHost: relay.example\r\nContent-Length: {length}\r\n\r\n{event}");
    let (mut near, mut far) = tokio::io::duplex(1 << 16);
    relay
        .http(&mut near, request.as_bytes(), VISITOR, Instant::now() + relay.limits.request_timeout, || {
            drop(place)
        })
        .await;
    drop(near);
    let mut reply = String::new();
    far.read_to_string(&mut reply).await.unwrap();
    serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// A relay with a quote of signer 1 that was paid, and a node that takes so long for each answer.
async fn slow(lab: &Lab, delay: impl FnOnce(&Relay<Node>) -> Duration) -> Relay<Node> {
    let relay = lab.relay(Node::default());
    relay.reconcile_once().await.unwrap();
    assert_eq!(relay.purchase(&Signer::new(1).public(), true, VISITOR).await.unwrap().0, 402);
    relay.invoices.answers(Ok(Some(NOW)));
    *relay.invoices.delay.lock().unwrap() = delay(&relay);
    relay
}

/// Stops the relay while `work` waits for the node, and says how that ended.
async fn stop<T>(relay: &Relay<Node>, work: impl Future<Output = T>) -> (Result<(), String>, Option<T>) {
    let mut work = std::pin::pin!(work);
    tokio::select! { biased; _ = &mut work => panic!("it did not wait"), _ = sleep(Duration::from_millis(1)) => {} }
    let start = Instant::now();
    let mut stop = std::pin::pin!(relay.stop());
    let (ended, done) = tokio::select! { biased;
        done = &mut work => (stop.await, Some(done)),
        ended = &mut stop => (ended, None),
    };
    assert!(start.elapsed() <= relay.limits.stop_timeout, "{:?}", start.elapsed());
    // An answer that was sent is still on its way to whoever asked.
    let done = if done.is_some() { done } else { timeout(Duration::from_secs(1), work).await.ok() };
    (ended, done)
}

#[tokio::test(start_paused = true)]
async fn a_request_in_hand_gets_its_answer_and_nothing_begins_after_it() {
    let (holder, buyer) = (Signer::new(1), Signer::new(2));
    for new in [false, true] {
        let lab = Lab::new();
        let relay = slow(&lab, |relay| relay.limits.node_timeout).await;
        let terms = relay.config.terms().to_string();
        let (ended, answer) = match new {
            false => stop(&relay, post(&relay, &holder, &["status"])).await,
            true => stop(&relay, post(&relay, &buyer, &["buy", &terms])).await,
        };
        assert_eq!(ended, Ok(()));
        let last: Newest = load(&lab.config.paid.backup_dir.join(NEWEST)).unwrap().unwrap();
        if new {
            // The node is asked nothing more, so the buyer has to ask again after the start. The quote is there.
            assert_eq!(answer.unwrap()["reason"], "payment-unavailable");
            assert!(last.passes[&buyer.public()].pending.is_some());
        } else {
            assert_eq!(answer.unwrap()["status"], "active");
            assert!(last.passes[&holder.public()].active(NOW));
        }
        assert!(relay.update(&buyer.public(), |_, _| Ok(pass(&[HOST]))).await.is_err());
    }
}

/// `request_timeout` is for the request. What the relay does about it goes on, also through a stop.
#[tokio::test(start_paused = true)]
async fn a_request_in_hand_at_the_end_of_its_time_gets_its_answer_in_a_stop() {
    let _clock = StoppedClock::new();
    let (mut lab, slow, holder) = (Lab::new(), Arc::new(Held::default()), Signer::new(1));
    let node = peer(&lab).await;
    at(&mut lab, &node);
    lab.world.resolver = resolver(&[("slow.example", Name::Later(slow.clone(), HOST))]).await;
    lab.config.limits.request_timeout = Duration::from_secs(1);
    lab.relay(Node::default()).update(&holder.public(), |_, _| Ok(pass(&[]))).await.unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let mut served = lab.serve_until(async { stopped.await.unwrap() }).await;
    let meanwhile = async {
        slow.asked(2).await;
        advance(lab.config.limits.request_timeout).await;
        stop.send(()).unwrap();
        slow.permits.add_permits(2);
    };
    let record = holder.control(&["record", "slow.example"]);
    let (answer, ()) = tokio::join!(served.post(&record), meanwhile);
    assert_eq!(answer, (200, json!({"status": "recorded"})));
    assert_eq!(served.task.take().unwrap().await.unwrap(), Ok(()));
}

#[tokio::test(start_paused = true)]
async fn what_is_missing_at_the_deadline_is_a_failure_and_a_client_that_waits_is_none() {
    let holder = Signer::new(1);
    let lab = Lab::new();
    let relay = slow(&lab, |_| Duration::from_secs(3600)).await;
    let (ended, answer) = stop(&relay, post(&relay, &holder, &["status"])).await;
    assert!(answer.is_none() && ended.unwrap_err().contains("every request"));
    drop(relay);

    let relay = lab.relay(Node::default());
    let idle = relay.usage.total.clone().try_acquire_owned().unwrap();
    assert_eq!(stop(&relay, std::future::pending::<()>()).await.0, Ok(()));
    drop((idle, relay));

    // The volume of the copies takes nothing. A buyer in hand is answered all the same.
    let lab = Lab::new();
    let relay = slow(&lab, |relay| relay.limits.node_timeout).await;
    std::fs::create_dir(lab.config.paid.backup_dir.join("newest.json.new")).unwrap();
    let buy = ["buy", &relay.config.terms().to_string()];
    let (ended, answer) = stop(&relay, post(&relay, &Signer::new(2), &buy)).await;
    assert_eq!(answer.unwrap()["reason"], "payment-unavailable");
    assert!(ended.unwrap_err().contains("newest.json"));
}

#[tokio::test(start_paused = true)]
async fn a_command_in_hand_is_carried_out_and_the_next_one_reaches_nobody() {
    let lab = Lab::new();
    let relay = slow(&lab, |_| Duration::ZERO).await;
    relay.invoices.answers(Err(InvoiceError::Missing));
    relay.reconcile_once().await.unwrap();
    *relay.invoices.delay.lock().unwrap() = relay.limits.node_timeout;
    let admin = relay.admin(listener(&lab.config.paid.state_dir).unwrap());
    let command = Admin::Settle { hash: format!("{:064x}", 1), paid_at: Some(NOW) };
    let within = Duration::from_secs(60);
    let commands = async { tokio::join!(admin, send(&lab.config.paid.state_dir, &command, within)).1 };
    let (ended, reply) = stop(&relay, commands).await;
    assert_eq!((ended, reply), (Ok(()), Some(Ok(vec![]))));
}
