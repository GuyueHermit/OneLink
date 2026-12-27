//! Exercise the real OL01 parser and relay over bounded in-memory pipes.
//! The timer cases use Tokio's virtual clock, not wall-clock sleeps.
use super::*;
use crate::transport::PathKind;
use tokio::{
    io::{duplex, split, DuplexStream},
    sync::{mpsc, watch},
    time::sleep,
};

impl State {
    async fn receive(&mut self, socket: &mut Vec<u8>, r: Record, cursor: u64) -> Result<()> {
        let mut inbox = Inbox::default();
        inbox.accept(self, r, cursor)?;
        if let Some(mut pending) = inbox.active {
            while !pending.step(socket).await? {}
            self.applied(pending);
        }
        Ok(())
    }
}

fn carrier(stream: DuplexStream) -> Link {
    let (rx, tx) = split(stream);
    Link {
        reader: Box::new(rx),
        writer: Box::new(tx),
        rtt: None,
        quic_feedback: None,
        kind: PathKind::H2,
        peer: vec![1],
        verify: std::sync::Arc::new(|| Ok(())),
    }
}

fn candidate(epoch: u64, ack: u64) -> Offer {
    Offer {
        id: [1; 32],
        epoch,
        ack,
        link: carrier(duplex(8).0),
    }
}

fn packet(seq: u64, ack: u64, body: Option<&'static [u8]>) -> Vec<u8> {
    let mut frame = Vec::new();
    encode(&mut frame, seq, ack, body.map(Bytes::from_static).as_ref());
    frame
}

#[tokio::test]
async fn every_byte_cut_and_cumulative_ack_replays_only_missing_records() {
    let records = [b"a".as_slice(), b"bc", b"def", b""];
    let mut stream = Vec::new();
    let mut ends = Vec::new();
    for (seq, p) in records.into_iter().enumerate() {
        stream.extend(packet(seq as u64, 0, Some(p)));
        ends.push(stream.len());
    }
    let mut cases = 0;
    for cut in 0..=stream.len() {
        let delivered = ends.iter().filter(|end| **end <= cut).count() as u64;
        // A carrier can accept more whole records than it ultimately
        // delivers. The sender can have seen fewer ACKs than deliveries.
        for issued in delivered..=records.len() as u64 {
            for ack in 0..=delivered {
                let mut tx = Outbox::default();
                for p in records {
                    tx.push(Bytes::from_static(p)).unwrap();
                }
                tx.issued = issued;
                let mut rx = State::default();
                let mut output = Vec::new();
                let mut input = BytesMut::from(&stream[..cut]);
                while let Some(r) = decode(&mut input).unwrap() {
                    rx.receive(&mut output, r, 0).await.unwrap();
                }
                assert_eq!(rx.next, delivered);
                tx.commit(ack).unwrap();
                drop(input); // Discard the old carrier's incomplete suffix.
                tx.commit(rx.next).unwrap(); // The resume confirmation.
                tx.commit(rx.next).unwrap(); // Repeating the ACK is harmless.
                for (i, payload) in tx.queue.iter().enumerate() {
                    let mut raw = Vec::new();
                    encode(&mut raw, tx.base + i as u64, 0, Some(payload));
                    let r = decode(&mut BytesMut::from(&raw[..])).unwrap().unwrap();
                    rx.receive(&mut output, r, 0).await.unwrap();
                }
                assert_eq!(output, b"abcdef");
                assert_eq!(rx.next, 4);
                assert!(rx.remote_fin);
                tx.issued = records.len() as u64;
                tx.commit(rx.next).unwrap();
                assert!(tx.eof && tx.queue.is_empty());
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 623);
}

#[tokio::test]
async fn invalid_transition_cannot_release_data_or_advance_the_receiver() {
    let mut s = State::default();
    s.tx.push(Bytes::from_static(b"out")).unwrap();
    s.tx.issued = 1;
    let mut local = Vec::new();
    // Wrong sequence; ACK for old carrier not yet sent on the new one;
    // out-of-range ACK; exhausted sequence space; record after FIN.
    for (next, fin, seq, ack, cursor) in [
        (0, false, 1, 1, 1),
        (0, false, 0, 1, 0),
        (0, false, 0, 2, 1),
        (u64::MAX, false, u64::MAX, 1, 1),
        (1, true, 1, 1, 1),
    ] {
        s.next = next;
        s.remote_fin = fin;
        for body in [b"in".as_slice(), b""] {
            let mut data = BytesMut::from(&packet(seq, ack, Some(body))[..]);
            let record = decode(&mut data).unwrap().unwrap();
            assert!(s.receive(&mut local, record, cursor).await.is_err());
            assert_eq!(
                (s.next, s.remote_fin, s.tx.base, s.tx.queue.len()),
                (next, fin, 0, 1)
            );
            assert!(local.is_empty());
        }
    }
}

#[tokio::test]
async fn invalid_or_stale_resume_does_not_replace_a_live_carrier() {
    let mut s = State::default();
    for p in [b"a", b"b"] {
        s.tx.push(Bytes::from_static(p)).unwrap();
    }
    s.tx.issued = 2;
    s.commit(1).unwrap();
    let (tx, mut rx) = mpsc::channel(5);
    for (epoch, ack) in [(4, 1), (5, 2), (6, 0), (7, 3), (8, 2)] {
        tx.try_send(candidate(epoch, ack)).unwrap();
    }
    drop(tx);
    let event = Control::Server(&mut rx, 5)
        .changed(PathKind::H2, &s)
        .await
        .unwrap();
    assert!(matches!(
        event,
        Event::Attach(Offer {
            epoch: 8,
            ack: 2,
            ..
        })
    ));
    assert_eq!(s.tx.base, 1); // candidate selection alone is not a commit
}

#[tokio::test(start_paused = true)]
async fn switch_waits_for_the_complete_local_write() {
    let (mut local, mut app) = duplex(1);
    let (stream, mut peer) = duplex(128);
    peer.write_all(&packet(0, 0, Some(b"abc"))).await.unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    let mut state = State::default();
    let worker = relay(
        &mut local,
        carrier(stream),
        &mut state,
        Profile::Balanced,
        Control::Server(&mut rx, 0),
    );
    let consumer = async {
        assert_eq!(app.read_u8().await.unwrap(), b'a');
        tx.try_send(candidate(1, 0)).unwrap();
        tokio::task::yield_now().await;
        let mut rest = [0; 2];
        app.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"bc");
    };
    let (event, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(worker, consumer)
    })
    .await
    .unwrap();
    assert!(matches!(event.unwrap(), Event::Attach(_)));
    assert_eq!((state.next, state.total), (1, 3));
}

#[tokio::test(start_paused = true)]
async fn opposite_output_advances_while_local_write_is_blocked_without_early_ack() {
    let (mut local, mut app) = duplex(1);
    let (stream, mut peer) = duplex(128);
    peer.write_all(&packet(0, 0, Some(b"abc"))).await.unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    let mut state = State::default();
    let worker = relay(
        &mut local,
        carrier(stream),
        &mut state,
        Profile::Balanced,
        Control::Server(&mut rx, 0),
    );
    let consumer = async {
        assert_eq!(app.read_u8().await.unwrap(), b'a');
        // The local target writes back before it drains the rest of "abc".
        app.write_all(b"x").await.unwrap();
        let mut frame = vec![0; HEADER + 1];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, packet(0, 0, Some(b"x")));
        let mut tail = [0; 2];
        app.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"bc");
        let mut ack = vec![0; HEADER];
        peer.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, packet(0, 1, None));
        tx.try_send(candidate(1, 1)).unwrap();
    };
    let (event, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(worker, consumer)
    })
    .await
    .unwrap();
    assert!(matches!(event.unwrap(), Event::Attach(_)));
    assert_eq!((state.next, state.total), (1, 4));
}

#[tokio::test(start_paused = true)]
async fn partial_local_write_timeout_is_terminal_not_recoverable() {
    let (mut local, mut app) = duplex(1);
    let (stream, mut peer) = duplex(128);
    peer.write_all(&packet(0, 0, Some(b"abc"))).await.unwrap();
    let (_tx, mut rx) = mpsc::channel(1);
    let mut state = State::default();
    let result = relay(
        &mut local,
        carrier(stream),
        &mut state,
        Profile::Balanced,
        Control::Server(&mut rx, 0),
    )
    .await;
    assert!(matches!(result, Err(ref e) if e.is::<tokio::time::error::Elapsed>()));
    assert_eq!((state.next, state.total), (0, 0));
    assert_eq!(app.read_u8().await.unwrap(), b'a');
}

#[tokio::test(start_paused = true)]
async fn reverse_activity_cannot_renew_a_blocked_first_write() {
    let (mut local, _app) = duplex(16);
    let (stream, mut peer) = duplex(1);
    let (_tx, mut rx) = watch::channel(None);
    let mut state = State::default();
    state.tx.push(Bytes::from_static(b"pending")).unwrap();
    let start = Instant::now();
    // Leave the sender blocked after its first byte, while the other
    // direction keeps sending well-formed, non-advancing ACKs.
    let event = tokio::select! {
        event = relay(&mut local,carrier(stream),&mut state,Profile::Adaptive,Control::Client(&mut rx)) => event.unwrap(),
        _ = async {
            for _ in 0..10 {
                sleep(Duration::from_secs(1)).await;
                peer.write_all(&packet(0,0,None)).await.unwrap();
            }
        } => panic!("first write outlived its deadline"),
    };
    assert!(matches!(event, Event::Lost));
    assert!((WRITE_TIMEOUT..WRITE_TIMEOUT + Duration::from_millis(50)).contains(&start.elapsed()));
    assert_eq!((state.tx.issued, state.tx.queue.len()), (0, 1));
}

#[tokio::test(start_paused = true)]
async fn peer_can_reply_after_request_fin_on_a_fragmented_carrier() {
    let (mut app, mut local) = duplex(32);
    let (mut target, mut service) = duplex(32);
    let (a, b) = duplex(7);
    let (_client, mut forced) = watch::channel(None);
    let (_server, mut inbox) = mpsc::channel(1);
    let mut left = State::default();
    let mut right = State::default();
    let c = relay(
        &mut local,
        carrier(a),
        &mut left,
        Profile::Adaptive,
        Control::Client(&mut forced),
    );
    let s = relay(
        &mut target,
        carrier(b),
        &mut right,
        Profile::Balanced,
        Control::Server(&mut inbox, 0),
    );
    let exchange = async {
        app.write_all(b"request").await.unwrap();
        app.shutdown().await.unwrap();
        let mut request = Vec::new();
        service.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        service.write_all(b"reply").await.unwrap();
        service.shutdown().await.unwrap();
        let mut response = Vec::new();
        app.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"reply");
    };
    let (ce, se, ()) = timeout(Duration::from_secs(2), async {
        tokio::join!(c, s, exchange)
    })
    .await
    .unwrap();
    assert!(matches!(ce.unwrap(), Event::Complete));
    assert!(matches!(se.unwrap(), Event::Complete));
    assert!(left.complete() && right.complete());
}

#[test]
fn adaptive_window_is_bounded_and_fixed_profiles_stay_fixed() {
    let mut a = Window::new(Profile::Adaptive);
    assert_eq!(a.limit, 16);
    for target in [32, 64, 128, 128] {
        for _ in 0..a.limit {
            a.observe(1, a.limit, Duration::from_millis(2));
        }
        assert_eq!(a.limit, target);
    }
    for target in [64, 32, 16, 8, 8] {
        a.observe(0, a.limit, Duration::from_secs(1));
        let old = a.limit;
        a.observe(1, a.limit, Duration::from_millis(250));
        assert_eq!(a.limit, target);
        assert!(a.limit <= old);
    }
    let mut a = Window::new(Profile::Adaptive);
    for _ in 0..16 {
        a.observe(1, 1, Duration::from_millis(10));
    }
    assert_eq!(a.limit, 8);
    for p in [Profile::Interactive, Profile::Balanced, Profile::Bulk] {
        let mut fixed = Window::new(p);
        fixed.observe(128, 128, Duration::ZERO);
        fixed.observe(1, 128, Duration::from_secs(1));
        assert_eq!(fixed.limit, p.limits().1);
    }
}

// Simulate draining ACKs from a saturated link. No sockets or wall-clock time.
#[tokio::test(start_paused = true)]
async fn native_balanced_expands_only_on_progress_then_backs_off() {
    for kind in [PathKind::Tcp, PathKind::Quic] {
        let mut w = Window::for_link(Profile::Balanced, kind);
        w.rtt = Some(Duration::from_millis(160));
        assert_eq!(w.limit, 64);
        for _ in 0..500 {
            w.observe(0, 64, Duration::ZERO);
            w.observe(1, 1, Duration::from_millis(1));
        }
        assert_eq!(w.limit, 64);
        for _ in 0..6 {
            w.observe(w.limit, w.limit, Duration::from_millis(160));
        }
        assert_eq!(w.limit, 384);
        for _ in 0..4 {
            w.observe(1, w.limit, Duration::from_secs(1));
        }
        assert_eq!(w.limit, 64);
        assert_eq!(Window::for_link(Profile::Balanced, kind).limit, 64);
    }
}

#[tokio::test(start_paused = true)]
async fn slow_full_queue_does_not_induce_unbounded_read_ahead() {
    let mut w = Window::for_link(Profile::Balanced, PathKind::Quic);
    w.rtt = Some(Duration::from_millis(160));
    for _ in 0..256 {
        sleep(Duration::from_millis(4)).await;
        w.observe(1, 64, Duration::from_millis(4));
        assert_eq!(w.limit, 64);
    }
    let mut h2 = Window::for_link(Profile::Balanced, PathKind::H2);
    h2.observe(128, 64, Duration::ZERO);
    assert_eq!(h2.limit, 64);
    for kind in [PathKind::Tcp, PathKind::Quic, PathKind::H2] {
        let mut interactive = Window::for_link(Profile::Interactive, kind);
        interactive.observe(64, 16, Duration::ZERO);
        assert_eq!(interactive.limit, 16);
    }
}

#[test]
fn retained_data_owns_budget_across_carrier_change_and_partial_ack() {
    static POOL: Semaphore = Semaphore::const_new(2);
    let mut a = State::default();
    let mut b = Outbox::default();
    let data = Bytes::from_static(b"chunk");
    for _ in 0..QUEUE_CAP + BLOCK + 1 {
        assert!(a.tx.allow_read(NATIVE_CAP, &POOL));
        a.tx.push(data.clone()).unwrap();
    }
    for _ in 0..QUEUE_CAP {
        assert!(b.allow_read(NATIVE_CAP, &POOL));
        b.push(data.clone()).unwrap();
    }
    assert_eq!(POOL.available_permits(), 0);
    assert!(!b.allow_read(NATIVE_CAP, &POOL));
    a.tx.issued = 130;
    assert!(a.commit(131).is_err());
    assert_eq!(POOL.available_permits(), 0);
    assert!(a.may_attach(&candidate(2, 1), 1));
    a.commit(1).unwrap();
    assert_eq!(POOL.available_permits(), 1);
    assert!(!a.tx.allow_read(64, &POOL));
    assert_eq!(a.tx.queue.len(), QUEUE_CAP + BLOCK);
    assert!(b.allow_read(NATIVE_CAP, &POOL));
    b.push(data).unwrap();
    assert_eq!(POOL.available_permits(), 0);
    a.commit(1).unwrap();
    assert_eq!(POOL.available_permits(), 0);
    a.commit(65).unwrap();
    assert_eq!(POOL.available_permits(), 1);
    drop(b);
    assert_eq!(POOL.available_permits(), 2);
}

#[test]
fn native_hard_cap_and_release_on_cancellation() {
    static POOL: Semaphore = Semaphore::const_new(8);
    let mut out = Outbox::default();
    for _ in 0..384 {
        assert!(out.allow_read(usize::MAX, &POOL));
        out.push(Bytes::from_static(b"x")).unwrap();
    }
    assert!(!out.allow_read(usize::MAX, &POOL));
    assert!(out.push(Bytes::new()).is_err());
    assert_eq!(POOL.available_permits(), 4);
    drop(out);
    assert_eq!(POOL.available_permits(), 8);
}

#[test]
fn short_tcp_stalls_get_a_margin_without_delaying_quic() {
    for kind in [PathKind::Tcp, PathKind::H2, PathKind::Quic] {
        let ms = if kind == PathKind::Quic { 350 } else { 500 };
        for (sample, limit) in [(0, ms), (160, ms), (400, 800), (800, 1500)] {
            assert_eq!(
                response_budget(kind, Some(Duration::from_millis(sample))),
                Duration::from_millis(limit)
            );
        }
    }
}

#[test]
fn recovery_deadlines_have_a_floor_and_ceiling() {
    for (rtt, millis) in [(0, 350), (80, 350), (160, 350), (400, 800), (1200, 1500)] {
        assert_eq!(
            silence_budget(Some(Duration::from_millis(rtt))),
            Duration::from_millis(millis)
        );
    }
    assert_eq!(silence_budget(None), Duration::from_millis(350));
}

#[tokio::test(start_paused = true)]
async fn healthy_long_rtt_does_not_trigger_fallback_but_blackhole_does() {
    let (mut local, mut app) = duplex(64);
    let (stream, mut peer) = duplex(128);
    let mut l = carrier(stream);
    l.rtt = Some(Duration::from_millis(400));
    l.kind = PathKind::Quic;
    let (_tx, mut rx) = watch::channel(None);
    let mut state = State::default();
    app.write_all(b"a").await.unwrap();
    let start = Instant::now();
    let exercise = async {
        let mut r = [0; HEADER + 1];
        peer.read_exact(&mut r).await.unwrap();
        sleep(Duration::from_millis(410)).await;
        peer.write_all(&packet(0, 1, None)).await.unwrap();
        app.write_all(b"b").await.unwrap();
        peer.read_exact(&mut r).await.unwrap();
        std::future::pending::<()>().await;
    };
    let event = tokio::select! {
        e=relay(&mut local,l,&mut state,Profile::Balanced,Control::Client(&mut rx))=>e.unwrap(),
        _=exercise=>unreachable!(),
    };
    assert!(matches!(event, Event::Lost));
    assert_eq!(state.tx.base, 1);
    assert_eq!(state.tx.queue.len(), 1);
    assert!((1200..1250).contains(&start.elapsed().as_millis()));
}

// Reproduce a full reverse queue while a one-byte application pipe waits
// for a reply. The ACK that makes room is BEHIND more DATA and a FIN.
#[tokio::test(start_paused = true)]
async fn ack_behind_blocked_data_allows_reverse_progress() {
    let (mut local, mut app) = duplex(1);
    let (stream, mut peer) = duplex(2048);
    let (tx, mut rx) = mpsc::channel(1);
    let mut state = State::default();
    for _ in 0..16 {
        state.tx.push(Bytes::from_static(b"x")).unwrap();
    }
    let worker = relay(
        &mut local,
        carrier(stream),
        &mut state,
        Profile::Interactive,
        Control::Server(&mut rx, 0),
    );
    let consumer = async {
        for seq in 0..16 {
            let mut f = [0; HEADER + 1];
            peer.read_exact(&mut f).await.unwrap();
            assert_eq!(f.to_vec(), packet(seq, 0, Some(b"x")));
        }
        peer.write_all(&packet(0, 0, Some(b"abc"))).await.unwrap();
        assert_eq!(app.read_u8().await.unwrap(), b'a');
        peer.write_all(&packet(1, 0, Some(b"def"))).await.unwrap();
        peer.write_all(&packet(2, 0, Some(b""))).await.unwrap();
        peer.write_all(&packet(0, 16, None)).await.unwrap();
        app.write_all(b"z").await.unwrap();
        let mut f = [0; HEADER + 1];
        peer.read_exact(&mut f).await.unwrap();
        assert_eq!(f.to_vec(), packet(16, 0, Some(b"z")));
        peer.write_all(&packet(0, 17, None)).await.unwrap();
        let mut tail = Vec::new();
        app.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"bcdef");
        tx.try_send(candidate(1, 17)).unwrap();
    };
    let (event, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(worker, consumer)
    })
    .await
    .expect("ACK was trapped behind local backpressure");
    assert!(matches!(event.unwrap(), Event::Attach(_)));
    assert!(state.remote_fin);
    assert_eq!(state.next, 3);
    assert!(state.tx.queue.is_empty());
}

fn data_record(seq: u64, ack: u64) -> Record {
    Record {
        tag: DATA,
        seq,
        ack,
        data: Bytes::from_static(b"x"),
    }
}

#[test]
fn staged_records_are_bounded_and_never_advance_delivery() {
    let mut s = State::default();
    s.tx.push(Bytes::from_static(b"held")).unwrap();
    s.tx.issued = 1;
    let mut inbox = Inbox::default();
    for i in 0..NATIVE_CAP as u64 {
        inbox.accept(&mut s, data_record(i, 0), 1).unwrap();
    }
    assert_eq!(s.next, 0);
    assert!(inbox
        .accept(&mut s, data_record(NATIVE_CAP as u64, 1), 1)
        .is_err());
    assert_eq!(s.tx.base, 0);
    // A pure ACK is legal even at capacity.
    inbox
        .accept(
            &mut s,
            Record {
                tag: ACK,
                seq: 0,
                ack: 1,
                data: Bytes::new(),
            },
            1,
        )
        .unwrap();
    assert_eq!((s.tx.base, s.next), (1, 0));
    drop(inbox);
    Inbox::default()
        .accept(&mut s, data_record(0, 1), 1)
        .unwrap();
}

#[tokio::test]
async fn staged_fin_cannot_admit_more_data_or_commit_an_invalid_ack() {
    let mut s = State::default();
    s.tx.push(Bytes::from_static(b"held")).unwrap();
    s.tx.issued = 1;
    let mut inbox = Inbox::default();
    inbox.accept(&mut s, data_record(0, 0), 1).unwrap();
    assert!(inbox.accept(&mut s, data_record(0, 1), 1).is_err());
    assert!(inbox.accept(&mut s, data_record(2, 1), 1).is_err());
    inbox
        .accept(
            &mut s,
            Record {
                tag: FIN,
                seq: 1,
                ack: 0,
                data: Bytes::new(),
            },
            1,
        )
        .unwrap();
    assert!(inbox.accept(&mut s, data_record(2, 1), 1).is_err());
    assert_eq!((s.tx.base, s.next), (0, 0));
    let mut local = Vec::new();
    assert!(inbox
        .active
        .as_mut()
        .unwrap()
        .step(&mut local)
        .await
        .unwrap());
    inbox.applied(&mut s);
    assert!(!s.remote_fin);
    assert_eq!(s.next, 1);
    assert!(inbox
        .active
        .as_mut()
        .unwrap()
        .step(&mut local)
        .await
        .unwrap());
    inbox.applied(&mut s);
    assert!(s.remote_fin);
    assert_eq!(s.next, 2);
    assert_eq!(local, b"x");
}

#[tokio::test(start_paused = true)]
async fn coalesced_acks_cannot_exceed_the_native_ceiling() {
    let mut w = Window::for_link(Profile::Adaptive, PathKind::Quic);
    w.rtt = Some(Duration::from_millis(160));
    for _ in 0..12 {
        w.observe(w.limit, w.limit, Duration::ZERO);
        assert!(w.limit <= NATIVE_CAP);
    }
    assert_eq!(w.limit, NATIVE_CAP);
    let mut rate = DeliveryRate::default();
    let mut t = Instant::now();
    for _ in 0..15 {
        rate.sample(t, 1, Duration::from_millis(160));
        t += Duration::from_millis(2);
    }
    assert_eq!(rate.best, 0);
    rate.sample(t, 1, Duration::from_millis(160));
    assert_eq!(rate.best, 89);
}

// A target has consumed 'a' but cannot drain 'bc' until the reverse
// direction can make progress on the replacement carrier.
#[tokio::test(start_paused = true)]
async fn handover_can_unblock_partial_write_without_duplicate_prefix() {
    let (mut local, mut app) = duplex(1);
    let (stream, mut peer) = duplex(128);
    let (tx, mut rx) = mpsc::channel(1);
    let mut state = State::default();
    peer.write_all(&packet(0, 0, Some(b"abc"))).await.unwrap();
    let worker = relay(
        &mut local,
        carrier(stream),
        &mut state,
        Profile::Adaptive,
        Control::Server(&mut rx, 0),
    );
    let target = async {
        assert_eq!(app.read_u8().await.unwrap(), b'a');
        tx.try_send(candidate(1, 0)).unwrap();
        // Keep the target full until the new carrier is established.
        app.write_all(b"x").await.unwrap();
    };
    let (evt, ()) = timeout(Duration::from_millis(250), async {
        tokio::join!(worker, target)
    })
    .await
    .expect("recovery blocked on target before new link");
    assert!(matches!(evt.unwrap(), Event::Attach(_)));
    assert_eq!(state.next, 0);
    let (replacement, mut other) = duplex(256);
    let worker = relay(
        &mut local,
        carrier(replacement),
        &mut state,
        Profile::Balanced,
        Control::Server(&mut rx, 1),
    );
    let replay = async {
        let mut buf = [0; HEADER + 1];
        other.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf.to_vec(), packet(0, 0, Some(b"x")));
        other.write_all(&packet(0, 1, None)).await.unwrap();
        other.write_all(&packet(0, 1, Some(b"abc"))).await.unwrap();
        let mut rest = [0; 2];
        app.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"bc");
        let mut ack = [0; HEADER];
        other.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack.to_vec(), packet(0, 1, None));
        tx.try_send(candidate(2, 1)).unwrap();
    };
    let (evt, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(worker, replay)
    })
    .await
    .unwrap();
    assert!(matches!(evt.unwrap(), Event::Attach(_)));
    assert_eq!((state.next, state.total, state.tx.base), (1, 4, 1));
}

fn partially_written() -> State {
    let mut state = State::default();
    state.tx.push(Bytes::from_static(b"old")).unwrap();
    state.tx.issued = 1;
    let mut d = Delivery::new(Record {
        tag: DATA,
        seq: 0,
        ack: 0,
        data: Bytes::from_static(b"abc"),
    });
    d.offset = 2;
    state.partial = Some(d);
    state
}

#[tokio::test(start_paused = true)]
async fn incomplete_replay_requires_identical_record_before_piggyback_ack() {
    let mut s = partially_written();
    let mut out = Vec::new();
    for body in [b"".as_slice(), b"ab", b"axc", b"abd", b"abc!"] {
        let r = decode(&mut BytesMut::from(&packet(0, 1, Some(body))[..]))
            .unwrap()
            .unwrap();
        assert!(s.receive(&mut out, r, 1).await.is_err());
        assert_eq!(
            (s.next, s.tx.base, s.partial.as_ref().unwrap().offset),
            (0, 0, 2)
        );
        assert!(out.is_empty());
    }
    let valid = decode(&mut BytesMut::from(&packet(0, 1, Some(b"abc"))[..]))
        .unwrap()
        .unwrap();
    s.receive(&mut out, valid, 1).await.unwrap();
    assert_eq!(out, b"c");
    assert_eq!((s.next, s.tx.base), (1, 1));
    assert!(s.partial.is_none());
}

#[tokio::test(start_paused = true)]
async fn repeated_carrier_loss_never_extends_partial_delivery_deadline() {
    let mut s = partially_written();
    let (mut local, _app) = duplex(1);
    let (_tx, mut rx) = mpsc::channel(1);
    let deadline = s.partial.as_ref().unwrap().deadline;
    for epoch in 1..4 {
        let (stream, peer) = duplex(128);
        drop(peer);
        let e = relay(
            &mut local,
            carrier(stream),
            &mut s,
            Profile::Balanced,
            Control::Server(&mut rx, epoch),
        )
        .await
        .unwrap();
        assert!(matches!(e, Event::Lost));
        assert_eq!(s.partial.as_ref().unwrap().deadline, deadline);
        sleep(Duration::from_secs(1)).await;
    }
    let (stream, _peer) = duplex(128);
    let e = relay(
        &mut local,
        carrier(stream),
        &mut s,
        Profile::Balanced,
        Control::Server(&mut rx, 4),
    )
    .await;
    assert!(e.is_err());
    assert!(Instant::now() >= deadline && Instant::now() < deadline + Duration::from_millis(10));
    assert_eq!((s.next, s.total), (0, 0));
}

// The new TCP path must acknowledge reverse data while old records still
// occupy a previously large queue. Its cold congestion window may need more
// than one ordinary silence interval before any application ACK comes back.
#[tokio::test(start_paused = true)]
async fn fresh_tcp_replay_limits_flight_and_allows_cold_start() {
    let (mut local, mut app) = duplex(64);
    let (stream, mut peer) = duplex(8192);
    let mut link = carrier(stream);
    link.kind = PathKind::Tcp;
    link.rtt = Some(Duration::from_millis(80));
    let (tx, mut rx) = watch::channel(None);
    let mut state = State::default();
    for _ in 0..128 {
        state.tx.push(Bytes::from_static(b"x")).unwrap();
    }
    state.tx.issued = 128;
    let worker = relay(
        &mut local,
        link,
        &mut state,
        Profile::Adaptive,
        Control::Client(&mut rx),
    );
    let test = async {
        for i in 0..16 {
            let mut b = [0; HEADER + 1];
            peer.read_exact(&mut b).await.unwrap();
            assert_eq!(b.to_vec(), packet(i, 0, Some(b"x")));
        }
        sleep(Duration::from_millis(600)).await;
        peer.write_all(&packet(0, 0, Some(b"y"))).await.unwrap();
        assert_eq!(app.read_u8().await.unwrap(), b'y');
        let mut ack = [0; HEADER];
        peer.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack.to_vec(), packet(0, 1, None));
        peer.write_all(&packet(0, 16, None)).await.unwrap();
        let mut b = [0; HEADER + 1];
        peer.read_exact(&mut b).await.unwrap();
        assert_eq!(b.to_vec(), packet(16, 1, Some(b"x")));
        tx.send(Some(PathKind::Quic)).unwrap();
    };
    let (evt, ()) = timeout(Duration::from_secs(1), async { tokio::join!(worker, test) })
        .await
        .unwrap();
    assert!(matches!(evt.unwrap(), Event::Switch));
    assert_eq!((state.next, state.tx.base), (1, 16));
}

#[tokio::test(start_paused = true)]
async fn receive_only_bulk_detects_missing_heartbeat_without_an_uplink_request() {
    let (mut local, _app) = duplex(256 * 1024);
    let (stream, mut peer) = duplex(256 * 1024);
    let mut link = carrier(stream);
    link.kind = PathKind::Quic;
    link.rtt = Some(Duration::from_millis(80));
    let (_tx, mut rx) = watch::channel(None);
    let mut state = State::default();
    for seq in 0..8 {
        peer.write_all(&packet(seq, 0, Some(&[1; MAX])))
            .await
            .unwrap();
    }
    let start = Instant::now();
    let evt = relay(
        &mut local,
        link,
        &mut state,
        Profile::Balanced,
        Control::Client(&mut rx),
    )
    .await
    .unwrap();
    assert!(matches!(evt, Event::Lost));
    assert_eq!(state.next, 8);
    assert!((2350..3000).contains(&start.elapsed().as_millis()));
}

#[tokio::test(start_paused = true)]
async fn timely_heartbeat_restores_normal_quiet_budget_after_download() {
    let (mut local, _app) = duplex(256 * 1024);
    let (stream, mut peer) = duplex(256 * 1024);
    let mut link = carrier(stream);
    link.kind = PathKind::Quic;
    link.rtt = Some(Duration::from_millis(80));
    let (_tx, mut rx) = watch::channel(None);
    let mut state = State::default();
    for seq in 0..8 {
        peer.write_all(&packet(seq, 0, Some(&[2; MAX])))
            .await
            .unwrap();
    }
    let start = Instant::now();
    let evt = tokio::select! {
        e=relay(&mut local,link,&mut state,Profile::Balanced,Control::Client(&mut rx))=>e.unwrap(),
        _=async{
            sleep(Duration::from_millis(2150)).await;
            peer.write_all(&packet(0,0,None)).await.unwrap();
            std::future::pending::<()>().await;
        }=>unreachable!(),
    };
    assert!(matches!(evt, Event::Lost));
    assert!((9150..9200).contains(&start.elapsed().as_millis()));
}
