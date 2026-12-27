//! Application-level session framing, always inside authenticated TLS.
//! Sequence numbers count records, including FIN. ACK is the next expected
//! record. No transport library buffers are part of persistent session state.
use crate::transport::Link;
use anyhow::{ensure, Context, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::{collections::VecDeque, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::{timeout, Instant};
mod feedback;

const MAX: usize = 16384;
// Every session has a guaranteed base. A busy stream can borrow up to
// four extra MiB, without one slow peer consuming the whole process budget.
// This bounds replay payload, not the memory used by QUIC, TLS or the OS.
const QUEUE_CAP: usize = 128;
const BLOCK: usize = 64;
const NATIVE_CAP: usize = QUEUE_CAP + 4 * BLOCK;
static EXTRA: Semaphore = Semaphore::const_new(32);
// In browser mode each connection is guaranteed 8 records. Both directions
// have an independent shared pool of 256 x 8 x 16 KiB. At 256 sessions the
// maximum retained payload is 64 MiB each way, excluding transport overhead.
const WEB_BASE: usize = 8;
const WEB_BLOCKS: usize = 256;
// Both OL01 native carriers send an ACK after two quiet seconds. Use the
// same interval for the sender and the download-only liveness deadline.
const NATIVE_HEARTBEAT: Duration = Duration::from_secs(2);
const DOWNSTREAM_BURST: usize = 128 * 1024;
static WEB_TX: Semaphore = Semaphore::const_new(WEB_BLOCKS);
static WEB_RX: Semaphore = Semaphore::const_new(WEB_BLOCKS);
fn web_blocks(n: usize) -> usize {
    n.saturating_sub(WEB_BASE).div_ceil(WEB_BASE)
}
const WRITE_TIMEOUT: Duration = Duration::from_secs(7);
const HEADER: usize = 19;
const DATA: u8 = 1;
const FIN: u8 = 2;
const ACK: u8 = 3;
const MAGIC: &[u8; 4] = b"OL01";
pub type Id = [u8; 32];
pub struct Offer {
    pub id: Id,
    pub epoch: u64,
    pub ack: u64,
    pub link: Link,
}
impl Offer {
    pub async fn accept(mut link: Link) -> Result<Self> {
        let mut hdr = [0; 4];
        link.reader.read_exact(&mut hdr).await?;
        ensure!(&hdr == MAGIC, "wrong version");
        let mut id = [0; 32];
        link.reader.read_exact(&mut id).await?;
        let epoch = link.reader.read_u64().await?;
        let ack = link.reader.read_u64().await?;
        Ok(Self {
            id,
            epoch,
            ack,
            link,
        })
    }
    pub async fn confirm(&mut self, ack: u64) -> Result<()> {
        let mut v = Vec::with_capacity(12);
        v.extend_from_slice(MAGIC);
        v.put_u64(ack);
        self.link.writer.write_all(&v).await?;
        self.link.writer.flush().await?;
        Ok(())
    }
}
pub async fn hello(link: &mut Link, id: &Id, epoch: u64, ack: u64) -> Result<u64> {
    let mut v = Vec::with_capacity(52);
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(id);
    v.put_u64(epoch);
    v.put_u64(ack);
    link.writer.write_all(&v).await?;
    link.writer.flush().await?;
    let mut hdr = [0; 4];
    link.reader.read_exact(&mut hdr).await?;
    ensure!(&hdr == MAGIC, "access denied or version mismatch");
    Ok(link.reader.read_u64().await?)
}

#[derive(Default)]
struct Outbox {
    browser: bool,
    base: u64,
    issued: u64,
    queue: VecDeque<Bytes>,
    // The permits belong to retained data, not a disposable transport.
    extra: Vec<SemaphorePermit<'static>>,
    eof: bool,
}
impl Outbox {
    fn capacity(&self) -> usize {
        if self.browser {
            WEB_BASE * (1 + self.extra.len())
        } else {
            QUEUE_CAP + self.extra.len() * BLOCK
        }
    }
    fn allow_read(&mut self, limit: usize, pool: &'static Semaphore) -> bool {
        if self.eof || self.queue.len() >= limit.min(NATIVE_CAP) {
            return false;
        }
        if self.queue.len() >= self.capacity() {
            // Never wait for memory on the task which must process ACKs.
            let pool = if self.browser { &WEB_TX } else { pool };
            let Ok(permit) = pool.try_acquire() else {
                return false;
            };
            self.extra.push(permit);
        }
        true
    }
    fn can_commit(&self, ack: u64) -> bool {
        (self.base..=self.issued).contains(&ack)
    }
    fn commit(&mut self, ack: u64) -> Result<()> {
        ensure!(self.can_commit(ack), "invalid ACK");
        self.queue.drain(..(ack - self.base) as usize);
        self.base = ack;
        let needed = if self.browser {
            web_blocks(self.queue.len())
        } else {
            self.queue.len().saturating_sub(QUEUE_CAP).div_ceil(BLOCK)
        };
        self.extra.truncate(needed);
        Ok(())
    }
    fn push(&mut self, data: Bytes) -> Result<()> {
        ensure!(
            !self.eof && data.len() <= MAX && self.queue.len() < self.capacity(),
            "invalid local record"
        );
        self.base
            .checked_add(self.queue.len() as u64 + 1)
            .context("sequence exhausted")?;
        self.eof = data.is_empty();
        self.queue.push_back(data);
        Ok(())
    }
}
struct Record {
    tag: u8,
    seq: u64,
    ack: u64,
    data: Bytes,
}
fn decode(b: &mut BytesMut) -> Result<Option<Record>> {
    if b.len() < HEADER {
        return Ok(None);
    }
    let mut h = &b[..HEADER];
    let tag = h.get_u8();
    let seq = h.get_u64();
    let ack = h.get_u64();
    let len = h.get_u16() as usize;
    ensure!(
        match tag {
            DATA => (1..=MAX).contains(&len),
            FIN => len == 0,
            ACK => len == 0 && seq == 0,
            _ => false,
        },
        "invalid record"
    );
    if b.len() < HEADER + len {
        return Ok(None);
    }
    b.advance(HEADER);
    Ok(Some(Record {
        tag,
        seq,
        ack,
        data: b.split_to(len).freeze(),
    }))
}
fn encode(out: &mut Vec<u8>, seq: u64, ack: u64, payload: Option<&Bytes>) {
    let tag = match payload {
        None => ACK,
        Some(p) if p.is_empty() => FIN,
        _ => DATA,
    };
    out.clear();
    out.put_u8(tag);
    out.put_u64(if tag == ACK { 0 } else { seq });
    out.put_u64(ack);
    out.put_u16(payload.map_or(0, |p| p.len()) as u16);
    if let Some(p) = payload {
        out.extend_from_slice(p);
    }
}

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub enum Profile {
    Interactive,
    #[default]
    Balanced,
    /// Personal endpoints only. Lab commands retain their previous limits.
    #[value(skip)]
    Browser,
    Bulk,
    /// Adjust local read-ahead based on queue pressure and ACK progress.
    Adaptive,
}
impl Profile {
    fn limits(self) -> (usize, usize) {
        match self {
            Self::Interactive => (4096, 16),
            Self::Balanced | Self::Browser => (MAX, 64),
            Self::Bulk => (MAX, QUEUE_CAP),
            Self::Adaptive => (MAX, 16),
        }
    }
}

// Measure progress over at least sixteen records instead of using the
// spacing of individual ACKs. A short ACK train is evidence to try a larger
// window, never permission to bypass the process budget.
#[derive(Default)]
struct DeliveryRate {
    start: Option<Instant>,
    records: usize,
    best: usize,
}
impl DeliveryRate {
    fn sample(&mut self, now: Instant, count: usize, rtt: Duration) {
        let elapsed = now - *self.start.get_or_insert(now);
        self.records += count;
        if self.records >= 16 {
            // Estimate one RTT of delivered records, with 5% headroom. Do
            // the cap before converting to usize on all architectures.
            let flight =
                self.records as u128 * rtt.as_micros() * 105 / (elapsed.as_micros().max(1) * 100);
            self.best = self.best.max(flight.min(NATIVE_CAP as u128) as usize);
            self.records = 0;
            self.start = Some(now);
        }
    }
}

// Read-ahead only. Never discard unconfirmed records or change transport
// congestion control. Each new carrier starts with a fresh measurement.
struct Window {
    adaptive: bool,
    floor: usize,
    ceiling: usize,
    rate: DeliveryRate,
    block_start: Option<Instant>,
    rtt: Option<Duration>,
    trace: bool,
    limit: usize,
    acked: usize,
    peak: usize,
    min_limit: usize,
    max_limit: usize,
}
impl Window {
    fn new(profile: Profile) -> Self {
        let limit = profile.limits().1;
        Self {
            adaptive: matches!(profile, Profile::Adaptive),
            floor: 8,
            ceiling: QUEUE_CAP,
            rate: DeliveryRate::default(),
            block_start: None,
            rtt: None,
            trace: std::env::var_os("ONELINK_WINDOW_STATS").is_some_and(|v| v == "1"),
            limit,
            acked: 0,
            peak: 0,
            min_limit: limit,
            max_limit: limit,
        }
    }
    fn for_link(profile: Profile, kind: crate::transport::PathKind) -> Self {
        let mut w = Self::new(profile);
        if kind != crate::transport::PathKind::H2 {
            match profile {
                Profile::Interactive => {}
                Profile::Bulk => w.limit = NATIVE_CAP,
                Profile::Balanced | Profile::Browser => {
                    w.floor = w.limit;
                    w.ceiling = NATIVE_CAP;
                }
                Profile::Adaptive => w.ceiling = NATIVE_CAP,
            }
        }
        w
    }
    fn tracks_ack(&self) -> bool {
        self.adaptive || self.ceiling > QUEUE_CAP
    }
    fn observe(&mut self, count: usize, queued_before: usize, gap: Duration) {
        if !self.tracks_ack() || count == 0 {
            return;
        }
        // Only expand for a full queue with sustained ACK turnover. A slow
        // destination should not cause more data to pile up at the proxy.
        let now = Instant::now();
        let elapsed = now - *self.block_start.get_or_insert(now);
        self.acked += count;
        self.peak = self.peak.max(queued_before);
        let native = self.ceiling > QUEUE_CAP;
        // Use the handshake sample when available. On a TCP server, use the
        // time to the first advancing application ACK on this carrier.
        let base = *self.rtt.get_or_insert(gap);
        let base = base.clamp(Duration::from_millis(4), Duration::from_secs(1));
        if native {
            self.rate.sample(now, count, base);
        }
        let margin = Duration::from_millis(4);
        let stalled = if native {
            gap >= (base * 2 + margin).max(Duration::from_millis(250))
        } else {
            gap >= Duration::from_millis(250)
        };
        // Accelerate on a strong half-window, but require a complete
        // observation before reducing the limit for slow turnover.
        let early = native
            && self.acked >= self.limit / 2
            && self.acked < self.limit
            && self.limit < self.ceiling
            && self.peak >= self.limit
            && elapsed <= base / 2 + margin;
        let slow = native && elapsed > base + base / 2 + margin;
        let fast = !native || elapsed <= base + base / 6 + margin;
        if !stalled && !early && self.acked < self.limit {
            return;
        }
        if self.trace && native {
            eprintln!(
                "window rate={} limit={} peak={} acked={} base_us={} elapsed_us={} gap_us={}",
                self.rate.best,
                self.limit,
                self.peak,
                self.acked,
                base.as_micros(),
                elapsed.as_micros(),
                gap.as_micros()
            );
        }
        if stalled || self.peak <= self.limit / 4 {
            self.limit = (self.limit / 2).max(self.floor);
        } else if slow {
            self.limit = (self.limit * 3 / 4).max(self.floor);
        } else if self.peak >= self.limit && fast {
            let cap = if native {
                self.rate.best.max(self.limit).max(BLOCK)
            } else {
                self.ceiling
            };
            self.limit = (self.limit * 2).min(self.ceiling).min(cap);
        }
        self.rate.best = 0;
        self.block_start = Some(now);
        self.acked = 0;
        self.peak = 0;
        self.min_limit = self.min_limit.min(self.limit);
        self.max_limit = self.max_limit.max(self.limit);
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        if self.adaptive {
            eprintln!(
                "adaptive records min={} max={} final={}",
                self.min_limit, self.max_limit, self.limit
            );
        }
    }
}
// Only the count of bytes committed to the local application is observable.
pub(crate) type Observer = Box<dyn FnMut(usize) + Send + Sync>;

#[derive(Default)]
pub struct State {
    pub(crate) delivered: Option<Observer>,
    tx: Outbox,
    // Local application bytes already written survive a carrier change.
    // This is never an ACK. The sender must replay this record exactly.
    partial: Option<Delivery>,
    pub next: u64,
    remote_fin: bool,
    pub total: u64,
}

impl State {
    pub fn checkpoint(&self) -> (u64, u64) {
        (self.next, self.tx.base)
    }
}

// One inbound record can be partially applied to the local socket. Hold
// its cursor across select! iterations while the opposite direction runs.
// Only the same session and same application socket may finish a partial write.
struct Delivery {
    record: Record,
    offset: usize,
    deadline: Instant,
}
impl Delivery {
    fn new(record: Record) -> Self {
        Self {
            record,
            offset: 0,
            deadline: Instant::now() + Duration::from_secs(5),
        }
    }
    async fn step(&mut self, socket: &mut (impl AsyncWrite + Unpin)) -> Result<bool> {
        if self.record.tag == FIN {
            tokio::time::timeout_at(self.deadline, socket.shutdown()).await??;
            return Ok(true);
        }
        let rest = &self.record.data[self.offset..];
        let n = tokio::time::timeout_at(self.deadline, socket.write(rest)).await??;
        ensure!(n > 0, "local write made no progress");
        self.offset += n;
        Ok(self.offset == self.record.data.len())
    }
}
impl State {
    pub fn commit(&mut self, ack: u64) -> Result<()> {
        self.tx.commit(ack)
    }
    pub fn complete(&self) -> bool {
        self.remote_fin && self.tx.eof && self.tx.queue.is_empty()
    }
    pub fn may_attach(&self, offer: &Offer, epoch: u64) -> bool {
        offer.epoch > epoch && self.tx.can_commit(offer.ack)
    }
    fn applied(&mut self, done: Delivery) {
        debug_assert_eq!(done.record.seq, self.next);
        debug_assert_eq!(done.offset, done.record.data.len());
        self.remote_fin = done.record.tag == FIN;
        if let Some(report) = self.delivered.as_mut() {
            report(done.offset);
        }
        self.total = self.total.saturating_add(done.offset as u64);
        self.next += 1;
    }
}

// The peer can piggyback the ACK we need on a record *behind* a blocked
// local write. Parse up to its entire possible outstanding window. Only
// the ACK for our opposite direction is acted upon early. On handover the
// peer will retransmit everything not included in State::next.
#[derive(Default)]
struct Inbox {
    borrowed: Vec<SemaphorePermit<'static>>,
    active: Option<Delivery>,
    later: VecDeque<Record>,
}
impl Inbox {
    fn accept(&mut self, state: &mut State, r: Record, cursor: u64) -> Result<()> {
        ensure!(
            r.ack <= cursor && state.tx.can_commit(r.ack),
            "invalid carrier ACK"
        );
        if r.tag != ACK {
            let pending = self.later.len() + usize::from(self.active.is_some());
            ensure!(pending < NATIVE_CAP, "excessive pending records");
            if state.tx.browser && web_blocks(pending + 1) > self.borrowed.len() {
                // Never wait for a permit on the task consuming ACKs. A
                // compliant personal sender has the same transmit budget.
                let permit = WEB_RX.try_acquire().context("receive budget exhausted")?;
                self.borrowed.push(permit);
            }
            let tail = self
                .later
                .back()
                .or_else(|| self.active.as_ref().map(|d| &d.record));
            let expected = state
                .next
                .checked_add(pending as u64)
                .context("sequence overflow")?;
            ensure!(expected < u64::MAX, "sequence overflow");
            ensure!(
                !state.remote_fin && tail.is_none_or(|r| r.tag != FIN) && r.seq == expected,
                "unexpected record sequence"
            );
        }
        if let Some(saved) = state.partial.as_ref().filter(|_| r.tag != ACK) {
            ensure!(
                r.tag == DATA
                    && saved.record.seq == r.seq
                    && saved.record.data == r.data
                    && Instant::now() < saved.deadline,
                "replayed record changed or expired"
            );
        }
        state.tx.commit(r.ack)?;
        if r.tag != ACK {
            if self.active.is_none() {
                // ACK may legitimately change, but the record cannot. Reuse
                // the original deadline and cursor; only the suffix is due.
                self.active = Some(state.partial.take().unwrap_or_else(|| Delivery::new(r)));
            } else {
                self.later.push_back(r);
            }
        }
        Ok(())
    }
    fn applied(&mut self, state: &mut State) {
        state.applied(self.active.take().unwrap());
        self.active = self.later.pop_front().map(Delivery::new);
        if state.tx.browser {
            self.borrowed.truncate(web_blocks(
                self.later.len() + usize::from(self.active.is_some()),
            ));
        }
    }
    async fn handover(
        mut self,
        state: &mut State,
        socket: &mut (impl AsyncWrite + Unpin),
        event: Event,
    ) -> Result<Event> {
        if let Some(mut delivery) = self.active.take() {
            if delivery.record.tag == FIN {
                // Do not cancel a local half-close. Its own deadline still applies.
                delivery.step(socket).await?;
                state.applied(delivery);
            } else if delivery.offset > 0 {
                // Let a healthy target finish before the handshake. If the
                // target itself needs the broken reverse path, waiting the
                // full time here would deadlock the replacement handshake.
                let finish = async {
                    while !delivery.step(socket).await? {}
                    Ok::<_, anyhow::Error>(())
                };
                match timeout(Duration::from_millis(25), finish).await {
                    Ok(result) => {
                        result?;
                        state.applied(delivery);
                    }
                    Err(_) => {
                        ensure!(Instant::now() < delivery.deadline, "local write expired");
                        state.partial = Some(delivery);
                    }
                }
            }
        }
        Ok(event)
    }
}

/// A switch discards unread/staged input and the serialization cursor.
/// The persistent unacknowledged transmit queue survives it.
pub enum Event {
    Complete,
    Lost,
    Switch,
    Attach(Offer),
}
pub enum Control<'a> {
    Client(&'a mut tokio::sync::watch::Receiver<Option<crate::transport::PathKind>>),
    Server(&'a mut tokio::sync::mpsc::Receiver<Offer>, u64),
}
impl Control<'_> {
    async fn changed(&mut self, kind: crate::transport::PathKind, state: &State) -> Result<Event> {
        match self {
            Self::Client(rx) => loop {
                rx.changed().await?;
                if rx.borrow_and_update().is_some_and(|want| want != kind) {
                    return Ok(Event::Switch);
                }
            },
            Self::Server(rx, epoch) => loop {
                let offer = rx.recv().await.context("session ended")?;
                if state.may_attach(&offer, *epoch) {
                    return Ok(Event::Attach(offer));
                }
            },
        }
    }
}
// tokio-rustls may accept all plaintext while ciphertext is still pending
// in its own buffer. Poll flush even if neither peer sends anything else.
async fn pump(
    writer: &mut (dyn AsyncWrite + Unpin + Send),
    buf: &[u8],
) -> std::io::Result<Option<usize>> {
    if buf.is_empty() {
        writer.flush().await?;
        Ok(None)
    } else {
        writer.write(buf).await.map(Some)
    }
}
fn silence_budget(rtt: Option<Duration>) -> Duration {
    // The old 350 ms floor is already shorter than a healthy round trip
    // on some links. Keep the separate two-second no-progress watchdog.
    rtt.unwrap_or_default()
        .saturating_mul(2)
        .clamp(Duration::from_millis(350), Duration::from_millis(1500))
}

// TCP-based transports can pause behind a missing segment. Let a brief
// downstream stall clear without opening a second TCP connection. Keep
// QUIC failover, the upper bound and the separate ACK deadline unchanged.
fn response_budget(kind: crate::transport::PathKind, rtt: Option<Duration>) -> Duration {
    use crate::transport::PathKind;
    let base = silence_budget(rtt);
    match kind {
        PathKind::Quic => base,
        PathKind::Tcp | PathKind::H2 => base.max(Duration::from_millis(500)),
    }
}

pub async fn relay(
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
    link: Link,
    state: &mut State,
    profile: Profile,
    control: Control<'_>,
) -> Result<Event> {
    (link.verify)()?;
    let check = link.verify.clone();
    tokio::select! {
        biased;
        err=crate::transport::expired(check)=>Err(err),
        event=relay_active(socket,link,state,profile,control)=>event,
    }
}

async fn relay_active(
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
    mut link: Link,
    state: &mut State,
    profile: Profile,
    mut control: Control<'_>,
) -> Result<Event> {
    state.tx.browser = matches!(profile, Profile::Browser);
    let (chunk, _) = profile.limits();
    // Keep an application header and payload inside one H2 DATA frame.
    let chunk = if link.kind == crate::transport::PathKind::H2 {
        chunk.min(MAX - HEADER)
    } else {
        chunk
    };
    let (mut local_rx, mut local_tx) = tokio::io::split(socket);
    let mut inbox = Inbox::default();
    let mut lost = false;
    let mut window = Window::for_link(profile, link.kind);
    window.rtt = link.rtt;
    let silence = response_budget(link.kind, link.rtt);
    let mut local = vec![0; chunk];
    let mut input = BytesMut::with_capacity(2 * (MAX + HEADER));
    let mut out = Vec::with_capacity(MAX + HEADER);
    let mut pos = 0;
    let mut flushing = false;
    let mut write_started = None;
    let mut cursor = state.tx.base;
    let mut carrying = false;
    let mut last_ack = state.next;
    let mut last_seen = Instant::now();
    let mut last_sent = last_seen;
    let mut last_advance = last_seen;
    let mut last_base = state.tx.base;
    let mut outstanding = false;
    // Only initiate fast recovery on the client when sending buffered data.
    // An idle stream can tolerate a longer pause. Count a stalled ACK even
    // when reverse traffic still flows during a one-way outage.
    let client = matches!(&control, Control::Client(_));
    let https = link.kind == crate::transport::PathKind::H2;
    let mut ping = false;
    // A previous path may have hundreds of outstanding records. A new
    // TCP connection has a cold congestion window. Never put that entire
    // replay ahead of the ACKs that let the opposite direction drain.
    let tcp_replay_end = if link.kind == crate::transport::PathKind::Tcp {
        state.tx.issued
    } else {
        0
    };
    let mut down_bytes = 0usize;
    let mut feedback = feedback::Feedback::default();
    loop {
        if lost {
            return inbox.handover(state, &mut local_tx, Event::Lost).await;
        }
        if let Some(d) = &state.partial {
            ensure!(
                Instant::now() < d.deadline,
                "partial write expired before replay"
            );
        }
        if let Some(r) = decode(&mut input)? {
            let before = state.tx.base;
            let queued = state.tx.queue.len();
            let gap = if window.tracks_ack() {
                last_advance.elapsed()
            } else {
                Duration::ZERO
            };
            if client && !https {
                feedback.progress();
                // Once a response is flowing there may be no request left to
                // ACK. A TCP socket can stay established through a black hole.
                // An empty heartbeat disarms the short deadline during idle.
                // Do not count HTTP/2, which multiplexes its own PING checks.
                if r.tag == DATA {
                    down_bytes = down_bytes
                        .saturating_add(r.data.len())
                        .min(DOWNSTREAM_BURST);
                } else if r.tag == FIN || last_seen.elapsed() >= NATIVE_HEARTBEAT / 2 {
                    down_bytes = 0;
                }
            }
            inbox.accept(state, r, cursor)?;
            window.observe((state.tx.base - before) as usize, queued, gap);
            last_seen = Instant::now();
        }
        if pos == out.len() && !flushing {
            let flight = (cursor - state.tx.base) as usize;
            let data = if cursor < tcp_replay_end && flight >= window.limit {
                None
            } else {
                state.tx.queue.get(flight)
            };
            if data.is_some() || last_ack != state.next || ping {
                carrying = data.is_some();
                last_ack = state.next;
                encode(&mut out, cursor, last_ack, data);
                pos = 0;
                ping = false;
            } else if state.complete() {
                let _ = timeout(Duration::from_millis(250), link.writer.shutdown()).await;
                // QUIC finish only schedules the last ACK. Keep the endpoint alive
                // until its peer has had a chance to process it.
                let _ = timeout(Duration::from_millis(250), link.reader.read_u8()).await;
                return Ok(Event::Complete);
            }
        }
        let complete_pending = input.len() >= HEADER
            && input.len() >= HEADER + u16::from_be_bytes([input[17], input[18]]) as usize;
        // Wake on the earliest actual deadline. A quiet session no longer
        // emits two heartbeats every 100 ms or wakes at the active rate.
        let pending = cursor > state.tx.base;
        if !outstanding || last_base != state.tx.base {
            last_advance = Instant::now();
        }
        last_base = state.tx.base;
        outstanding = pending;
        // Personal H2 monitors the shared connection with PING. Do not
        // expire healthy quiet streams, or emit per-stream keepalives.
        // Lab H2 retains its bounded 120 s idle lifetime.
        let writing = flushing || pos < out.len();
        let idle = https && !pending && !writing && state.tx.queue.is_empty();
        let managed_idle = idle && matches!(profile, Profile::Browser) && state.partial.is_none();
        let mut stall = if idle {
            last_seen.max(last_sent) + Duration::from_secs(120)
        } else if https {
            last_seen.max(last_advance) + Duration::from_secs(7)
        } else {
            last_seen + Duration::from_secs(7)
        };
        let mut check_at = None;
        if client && pending {
            let replay = state.tx.base < tcp_replay_end;
            let quiet = if replay {
                silence.max(Duration::from_millis(1250))
            } else {
                silence
            };
            let no_progress = Duration::from_secs(if replay { 4 } else { 2 });
            stall = stall
                .min(last_advance.max(last_seen) + quiet)
                .min(last_advance + no_progress);
        } else if down_bytes >= DOWNSTREAM_BURST && inbox.active.is_none() && !complete_pending {
            // Give a healthy, newly quiet sender a full heartbeat interval
            // plus the usual RTT margin. QUIC can supply earlier feedback
            // from the transport when the application has nothing to send.
            stall = stall.min(last_seen + NATIVE_HEARTBEAT + silence);
            if !writing && link.quic_feedback.is_some() {
                check_at = feedback.wake(last_seen);
            }
        }
        // In particular, a first record blocked on H2 send credit has no
        // outstanding ACK yet. Reverse traffic must not renew this timer.
        if writing {
            let start = *write_started.get_or_insert_with(Instant::now);
            stall = stall.min(start + WRITE_TIMEOUT);
        }
        let wake = if !https && pos == out.len() && !flushing {
            stall.min(last_sent + NATIVE_HEARTBEAT)
        } else {
            stall
        };
        let wake = check_at.map_or(wake, |early| wake.min(early));
        let wake = state
            .partial
            .as_ref()
            .map_or(wake, |d| wake.min(d.deadline));
        let applying = inbox.active.is_some();
        let can_read = state.tx.allow_read(window.limit, &EXTRA);
        tokio::select! {
         change=control.changed(link.kind,state)=>{
            return inbox.handover(state, &mut local_tx, change?).await;
         }
         progress=async {inbox.active.as_mut().unwrap().step(&mut local_tx).await}, if applying=>{
             if progress? {
                 inbox.applied(state);
             }
         }
         n=local_rx.read(&mut local), if can_read=>{
          let n=n?;
          state.tx.push(Bytes::copy_from_slice(&local[..n]))?;
          state.total=state.total.saturating_add(n as u64);
         }
         result=pump(&mut *link.writer,&out[pos..]), if writing=>{
            write_started=None;
            match result {
                Err(_) | Ok(Some(0)) => lost=true,
                Ok(None) => flushing=false,
                Ok(Some(n)) => {
                    pos+=n;
                    if pos==out.len() {
                        last_sent=Instant::now();
                        flushing=link.kind==crate::transport::PathKind::Tcp;
                        if carrying {
                            cursor+=1;
                            state.tx.issued=state.tx.issued.max(cursor);
                        }
                    }
                }
            }
         }
         n=link.reader.read_buf(&mut input), if !complete_pending=>{
          if !matches!(n,Ok(v) if v>0){lost=true;}
         }
         _=std::future::ready(()), if complete_pending=>{}
         _=tokio::time::sleep_until(wake), if !managed_idle=>{
            if Instant::now()>=stall {
                ensure!(!idle, "idle HTTP/2 session expired");
                return inbox.handover(state, &mut local_tx, Event::Lost).await;
            }
            if let Some(quic) = link.quic_feedback.as_ref().filter(|_| check_at.is_some_and(|t| Instant::now() >= t)) {
                match feedback.check(quic, link.rtt, stall) {
                    feedback::Action::Heartbeat => ping=true,
                    feedback::Action::Keep => continue,
                    feedback::Action::Lost => return inbox.handover(state, &mut local_tx, Event::Lost).await,
                }
            } else {
                ping=true;
            }
         }
        }
    }
}

#[cfg(test)]
mod state_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ack_boundaries_and_replay() {
        let mut tx = Outbox::default();
        tx.push(Bytes::from_static(b"one")).unwrap();
        tx.push(Bytes::from_static(b"two")).unwrap();
        assert!(tx.commit(1).is_err());
        tx.issued = 2;
        tx.commit(1).unwrap();
        tx.commit(1).unwrap();
        assert_eq!(tx.queue.front().unwrap().as_ref(), b"two");
        assert!(tx.commit(0).is_err());
        assert!(tx.commit(3).is_err());
        tx.push(Bytes::new()).unwrap();
        assert!(tx.push(Bytes::new()).is_err());
    }
    #[test]
    fn bounded_queue() {
        let mut tx = Outbox::default();
        for _ in 0..128 {
            tx.push(Bytes::from_static(b"x")).unwrap()
        }
        assert!(tx.push(Bytes::from_static(b"y")).is_err());
    }
    #[test]
    fn partial_and_invalid_frames() {
        let mut b = vec![];
        encode(&mut b, 11, 2, Some(&Bytes::from_static(b"hi")));
        for i in 0..b.len() {
            assert!(decode(&mut BytesMut::from(&b[..i])).unwrap().is_none())
        }
        let r = decode(&mut BytesMut::from(&b[..])).unwrap().unwrap();
        assert_eq!((r.seq, r.ack, r.data.as_ref()), (11, 2, b"hi".as_slice()));
        for (tag, n) in [(ACK, 5u16), (FIN, 1), (DATA, 0), (DATA, 16385), (0, 0)] {
            b[0] = tag;
            b[17..19].copy_from_slice(&n.to_be_bytes());
            assert!(decode(&mut BytesMut::from(&b[..])).is_err());
        }
    }
}

#[cfg(test)]
mod browser_budget {
    use super::*;
    #[test]
    fn charge_and_release_on_ack_delivery_and_drop() {
        assert_eq!(
            (WEB_BLOCKS + crate::personal::REMOTE_SESSIONS) * WEB_BASE * MAX,
            64 * 1024 * 1024
        );
        let mut state = State::default();
        state.tx.browser = true;
        let mut inbox = Inbox::default();
        for n in 0..25 {
            assert!(state.tx.allow_read(64, &EXTRA));
            state.tx.push(Bytes::from_static(b"x")).unwrap();
            state.tx.issued += 1;
            inbox
                .accept(
                    &mut state,
                    Record {
                        tag: DATA,
                        seq: n,
                        ack: 0,
                        data: Bytes::from_static(b"x"),
                    },
                    n + 1,
                )
                .unwrap();
        }
        assert_eq!(WEB_TX.available_permits(), WEB_BLOCKS - 3);
        assert_eq!(WEB_RX.available_permits(), WEB_BLOCKS - 3);
        state.commit(12).unwrap();
        for _ in 0..12 {
            inbox.active.as_mut().unwrap().offset = 1;
            inbox.applied(&mut state);
        }
        assert_eq!(WEB_TX.available_permits(), WEB_BLOCKS - 1);
        assert_eq!(WEB_RX.available_permits(), WEB_BLOCKS - 1);
        drop((inbox, state));
        let _saturated = WEB_TX.try_acquire_many(WEB_BLOCKS as u32).unwrap();
        assert_eq!(WEB_RX.available_permits(), WEB_BLOCKS);
        let mut tx = Outbox {
            browser: true,
            ..Default::default()
        };
        for _ in 0..WEB_BASE {
            assert!(tx.allow_read(64, &EXTRA));
            tx.push(Bytes::from_static(b"x")).unwrap();
            tx.issued += 1;
        }
        assert!(!tx.allow_read(64, &EXTRA));
        tx.commit(1).unwrap();
        assert!(tx.allow_read(64, &EXTRA));
    }
}
