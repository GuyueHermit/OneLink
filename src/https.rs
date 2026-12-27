//! An authenticated HTTP/2 origin for one fixed, duplex streaming resource.
//! The authority never determines a socket destination. The existing OL01
//! application protocol runs entirely in HTTP request and response bodies.
use crate::{
    policy::Policy,
    transport::{Link, PathKind},
};
use anyhow::{ensure, Result};
use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use http::{header, HeaderMap, Method, Request, Response, StatusCode};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, Mutex, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{interval_at, timeout, Instant, MissedTickBehavior},
};

const RESOURCE: &str = "/v1/stream";
const BINARY: &str = "application/octet-stream";
const WINDOW: u32 = 1024 * 1024;
const STREAMS: u32 = 32;
// Reserve connection-level credit for *all* stream windows. A reader which
// stalls with one full window cannot drain its siblings' receive credit.
const CONNECTION_WINDOW: u32 = STREAMS * WINDOW;
const SEND_LIMIT: usize = 64 * 1024;
const HEADER_LIMIT: u32 = 8192;

pub fn lab_name(input: String) -> Result<String> {
    let normalized = input.to_ascii_lowercase();
    ensure!(
        normalized.ends_with(".test")
            && !normalized.contains('_')
            && rustls::pki_types::DnsName::try_from(normalized.as_str()).is_ok(),
        "use the .test DNS name on the lab certificate"
    );
    Ok(normalized)
}

use crate::transport::Peer;

// Personal connections share one liveness check per carrier in each
// direction, independent of the number of active streams. Keep the tick
// anchored to send time so a late PONG does not extend the next deadline.
async fn watchdog(personal: bool, pings: Option<h2::PingPong>) {
    if !personal {
        return std::future::pending().await;
    }
    let Some(mut pings) = pings else { return };
    const EVERY: Duration = Duration::from_secs(4);
    const LIMIT: Duration = Duration::from_millis(2500);
    let mut ticks = interval_at(Instant::now() + EVERY, EVERY);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        if !matches!(
            timeout(LIMIT, pings.ping(h2::Ping::opaque())).await,
            Ok(Ok(_))
        ) {
            return;
        }
    }
}

struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort()
    }
}
struct Carrier {
    addr: SocketAddr,
    name: String,
    peer: Peer,
    sender: h2::client::SendRequest<Bytes>,
    driver: Driver,
    retired: AtomicBool,
    slots: Arc<Semaphore>,
}

impl Carrier {
    fn healthy(&self) -> bool {
        !self.retired.load(Ordering::Acquire) && !self.driver.0.is_finished()
    }
}

struct Lease {
    client: Option<Arc<Carrier>>,
    _slot: OwnedSemaphorePermit,
    ended: bool,
}
impl Drop for Lease {
    fn drop(&mut self) {
        // A lost stream may indicate a stalled carrier. Never put recovery
        // on that same connection. Siblings may still finish independently.
        if !self.ended {
            if let Some(carrier) = &self.client {
                carrier.retired.store(true, Ordering::Release);
            }
        }
    }
}

struct Body {
    rx: RecvStream,
    tx: SendStream<Bytes>,
    chunk: Bytes,
    lease: Lease,
}
impl AsyncRead for Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Bound work in a single poll, including empty DATA frames.
        for _ in 0..16 {
            if !self.chunk.is_empty() {
                let n = self.chunk.len().min(buf.remaining());
                buf.put_slice(&self.chunk[..n]);
                self.chunk.advance(n);
                self.rx
                    .flow_control()
                    .release_capacity(n)
                    .map_err(io::Error::other)?;
                return Poll::Ready(Ok(()));
            }
            self.chunk = match ready!(self.rx.poll_data(cx)) {
                Some(b) => b.map_err(io::Error::other)?,
                None => return Poll::Ready(Ok(())),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl AsyncWrite for Body {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.lease.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let want = buf.len().min(16384);
        self.tx.reserve_capacity(want);
        if self.tx.capacity() == 0 {
            let available = ready!(self.tx.poll_capacity(cx))
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?;
            if available == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let n = want.min(self.tx.capacity());
        self.tx
            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // No extra write buffer. The connection task drives h2; only the
        // authenticated application ACK releases an outstanding OL record.
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.lease.ended {
            self.tx
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.lease.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}
fn link(rx: RecvStream, tx: SendStream<Bytes>, peer: &Peer, lease: Lease) -> Link {
    let (reader, writer) = tokio::io::split(Body {
        rx,
        tx,
        chunk: Bytes::new(),
        lease,
    });
    Link {
        reader: Box::new(reader),
        writer: Box::new(writer),
        rtt: None,
        quic_feedback: None,
        kind: PathKind::H2,
        peer: peer.leaf.clone(),
        verify: peer.verify.clone(),
    }
}
fn binary_body(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    values.next().is_some_and(|x| x == BINARY)
        && values.next().is_none()
        && !headers.contains_key(header::CONTENT_ENCODING)
        && !headers.contains_key(header::CONTENT_LENGTH)
        && !headers.contains_key(header::TRANSFER_ENCODING)
}
// Never keep an idle TLS channel alive. Only leases own strong references.
// Connections undergoing retirement can drain without blocking replacements.
#[derive(Default)]
struct Inventory {
    entries: Mutex<Vec<Weak<Carrier>>>,
    dialing: Mutex<()>,
}

#[derive(Clone, Default)]
pub struct Pool {
    inventory: Arc<Inventory>,
    personal: bool,
}

impl Pool {
    pub fn personal() -> Self {
        Self {
            personal: true,
            ..Self::default()
        }
    }

    async fn checkout(
        &self,
        addr: SocketAddr,
        name: &str,
    ) -> Result<Option<(Arc<Carrier>, OwnedSemaphorePermit)>> {
        let mut entries = self.inventory.entries.lock().await;
        entries.retain(|c| c.upgrade().is_some_and(|c| c.healthy()));
        for c in entries.iter().filter_map(Weak::upgrade) {
            if c.addr == addr && c.name == name {
                if let Ok(slot) = c.slots.clone().try_acquire_owned() {
                    return Ok(Some((c, slot)));
                }
            }
        }
        let limit = if self.personal {
            crate::personal::LOCAL_SESSIONS.div_ceil(STREAMS as usize)
        } else {
            1
        };
        ensure!(entries.len() < limit, "HTTP/2 carrier capacity");
        Ok(None)
    }

    // Only one TLS setup per Dialer can be pending. A free slot on an
    // existing carrier remains usable even while a new TLS setup stalls.
    async fn acquire<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        addr: SocketAddr,
        name: &str,
        connect: impl Future<Output = Result<(S, Peer)>>,
    ) -> Result<(Arc<Carrier>, OwnedSemaphorePermit)> {
        if let Some(found) = self.checkout(addr, name).await? {
            return Ok(found);
        }
        let _dialing = self.inventory.dialing.lock().await;
        if let Some(found) = self.checkout(addr, name).await? {
            return Ok(found);
        }
        let (stream, peer) = connect.await?;
        let (sender, mut conn) = h2::client::Builder::new()
            .enable_push(false)
            .initial_window_size(WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_send_buffer_size(SEND_LIMIT)
            .max_header_list_size(HEADER_LIMIT)
            .handshake::<_, Bytes>(stream)
            .await?;
        let health = watchdog(self.personal, conn.ping_pong());
        let carrier = Arc::new(Carrier {
            addr,
            name: name.to_owned(),
            peer,
            sender,
            driver: Driver(tokio::spawn(async move {
                tokio::select! {
                    _ = health => {}
                    _ = conn => {}
                }
            })),
            retired: AtomicBool::new(false),
            slots: Arc::new(Semaphore::new(STREAMS as usize)),
        });
        // The opener owns a slot before the pool publishes its carrier.
        let slot = carrier.slots.clone().try_acquire_owned()?;
        self.inventory
            .entries
            .lock()
            .await
            .push(Arc::downgrade(&carrier));
        eprintln!("h2 carrier established");
        Ok((carrier, slot))
    }

    pub async fn open<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        addr: SocketAddr,
        name: &str,
        connect: impl Future<Output = Result<(S, Peer)>>,
    ) -> Result<Link> {
        let (carrier, slot) = self.acquire(addr, name, connect).await?;
        let lease = Lease {
            client: Some(carrier.clone()),
            _slot: slot,
            ended: false,
        };
        let mut sender = carrier.sender.clone().ready().await?;
        ensure!(carrier.healthy(), "HTTP/2 carrier retired");
        (carrier.peer.verify)()?;
        let req = Request::post(format!("https://{name}:{}{RESOURCE}", addr.port()))
            .version(http::Version::HTTP_2)
            .header(header::CONTENT_TYPE, BINARY)
            .header(header::CACHE_CONTROL, "no-store")
            .body(())?;
        let (resp, tx) = sender.send_request(req, false)?;
        let resp = resp.await?;
        ensure!(
            resp.status() == StatusCode::OK && binary_body(resp.headers()),
            "HTTP stream rejected"
        );
        Ok(link(resp.into_body(), tx, &carrier.peer, lease))
    }
}
fn route<T>(req: &Request<T>, name: &str, port: Option<u16>, ended: bool) -> StatusCode {
    let uri = req.uri();
    if uri.scheme_str() != Some("https")
        || !uri.authority().is_some_and(|a| {
            a.host().eq_ignore_ascii_case(name)
                && !a.as_str().contains('@')
                && port.is_none_or(|expected| a.port_u16() == Some(expected))
        })
        || req.headers().contains_key(header::HOST)
    {
        return StatusCode::MISDIRECTED_REQUEST;
    }
    if uri.query().is_some() {
        return StatusCode::NOT_FOUND;
    }
    if req.method() == Method::GET && uri.path() == "/healthz" && ended {
        return StatusCode::NO_CONTENT;
    }
    if req.method() == Method::POST
        && uri.path() == RESOURCE
        && !ended
        && binary_body(req.headers())
    {
        return StatusCode::OK;
    }
    StatusCode::NOT_FOUND
}
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    peer: Peer,
    name: String,
    policy: Policy,
    admissions: mpsc::Sender<Link>,
    carrier_slot: OwnedSemaphorePermit,
    personal_port: Option<u16>,
) -> Result<()> {
    // Bind to this grant before waiting for the preface. Re-adding a leaf
    // must not revive a connection whose original grant was withdrawn.
    let watched = policy.clone();
    let leaf = peer.leaf.clone();
    let mut revoked = Box::pin(async move { watched.revoked(&leaf).await });
    let setup = h2::server::Builder::new()
        .max_concurrent_streams(STREAMS)
        .initial_window_size(WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_send_buffer_size(SEND_LIMIT)
        .max_header_list_size(HEADER_LIMIT)
        .handshake::<_, Bytes>(stream);
    let mut conn = tokio::select! {
        biased;
        _ = &mut revoked => return Ok(()),
        conn = setup => conn?,
    };
    // Drive all requests in the same task. A stream must never await
    // application admission here: that would also stall all its siblings.
    tokio::spawn(async move {
        let _carrier = carrier_slot;
        let health = watchdog(personal_port.is_some(), conn.ping_pong());
        tokio::pin!(health);
        let slots = Arc::new(Semaphore::new(STREAMS as usize));
        loop {
            let idle = slots.available_permits() == STREAMS as usize;
            let next = tokio::select! {
                biased;
                _ = &mut revoked => return,
                _ = admissions.closed() => return,
                _ = &mut health => return,
                next = timeout(Duration::from_secs(4), conn.accept()) => next,
            };
            let (req, mut reply) = match next {
                Err(_) if !idle => continue,
                Ok(Some(Ok(request))) => request,
                _ => return,
            };
            if !policy.permits(&peer.leaf) || (peer.verify)().is_err() {
                return;
            }
            let status = route(&req, &name, personal_port, req.body().is_end_stream());
            let response = Response::builder()
                .status(status)
                .header(header::CACHE_CONTROL, "no-store");
            if status != StatusCode::OK {
                if let Ok(response) = response.body(()) {
                    let _ = reply.send_response(response, true);
                }
                continue;
            }
            let (Ok(slot), Ok(admission)) =
                (slots.clone().try_acquire_owned(), admissions.try_reserve())
            else {
                reply.send_reset(h2::Reason::REFUSED_STREAM);
                continue;
            };
            let Ok(response) = response.header(header::CONTENT_TYPE, BINARY).body(()) else {
                continue;
            };
            if let Ok(tx) = reply.send_response(response, false) {
                let lease = Lease {
                    client: None,
                    _slot: slot,
                    ended: false,
                };
                admission.send(link(req.into_body(), tx, &peer, lease));
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

    // Exercise the real h2 codec and flow control over an in-memory pair,
    // starting immediately after the TLS authentication boundary.
    struct Lab {
        root: PathBuf,
        policy: Policy,
        allowed: Arc<AtomicBool>,
        carriers: Arc<Semaphore>,
        pool: Pool,
        server: mpsc::Receiver<Link>,
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.root.join("a.pem"));
            let _ = fs::remove_dir(&self.root);
        }
    }
    impl Lab {
        const NAME: &str = "relay.lab.test";
        async fn start() -> (Self, Link) {
            Self::with_pool(Pool::default()).await
        }
        async fn with_pool(pool: Pool) -> (Self, Link) {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let root =
                std::env::temp_dir().join(format!("onelink-h2-{:x}", u128::from_be_bytes(nonce)));
            fs::create_dir(&root).unwrap();
            fs::write(
                root.join("a.pem"),
                "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n",
            )
            .unwrap();
            let policy = Policy::new(root.clone()).unwrap();
            let (tx, server) = mpsc::channel(STREAMS as usize);
            let carriers = Arc::new(Semaphore::new(1));
            let slot = carriers.clone().try_acquire_owned().unwrap();
            let allowed = Arc::new(AtomicBool::new(true));
            let valid = allowed.clone();
            let server_peer = Peer {
                leaf: vec![1],
                verify: Arc::new(|| Ok(())),
            };
            let client_peer = Peer {
                leaf: vec![2],
                verify: Arc::new(move || {
                    ensure!(valid.load(Ordering::Acquire), "certificate expired");
                    Ok(())
                }),
            };
            let (a, b) = duplex(64 * 1024);
            tokio::spawn(accept(
                b,
                server_peer,
                Self::NAME.into(),
                policy.clone(),
                tx,
                slot,
                pool.personal.then_some(443),
            ));
            let first = pool
                .open("127.0.0.1:443".parse().unwrap(), Self::NAME, async {
                    Ok((a, client_peer))
                })
                .await
                .unwrap();
            (
                Self {
                    root,
                    policy,
                    allowed,
                    carriers,
                    pool,
                    server,
                },
                first,
            )
        }
        async fn reuse(&self, port: u16, name: &str) -> Result<Link> {
            self.pool
                .open::<DuplexStream>(SocketAddr::from(([127, 0, 0, 1], port)), name, async {
                    anyhow::bail!("no additional TLS connection")
                })
                .await
        }
    }
    #[tokio::test]
    async fn stalled_body_and_cancellation_do_not_close_sibling() {
        timeout(Duration::from_secs(5), async {
            let (mut lab, mut a) = Lab::start().await;
            let mut first = lab.server.recv().await.unwrap();
            let mut b = lab.reuse(443, Lab::NAME).await.unwrap();
            let mut second = lab.server.recv().await.unwrap();
            let backlog = vec![0xa5; WINDOW as usize * 2];
            let mut queued = Box::pin(a.writer.write_all(&backlog));
            assert!(timeout(Duration::from_millis(50), &mut queued)
                .await
                .is_err());
            b.writer.write_all(b"b").await.unwrap();
            assert_eq!(second.reader.read_u8().await.unwrap(), b'b');
            let mut received = vec![0; backlog.len()];
            let (sent, read) = tokio::join!(queued, first.reader.read_exact(&mut received));
            sent.unwrap();
            read.unwrap();
            assert_eq!(received, backlog);
            drop(a);
            assert!(lab.reuse(443, Lab::NAME).await.is_err());
            second.writer.write_all(b"x").await.unwrap();
            assert_eq!(b.reader.read_u8().await.unwrap(), b'x');
            drop(b);
            drop(lab.carriers.acquire().await.unwrap());
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn pool_is_scoped_and_revalidates_peer_before_reuse() {
        timeout(Duration::from_secs(5), async {
            let (mut lab, _first) = Lab::start().await;
            let _server = lab.server.recv().await.unwrap();
            assert!(lab.reuse(444, Lab::NAME).await.is_err());
            assert!(lab.reuse(443, "other.test").await.is_err());
            lab.allowed.store(false, Ordering::Release);
            let Err(error) = lab.reuse(443, Lab::NAME).await else {
                panic!("accepted expired peer")
            };
            assert_eq!(error.to_string(), "certificate expired");
            assert!(lab.server.try_recv().is_err());
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn regrant_does_not_revive_a_pending_carrier() {
        timeout(Duration::from_secs(5), async {
            let (lab, _first) = Lab::start().await;
            let (_silent, server) = duplex(128);
            let peer = Peer {
                leaf: vec![1],
                verify: Arc::new(|| Ok(())),
            };
            let slots = Arc::new(Semaphore::new(1));
            let (tx, _rx) = mpsc::channel(1);
            let setup = accept(
                server,
                peer,
                Lab::NAME.into(),
                lab.policy.clone(),
                tx,
                slots.clone().try_acquire_owned().unwrap(),
                None,
            );
            tokio::pin!(setup);
            assert!(timeout(Duration::from_millis(20), &mut setup)
                .await
                .is_err());
            let leaf = lab.root.join("a.pem");
            let cert = fs::read(&leaf).unwrap();
            fs::remove_file(&leaf).unwrap();
            assert!(!lab.policy.admit(&[1]).await);
            fs::write(leaf, cert).unwrap();
            assert!(lab.policy.admit(&[1]).await);
            setup.await.unwrap();
            assert_eq!(slots.available_permits(), 1);
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn carrier_capacity_and_revocation_cover_all_streams() {
        timeout(Duration::from_secs(5), async {
            let (mut lab, first) = Lab::start().await;
            let mut streams = vec![first];
            for _ in 1..STREAMS {
                streams.push(lab.reuse(443, Lab::NAME).await.unwrap());
            }
            assert_eq!(lab.server.len(), STREAMS as usize);
            assert!(lab.reuse(443, Lab::NAME).await.is_err());
            fs::remove_file(lab.root.join("a.pem")).unwrap();
            assert!(!lab.policy.admit(&[1]).await);
            drop(lab.carriers.acquire().await.unwrap());
            for mut stream in streams {
                assert!(stream.reader.read_u8().await.is_err());
                assert_eq!(lab.server.recv().await.unwrap().peer, [1]);
            }
        })
        .await
        .unwrap();
    }

    fn authorized_peer() -> Peer {
        Peer {
            leaf: vec![1],
            verify: Arc::new(|| Ok(())),
        }
    }

    #[tokio::test]
    async fn stalled_setup_does_not_block_reuse_or_leak_the_dial_lock() {
        let (lab, _first) = Lab::with_pool(Pool::personal()).await;
        let pool = &lab.pool;
        // Simulate an additional handshake while an existing connection
        // remains usable. No request may jump between the two authorities.
        let mut setup = Box::pin(pool.open::<DuplexStream>(
            "127.0.0.1:9443".parse().unwrap(),
            Lab::NAME,
            std::future::pending(),
        ));
        assert!(timeout(Duration::from_millis(20), &mut setup)
            .await
            .is_err());
        assert!(pool.inventory.dialing.try_lock().is_err());
        let _link = timeout(Duration::from_secs(2), lab.reuse(443, Lab::NAME))
            .await
            .unwrap()
            .unwrap();
        drop(setup);
        assert!(pool.inventory.dialing.try_lock().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn healthy_pings_survive_multiple_idle_periods() {
        let (a, b) = duplex(65536);
        let (client, server) =
            tokio::try_join!(h2::client::handshake(a), h2::server::handshake(b)).unwrap();
        let (_sender, mut client) = client;
        let mut server = server;
        let client_health = watchdog(true, client.ping_pong());
        let server_health = watchdog(true, server.ping_pong());
        tokio::select! {
            _ = client => panic!("client disconnected"),
            _ = server.accept() => panic!("unexpected request or disconnect"),
            _ = client_health => panic!("client PING failed"),
            _ = server_health => panic!("server PING failed"),
            _ = tokio::time::sleep(Duration::from_secs(130)) => {}
        }
    }

    #[tokio::test]
    async fn concurrent_personal_pool_is_bounded_and_replaces_retired_carriers() {
        const COUNT: usize = crate::personal::LOCAL_SESSIONS;
        const CAP: usize = COUNT.div_ceil(STREAMS as usize);
        timeout(Duration::from_secs(10), async {
            let (lab, _first) = Lab::start().await;
            let pool = Pool::personal();
            let (tx, mut rx) = mpsc::channel(COUNT + 1);
            let carriers = Arc::new(Semaphore::new(CAP + 1));
            let open = || {
                let pool = pool.clone();
                let tx = tx.clone();
                let policy = lab.policy.clone();
                let permits = carriers.clone();
                async move {
                    pool.open("127.0.0.1:9443".parse().unwrap(), Lab::NAME, async move {
                        let slot = permits.try_acquire_owned()?;
                        let (a, b) = duplex(64 * 1024);
                        tokio::spawn(accept(
                            b,
                            authorized_peer(),
                            Lab::NAME.into(),
                            policy,
                            tx,
                            slot,
                            Some(9443),
                        ));
                        Ok((a, authorized_peer()))
                    })
                    .await
                }
            };
            let mut jobs = tokio::task::JoinSet::new();
            for _ in 0..COUNT {
                jobs.spawn(open());
            }
            let mut links = Vec::new();
            while let Some(done) = jobs.join_next().await {
                links.push(done.unwrap().unwrap());
            }
            assert_eq!(rx.len(), COUNT);
            assert_eq!(carriers.available_permits(), 1);
            assert!(open().await.is_err());
            // An unclean loss retires its carrier, even though 31 siblings
            // still hold it. The replacement must use a fresh channel.
            drop(links.pop().unwrap());
            let mut replacement = open().await.unwrap();
            assert_eq!(carriers.available_permits(), 0);
            assert_eq!(rx.len(), COUNT + 1);
            for l in &mut links {
                l.writer.write_all(b"x").await.unwrap();
            }
            replacement.writer.write_all(b"y").await.unwrap();
            let mut remaining = 0;
            for _ in 0..COUNT {
                let mut server = rx.recv().await.unwrap();
                if let Ok(byte) = server.reader.read_u8().await {
                    assert_eq!(byte, b'x');
                    remaining += 1;
                }
            }
            assert_eq!(remaining, COUNT - 1);
            assert_eq!(
                rx.recv().await.unwrap().reader.read_u8().await.unwrap(),
                b'y'
            );
            drop(links);
            drop(replacement);
            drop(carriers.acquire_many((CAP + 1) as u32).await.unwrap());
            assert!(pool
                .inventory
                .entries
                .lock()
                .await
                .iter()
                .all(|w| w.upgrade().is_none()));
        })
        .await
        .unwrap();
    }

    async fn cut_one_direction(policy: Policy, upstream: bool) {
        let (client_io, front) = duplex(65536);
        let (back, server_io) = duplex(65536);
        let (cut, signal) = tokio::sync::oneshot::channel::<()>();
        let _bridge = Driver(tokio::spawn(async move {
            // Stop forwarding one direction without propagating EOF or a
            // reset in either. Each endpoint must independently time out.
            let (mut fr, mut fw) = tokio::io::split(front);
            let (mut br, mut bw) = tokio::io::split(back);
            let up = tokio::io::copy(&mut fr, &mut bw);
            let down = tokio::io::copy(&mut br, &mut fw);
            tokio::pin!(up, down);
            tokio::select! {
                _ = &mut up => return,
                _ = &mut down => return,
                _ = signal => {}
            }
            if upstream {
                let _ = down.await;
            } else {
                let _ = up.await;
            }
            std::future::pending::<()>().await;
        }));
        let (tx, mut rx) = mpsc::channel(1);
        let slots = Arc::new(Semaphore::new(1));
        tokio::spawn(accept(
            server_io,
            authorized_peer(),
            Lab::NAME.into(),
            policy,
            tx,
            slots.clone().try_acquire_owned().unwrap(),
            Some(8443),
        ));
        let pool = Pool::personal();
        let addr = "127.0.0.1:8443".parse().unwrap();
        let mut client = pool
            .open(addr, Lab::NAME, async {
                Ok((client_io, authorized_peer()))
            })
            .await
            .unwrap();
        let mut server = rx.recv().await.unwrap();
        client.writer.write_all(b"1").await.unwrap();
        assert_eq!(server.reader.read_u8().await.unwrap(), b'1');
        cut.send(()).unwrap();
        timeout(Duration::from_secs(7), async {
            for link in [&mut client, &mut server] {
                assert!(link.reader.read_u8().await.is_err());
                assert!(link.writer.write_all(b"2").await.is_err());
            }
            assert_eq!(slots.available_permits(), 1);
            assert!(pool.checkout(addr, Lab::NAME).await.unwrap().is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn one_way_loss_wakes_both_ends_and_releases_carrier() {
        let (mut lab, mut quiet) = Lab::start().await;
        let mut legacy = lab.server.recv().await.unwrap();
        timeout(Duration::from_secs(10), async {
            tokio::join!(
                cut_one_direction(lab.policy.clone(), true),
                cut_one_direction(lab.policy.clone(), false),
            );
            quiet.writer.write_all(b"ok").await.unwrap();
            assert_eq!(
                legacy.reader.read_u16().await.unwrap(),
                u16::from_be_bytes(*b"ok")
            );
        })
        .await
        .unwrap();
    }

    #[test]
    fn restricted_origin_and_routes() {
        assert_eq!(lab_name("Relay.Lab.test".into()).unwrap(), "relay.lab.test");
        for bad in [
            "127.0.0.1",
            "host.example",
            "a:b.test",
            "user@a.test",
            "ab_.test",
        ] {
            assert!(lab_name(bad.into()).is_err());
        }
        let n = "relay.lab.test";
        let good = Request::post("https://relay.lab.test/v1/stream")
            .header(header::CONTENT_TYPE, BINARY)
            .body(())
            .unwrap();
        assert_eq!(route(&good, n, None, false), StatusCode::OK);
        assert_eq!(
            route(&good, n, Some(9443), false),
            StatusCode::MISDIRECTED_REQUEST
        );
        let with_port = Request::get("https://relay.lab.test:9443/healthz")
            .body(())
            .unwrap();
        assert_eq!(
            route(&with_port, n, Some(9443), true),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            route(&with_port, n, Some(9444), true),
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_ne!(route(&good, n, None, true), StatusCode::OK);
        for uri in [
            "https://another.test/v1/stream",
            "https://relay.lab.test/v1/stream?x=1",
            "http://relay.lab.test/v1/stream",
            "https://relay.lab.test/other",
        ] {
            let req = Request::post(uri)
                .header(header::CONTENT_TYPE, BINARY)
                .body(())
                .unwrap();
            assert_ne!(route(&req, n, None, false), StatusCode::OK);
        }
    }
    #[test]
    fn reject_ambiguous_bodies() {
        for key in [
            header::CONTENT_ENCODING,
            header::CONTENT_LENGTH,
            header::CONTENT_TYPE,
        ] {
            let req = Request::post("/")
                .header(header::CONTENT_TYPE, BINARY)
                .header(key, "1")
                .body(())
                .unwrap();
            assert!(!binary_body(req.headers()));
        }
    }
}
