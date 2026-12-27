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
    time::timeout,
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

// Only overlapping requests share a carrier. The pool retains a weak
// reference, so the final stream releases its driver without a timer.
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
#[derive(Clone, Default)]
pub struct Pool(Arc<Mutex<Weak<Carrier>>>);
impl Pool {
    // Each Dialer owns a private pool with one TLS identity and origin.
    // Single-flight establishment, but no lock across HTTP requests or I/O
    // on an established connection. Callers enforce their own dial deadline.
    pub async fn open<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        addr: SocketAddr,
        name: &str,
        connect: impl Future<Output = Result<(S, Peer)>>,
    ) -> Result<Link> {
        let mut current = self.0.lock().await;
        let carrier = match current.upgrade().filter(|c| {
            c.addr == addr
                && c.name == name
                && !c.retired.load(Ordering::Acquire)
                && !c.driver.0.is_finished()
        }) {
            Some(c) => c,
            None => {
                let (stream, peer) = connect.await?;
                let (sender, conn) = h2::client::Builder::new()
                    .enable_push(false)
                    .initial_window_size(WINDOW)
                    .initial_connection_window_size(CONNECTION_WINDOW)
                    .max_send_buffer_size(SEND_LIMIT)
                    .max_header_list_size(HEADER_LIMIT)
                    .handshake::<_, Bytes>(stream)
                    .await?;
                let c = Arc::new(Carrier {
                    addr,
                    name: name.to_owned(),
                    peer,
                    sender,
                    driver: Driver(tokio::spawn(async move {
                        let _ = conn.await;
                    })),
                    retired: AtomicBool::new(false),
                    slots: Arc::new(Semaphore::new(STREAMS as usize)),
                });
                *current = Arc::downgrade(&c);
                eprintln!("h2 carrier established");
                c
            }
        };
        drop(current);
        let lease = Lease {
            client: Some(carrier.clone()),
            _slot: carrier.slots.clone().try_acquire_owned()?,
            ended: false,
        };
        let mut sender = carrier.sender.clone().ready().await?;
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
fn route<T>(req: &Request<T>, name: &str, ended: bool) -> StatusCode {
    let uri = req.uri();
    if uri.scheme_str() != Some("https")
        || !uri
            .authority()
            .is_some_and(|a| a.host().eq_ignore_ascii_case(name) && !a.as_str().contains('@'))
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
        let slots = Arc::new(Semaphore::new(STREAMS as usize));
        loop {
            let idle = slots.available_permits() == STREAMS as usize;
            let next = tokio::select! {
                biased;
                _ = &mut revoked => return,
                _ = admissions.closed() => return,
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
            let status = route(&req, &name, req.body().is_end_stream());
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
            ));
            let pool = Pool::default();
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
        assert_eq!(route(&good, n, false), StatusCode::OK);
        assert_ne!(route(&good, n, true), StatusCode::OK);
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
            assert_ne!(route(&req, n, false), StatusCode::OK);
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
