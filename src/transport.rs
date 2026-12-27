//! All carriers enforce the same TLS policy. A Link carries a single byte
//! stream and the authenticated peer's leaf certificate, never a client-
//! supplied device name. Session authorization belongs to the caller.
use anyhow::{ensure, Context, Result};
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, TransportConfig};
use rustls::{
    client::{danger::ServerCertVerifier, Resumption, WebPkiServerVerifier},
    crypto::{ring, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::{danger::ClientCertVerifier, NoServerSessionStorage, WebPkiClientVerifier},
    version::TLS13,
    ClientConfig, RootCertStore, ServerConfig,
};
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Semaphore},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const ALPN: &[u8] = b"onelink/1";
const DATAGRAM_ALPN: &[u8] = b"onelink-udp/1";
const NAME: &str = "onelink.test";
pub(crate) const MAX_HANDSHAKES: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

// rustls 0.23.48 deprecated this provider for lack of post-quantum support.
// The lab deliberately uses classical TLS 1.3 on both tested platforms.
#[expect(
    deprecated,
    reason = "explicit ring provider for this classical TLS 1.3 lab"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathKind {
    Tcp,
    Quic,
    H2,
}

pub struct Link {
    pub rtt: Option<Duration>,
    // A handle to the current authenticated client connection only. Keep it
    // on the transient Link so counters never carry over to another epoch.
    pub quic_feedback: Option<Connection>,
    pub reader: Box<dyn AsyncRead + Unpin + Send>,
    pub writer: Box<dyn AsyncWrite + Unpin + Send>,
    pub peer: Vec<u8>,
    pub verify: Recheck,
    pub kind: PathKind,
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = crate::local_files::open(path, false).with_context(|| path.display().to_string())?;
    let chain = CertificateDer::pem_reader_iter(file).collect::<Result<Vec<_>, _>>()?;
    ensure!(!chain.is_empty(), "no certificates in {}", path.display());
    Ok(chain)
}

struct Identity {
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    fn load(dir: &Path) -> Result<Self> {
        crate::local_files::directory(dir)?;
        // Only the explicit lab CA bundle is trusted. No platform trust store.
        let mut roots = RootCertStore::empty();
        for cert in certificates(&dir.join("ca.pem"))? {
            roots.add(cert)?;
        }
        let chain = certificates(&dir.join("cert.pem"))?;
        let file = crate::local_files::open(&dir.join("key.pem"), true).context("open key.pem")?;
        let mut keys = PrivateKeyDer::pem_reader_iter(file);
        let key = keys.next().transpose()?.context("missing private key")?;
        ensure!(keys.next().transpose()?.is_none(), "multiple keys");
        Ok(Self { roots, chain, key })
    }
}

pub type Recheck = Arc<dyn Fn() -> Result<()> + Send + Sync>;

/// Reuse the handshake verifier, the authenticated chain and the original name.
/// This future is polled alongside I/O, never recreated for each packet.
pub async fn expired(verify: Recheck) -> anyhow::Error {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if let Err(err) = verify() {
            return err.context("peer certificate no longer valid");
        }
    }
}

pub struct Peer {
    pub leaf: Vec<u8>,
    pub verify: Recheck,
}

#[derive(Clone)]
pub(crate) enum Trust {
    Server(Arc<WebPkiServerVerifier>, ServerName<'static>),
    Client(ClientVerifier),
}

impl Trust {
    fn peer(self, chain: Vec<CertificateDer<'static>>) -> Result<Peer> {
        let leaf = peer_leaf(Some(&chain))?;
        let verify = Arc::new(move || {
            let now = UnixTime::now();
            match &self {
                Self::Server(v, name) => {
                    v.verify_server_cert(&chain[0], &chain[1..], name, &[], now)?;
                }
                Self::Client(v) => {
                    v.verify_client_cert(&chain[0], &chain[1..], now)?;
                }
            }
            Ok(())
        });
        Ok(Peer { leaf, verify })
    }
}

fn authenticated_peer(
    alpn: Option<&[u8]>,
    chain: Option<&[CertificateDer<'_>]>,
) -> Result<Vec<CertificateDer<'static>>> {
    // rustls may complete a TCP handshake if the other side omitted ALPN.
    ensure!(alpn == Some(ALPN), "missing or unexpected ALPN");
    verified_chain(chain)
}

fn peer_leaf(chain: Option<&[CertificateDer<'_>]>) -> Result<Vec<u8>> {
    let cert = chain
        .and_then(|c| c.first())
        .context("missing peer identity")?;
    Ok(cert.as_ref().to_vec())
}

fn tcp_link<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(stream: S, peer: Peer) -> Link {
    let (reader, writer) = tokio::io::split(stream);
    Link {
        reader: Box::new(reader),
        writer: Box::new(writer),
        peer: peer.leaf,
        verify: peer.verify,
        rtt: None,
        quic_feedback: None,
        kind: PathKind::Tcp,
    }
}

// Keep the UDP endpoint and connection alive even when a session moves the
// two halves into separate tasks. No background task owns a permanent clone.
struct QuicHalf<T> {
    stream: T,
    _guard: Arc<(Endpoint, Connection)>,
}

impl<T: AsyncRead + Unpin> AsyncRead for QuicHalf<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for QuicHalf<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

// Receive bursts are common when a VM wakes up. The OS may clamp this hint.
// A refused request must not block connectivity or change system defaults.
fn stream_endpoint(
    addr: SocketAddr,
    server: Option<quinn::ServerConfig>,
    interface: Option<u32>,
) -> io::Result<Endpoint> {
    const BUFFER: usize = 2 * 1024 * 1024;
    let socket = std::net::UdpSocket::bind(addr)?;
    let udp = socket2::SockRef::from(&socket);
    select_interface(&udp, interface)?;
    if udp.recv_buffer_size().is_ok_and(|n| n < BUFFER) {
        let _ = udp.set_recv_buffer_size(BUFFER);
    }
    Endpoint::new(
        Default::default(),
        server,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

fn transport(server: bool, datagrams: bool) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config
        .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()))
        // Let the lab's netem qdisc sample each UDP datagram independently.
        .enable_segmentation_offload(false)
        .max_concurrent_bidi_streams(u32::from(server).into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(datagrams.then_some(32 * 1024))
        .datagram_send_buffer_size(if datagrams { 8 * 1024 } else { 0 });
    // There is just one reliable stream per native connection. Keep spare
    // flow-control credit for updates in flight as the application queue grows.
    if !datagrams {
        config.stream_receive_window((8u32 * 1024 * 1024).into());
    }
    if !server && !datagrams {
        config.keep_alive_interval(Some(Duration::from_secs(8)));
    }
    Arc::new(config)
}

fn quic_identity(conn: &Connection, expected: &[u8], trust: Trust) -> Result<Peer> {
    let handshake = conn
        .handshake_data()
        .and_then(|h| h.downcast::<HandshakeData>().ok())
        .context("missing QUIC handshake data")?;
    let certs = conn
        .peer_identity()
        .and_then(|p| p.downcast::<Vec<CertificateDer<'static>>>().ok())
        .context("missing QUIC peer certificates")?;
    ensure!(
        handshake.protocol.as_deref() == Some(expected),
        "unexpected QUIC ALPN"
    );
    trust.peer(*certs)
}

pub(crate) fn datagram_identity(conn: &Connection, trust: Trust) -> Result<Peer> {
    quic_identity(conn, DATAGRAM_ALPN, trust)
}

async fn quic_link(endpoint: Endpoint, conn: Connection, trust: Trust) -> Result<Link> {
    let server = matches!(trust, Trust::Client(_));
    let peer = quic_identity(&conn, ALPN, trust)?;
    let (writer, reader) = if server {
        conn.accept_bi().await?
    } else {
        conn.open_bi().await?
    };
    let rtt = conn.rtt();
    let quic_feedback = (!server).then(|| conn.clone());
    let guard = Arc::new((endpoint, conn));
    Ok(Link {
        reader: Box::new(QuicHalf {
            stream: reader,
            _guard: guard.clone(),
        }),
        writer: Box::new(QuicHalf {
            stream: writer,
            _guard: guard,
        }),
        peer: peer.leaf,
        verify: peer.verify,
        rtt: Some(rtt),
        quic_feedback,
        kind: PathKind::Quic,
    })
}

#[derive(Clone)]
pub struct Dialer {
    source: Option<Ipv4Addr>,
    interface: Option<u32>,
    tcp: TlsConnector,
    trust: Trust,
    quic: Option<quinn::ClientConfig>,
    https: Option<Https>,
}

#[derive(Clone)]
struct Https {
    name: String,
    pool: crate::https::Pool,
}

fn client_tls(dir: &Path, alpn: &[u8]) -> Result<(Arc<ClientConfig>, Arc<WebPkiServerVerifier>)> {
    let id = Identity::load(dir)?;
    let provider = provider();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(id.roots), provider.clone())
            .build()?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_webpki_verifier(verifier.clone())
        .with_client_auth_cert(id.chain, id.key)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_early_data = false;
    config.resumption = Resumption::disabled();
    Ok((Arc::new(config), verifier))
}

pub(crate) fn datagram_client(dir: &Path, server: SocketAddr) -> Result<(Endpoint, Trust)> {
    let (tls, verifier) = client_tls(dir, DATAGRAM_ALPN)?;
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport(false, true));
    let bind = if server.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let mut endpoint = Endpoint::client(bind)?;
    endpoint.set_default_client_config(config);
    Ok((
        endpoint,
        Trust::Server(verifier, ServerName::try_from(NAME)?),
    ))
}

pub(crate) async fn dial_datagram(
    endpoint: &Endpoint,
    addr: SocketAddr,
    trust: Trust,
) -> Result<(Connection, Peer)> {
    let conn = endpoint.connect(addr, NAME)?.await?;
    let peer = datagram_identity(&conn, trust)?;
    Ok((conn, peer))
}

fn select_interface(socket: &socket2::SockRef<'_>, index: Option<u32>) -> io::Result<()> {
    let Some(index) = index else { return Ok(()) };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF};
        let bytes = index.to_be_bytes();
        // SAFETY: socket is borrowed for this call and the buffer is exactly
        // the four bytes in network byte order required by IP_UNICAST_IF.
        let rc = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                IPPROTO_IP,
                IP_UNICAST_IF,
                bytes.as_ptr(),
                4,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let id = std::num::NonZeroU32::new(index).ok_or(io::ErrorKind::InvalidInput)?;
        // Only this socket is affected. Do not retry without the requested binding.
        socket.bind_device_by_index_v4(Some(id))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (socket, index);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported interface selection",
        ))
    }
}
impl Dialer {
    pub fn bind_source(&mut self, source: Ipv4Addr, interface: Option<u32>) {
        self.source = Some(source);
        self.interface = interface;
    }
    async fn tcp_connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let Some(source) = self.source else {
            return TcpStream::connect(addr).await;
        };
        let socket = tokio::net::TcpSocket::new_v4()?;
        select_interface(&socket2::SockRef::from(&socket), self.interface)?;
        socket.bind(SocketAddr::from((source, 0)))?;
        socket.connect(addr).await
    }

    pub fn new(dir: &Path, https: Option<String>) -> Result<Self> {
        Self::build(dir, https, false)
    }

    pub fn personal(dir: &Path, https: Option<String>) -> Result<Self> {
        Self::build(dir, https, true)
    }

    fn build(dir: &Path, https: Option<String>, personal: bool) -> Result<Self> {
        if let Some(name) = https {
            let (tls, verifier) = client_tls(dir, b"h2")?;
            return Ok(Self {
                tcp: TlsConnector::from(tls),
                source: None,
                interface: None,
                quic: None,
                trust: Trust::Server(verifier, ServerName::try_from(name.clone())?),
                https: Some(Https {
                    name,
                    pool: if personal {
                        crate::https::Pool::personal()
                    } else {
                        crate::https::Pool::default()
                    },
                }),
            });
        }
        let (tls, verifier) = client_tls(dir, ALPN)?;
        let mut quic = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls.clone())?));
        quic.transport_config(transport(false, false));
        Ok(Self {
            tcp: TlsConnector::from(tls),
            source: None,
            interface: None,
            quic: Some(quic),
            trust: Trust::Server(verifier, ServerName::try_from(NAME)?),
            https: None,
        })
    }

    /// The client must send the first frame and wait for application-level
    /// acceptance. TLS client completion alone does not prove authorization.
    pub async fn dial(&self, addr: SocketAddr, kind: PathKind) -> Result<Link> {
        ensure!(
            self.https.is_some() == (kind == PathKind::H2),
            "mixed transport policy"
        );
        match kind {
            PathKind::H2 => {
                let h = self.https.as_ref().context("HTTPS name required")?;
                h.pool
                    .open(addr, &h.name, async {
                        let socket = self.tcp_connect(addr).await?;
                        socket.set_nodelay(true)?;
                        let name = ServerName::try_from(h.name.clone())?;
                        let stream = self.tcp.connect(name, socket).await?;
                        let (_, tls) = stream.get_ref();
                        ensure!(tls.alpn_protocol() == Some(b"h2"), "HTTP/2 required");
                        let chain = verified_chain(tls.peer_certificates())?;
                        let peer = self.trust.clone().peer(chain)?;
                        Ok((stream, peer))
                    })
                    .await
            }
            PathKind::Tcp => {
                let socket = self.tcp_connect(addr).await?;
                socket.set_nodelay(true)?;
                let stream = self
                    .tcp
                    .connect(ServerName::try_from(NAME)?, socket)
                    .await?;
                let (_, tls) = stream.get_ref();
                let peer = authenticated_peer(tls.alpn_protocol(), tls.peer_certificates())?;
                Ok(tcp_link(stream, self.trust.clone().peer(peer)?))
            }
            PathKind::Quic => {
                let local = if addr.is_ipv4() {
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                } else {
                    SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
                };
                let local = self.source.map_or(local, |ip| SocketAddr::from((ip, 0)));
                let endpoint = stream_endpoint(local, None, self.interface)?;
                let conn = endpoint
                    .connect_with(self.quic.clone().context("QUIC disabled")?, addr, NAME)?
                    .await?;
                quic_link(endpoint, conn, self.trust.clone()).await
            }
        }
    }
}

fn verified_chain(chain: Option<&[CertificateDer<'_>]>) -> Result<Vec<CertificateDer<'static>>> {
    let chain = chain
        .filter(|c| !c.is_empty())
        .context("missing peer identity")?;
    Ok(chain
        .iter()
        .cloned()
        .map(CertificateDer::into_owned)
        .collect())
}

fn handshake(
    slots: &Arc<Semaphore>,
    tx: &mpsc::Sender<Link>,
    work: impl Future<Output = Result<Link>> + Send + 'static,
) {
    let admissions = tx.clone();
    start_setup(slots, tx, async move {
        let _ = admissions.try_send(work.await?);
        Ok(())
    });
}

fn start_setup(
    slots: &Arc<Semaphore>,
    tx: &mpsc::Sender<Link>,
    work: impl Future<Output = Result<()>> + Send + 'static,
) {
    let Ok(permit) = slots.clone().try_acquire_owned() else {
        return;
    };
    let tx = tx.clone();
    tokio::spawn(async move {
        let _permit = permit;
        tokio::select! {
            _ = tx.closed() => {}
            // Treat rejection and timeout as local to this connection. Avoid
            // reflecting peer-supplied certificate details into logs.
            done = timeout(HANDSHAKE_TIMEOUT, work) => {
                match done{
                    Ok(Ok(()))=>{},
                    Ok(Err(e))=>crate::diag::emit("handshake",&e),
                    Err(e)=>crate::diag::emit("handshake",&e.into()),
                }
            }
        }
    });
}

type ClientVerifier = Arc<dyn ClientCertVerifier>;
fn server_tls(
    dir: &Path,
    alpn: &[u8],
    local_name: Option<&str>,
) -> Result<(Arc<ServerConfig>, ClientVerifier)> {
    let id = Identity::load(dir)?;
    let provider = provider();
    let roots = Arc::new(id.roots);
    // A personal service must not open a listener with the wrong deployment
    // identity. Verify the very same chain that will be used in the handshake.
    if let Some(name) = local_name {
        let verifier =
            WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone()).build()?;
        verifier.verify_server_cert(
            &id.chain[0],
            &id.chain[1..],
            &ServerName::try_from(name)?,
            &[],
            UnixTime::now(),
        )?;
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone()).build()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier.clone())
        .with_single_cert(id.chain, id.key)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok((Arc::new(config), verifier))
}

pub(crate) fn datagram_server(dir: &Path, addr: SocketAddr) -> Result<(Endpoint, Trust)> {
    let (tls, verifier) = server_tls(dir, DATAGRAM_ALPN, None)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(transport(true, true));
    config.migration(false);
    Ok((Endpoint::server(config, addr)?, Trust::Client(verifier)))
}

pub async fn listen(
    dir: &Path,
    addr: SocketAddr,
    tx: mpsc::Sender<Link>,
    https_name: Option<String>,
    allow: crate::policy::Policy,
    peer_ip: Option<Ipv4Addr>,
) -> Result<()> {
    if let Some(name) = https_name {
        let (tls, verifier) = server_tls(dir, b"h2", peer_ip.map(|_| name.as_str()))?;
        let acceptor = TlsAcceptor::from(tls);
        let listener = TcpListener::bind(addr).await?;
        let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        // Allow replacement carriers to overlap old ones during recovery.
        // Stream admission and active sessions have their own global limits.
        let carriers = Arc::new(Semaphore::new(MAX_HANDSHAKES * 2));
        eprintln!("server ready");
        loop {
            let incoming = tokio::select! {
                _=tx.closed()=>return Ok(()),
                incoming=listener.accept()=>incoming,
            };
            let (socket, remote) = match incoming {
                Ok(pair) => pair,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e.into()),
            };
            if peer_ip.is_some_and(|ip| remote.ip() != ip) {
                continue;
            }
            let acceptor = acceptor.clone();
            let allow = allow.clone();
            let name = name.clone();
            let admissions = tx.clone();
            let verifier = verifier.clone();
            let carriers = carriers.clone();
            start_setup(&slots, &tx, async move {
                socket.set_nodelay(true)?;
                let stream = acceptor.accept(socket).await?;
                let (_, tls) = stream.get_ref();
                ensure!(
                    tls.alpn_protocol() == Some(b"h2") && tls.server_name() == Some(name.as_str()),
                    "wrong service"
                );
                let chain = verified_chain(tls.peer_certificates())?;
                let peer = Trust::Client(verifier).peer(chain)?;
                ensure!(allow.admit(&peer.leaf).await, "device not allowed");
                let carrier = carriers.try_acquire_owned()?;
                crate::https::accept(
                    stream,
                    peer,
                    name,
                    allow,
                    admissions,
                    carrier,
                    peer_ip.map(|_| addr.port()),
                )
                .await
            });
        }
    }
    let (tls, verifier) = server_tls(dir, ALPN, peer_ip.map(|_| NAME))?;
    let acceptor = TlsAcceptor::from(tls.clone());
    let mut quic = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    quic.transport_config(transport(true, false));
    if peer_ip.is_some() {
        quic.migration(false);
    }
    let tcp = TcpListener::bind(addr).await?;
    let udp = stream_endpoint(tcp.local_addr()?, Some(quic), None)?;
    eprintln!("server ready");
    let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    loop {
        tokio::select! {
            _ = tx.closed() => return Ok(()),
            accepted = tcp.accept() => {
                let (socket, remote) = match accepted {
                    Ok(pair) => pair,
                    Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => continue,
                    Err(e) => return Err(e.into()),
                };
                if peer_ip.is_some_and(|ip|remote.ip()!=ip){continue;}
            let acceptor = acceptor.clone();
                let trust=Trust::Client(verifier.clone());
                handshake(&slots, &tx, async move {
                    socket.set_nodelay(true)?;
                    let stream = acceptor.accept(socket).await?;
                    let (_, tls) = stream.get_ref();
                    let peer = authenticated_peer(tls.alpn_protocol(), tls.peer_certificates())?;
                    Ok(tcp_link(stream,trust.peer(peer)?))
                });
            }
            incoming = udp.accept() => {
                let pending = incoming.context("QUIC endpoint closed")?;
                if peer_ip.is_some_and(|ip|pending.remote_address().ip()!=ip){pending.ignore();continue;}
                let endpoint = udp.clone();
                let trust=Trust::Client(verifier.clone());
                handshake(&slots, &tx, async move {
                    quic_link(endpoint, pending.await?,trust).await
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn local_interface_is_explicit() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = socket2::SockRef::from(&sock);
        assert!(select_interface(&fd, Some(0)).is_err());
        assert!(select_interface(&fd, Some(u32::MAX)).is_err());
        select_interface(&fd, None).unwrap();
    }
    #[test]
    fn link_requires_negotiated_alpn_and_leaf() {
        let chain = [
            CertificateDer::from(vec![1, 2]),
            CertificateDer::from(vec![3, 4]),
        ];
        assert!(authenticated_peer(None, Some(&chain)).is_err());
        assert!(authenticated_peer(Some(b"other"), Some(&chain)).is_err());
        assert!(authenticated_peer(Some(ALPN), None).is_err());
        assert!(authenticated_peer(Some(ALPN), Some(&[])).is_err());
        assert_eq!(
            authenticated_peer(Some(ALPN), Some(&chain)).unwrap()[0].as_ref(),
            [1, 2]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn active_certificate_check_is_periodic_and_terminal() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let checks = AtomicUsize::new(0);
        let start = tokio::time::Instant::now();
        let _error = expired(Arc::new(move || {
            ensure!(checks.fetch_add(1, Ordering::SeqCst) == 0, "expired");
            Ok(())
        }))
        .await;
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test]
    async fn pending_handshakes_are_bounded_and_cancelled_on_shutdown() {
        let slots = Arc::new(Semaphore::new(1));
        let (tx, rx) = mpsc::channel(1);
        handshake(&slots, &tx, std::future::pending());
        assert_eq!(slots.available_permits(), 0);
        let (admitted, rejected) = tokio::sync::oneshot::channel();
        handshake(&slots, &tx, async move {
            let _ = admitted.send(());
            std::future::pending().await
        });
        assert!(rejected.await.is_err());
        drop(rx);
        let permit = timeout(Duration::from_secs(1), slots.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
        assert_eq!(slots.available_permits(), 1);
    }
}
