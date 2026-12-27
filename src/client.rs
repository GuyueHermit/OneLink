use crate::{
    transport::{Dialer, Link, PathKind},
    wire::{self, Control, Event, Profile, State},
    Mode,
};
use anyhow::{bail, ensure, Result};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{watch, Semaphore},
    time::{sleep, timeout, timeout_at, Instant},
};

#[derive(Default, Clone, Copy)]
struct Sample {
    setup_ms: f64,
    rate: f64,
    failures: u32,
    seen: bool,
}
impl Sample {
    fn score(self, profile: Profile) -> f64 {
        let (delay, throughput) = match profile {
            Profile::Interactive => (2.0, 0.25),
            Profile::Browser | Profile::Balanced | Profile::Adaptive => (1.0, 1.0),
            Profile::Bulk => (0.25, 2.0),
        };
        self.setup_ms * delay - throughput * 20. * self.rate.ln_1p() + 500. * self.failures as f64
    }
    fn success(&mut self, ms: f64) {
        self.setup_ms = if self.seen {
            0.75 * self.setup_ms + 0.25 * ms
        } else {
            ms
        };
        self.seen = true;
        self.failures = self.failures.saturating_sub(1)
    }
    fn finish(&mut self, bytes: u64, elapsed: Duration, failed: bool) {
        if failed {
            self.failures = (self.failures + 1).min(8)
        }
        if bytes >= 256 * 1024 {
            let rate = bytes as f64 * 8e-6 / elapsed.as_secs_f64().max(0.001);
            self.rate = if self.rate > 0. {
                self.rate * 0.75 + rate * 0.25
            } else {
                rate
            }
        }
    }
}
#[derive(Default)]
struct History {
    paths: [Sample; 3],
    sessions: u64,
}
impl History {
    fn sample(&mut self, k: PathKind) -> &mut Sample {
        &mut self.paths[match k {
            PathKind::Quic => 0,
            PathKind::Tcp => 1,
            PathKind::H2 => 2,
        }]
    }
    fn choose(&mut self, profile: Profile) -> PathKind {
        self.sessions = self.sessions.wrapping_add(1);
        let [q, t, _] = self.paths;
        let best =
            if q.failures > 0 && !t.seen || t.seen && t.score(profile) + 5. < q.score(profile) {
                PathKind::Tcp
            } else {
                PathKind::Quic
            };
        if self.sessions == 2 && q.seen && !t.seen
            || self.sessions.is_multiple_of(16) && best == PathKind::Quic
        {
            PathKind::Tcp
        } else if self.sessions.is_multiple_of(16) {
            PathKind::Quic
        } else {
            best
        }
    }
}
struct Settings {
    dialer: Dialer,
    addr: SocketAddr,
    mode: Mode,
    profile: Profile,
    history: Mutex<History>,
}
impl Settings {
    fn auto(&self, profile: Profile) -> PathKind {
        self.history.lock().unwrap().choose(profile)
    }
    /// A brand new stream gets one eligible alternate. An already confirmed
    /// stream can wait for the network to return, but only within its lease.
    async fn connect(&self, preferred: PathKind, auto: bool, resuming: bool) -> Result<Link> {
        let mut kind = preferred;
        let mut round = 0u32;
        loop {
            let ms = if resuming {
                if auto {
                    800
                } else {
                    1200
                }
            } else if auto && round == 0 {
                650
            } else {
                3000
            };
            let result =
                timeout(Duration::from_millis(ms), self.dialer.dial(self.addr, kind)).await;
            match result {
                Ok(Ok(link)) => return Ok(link),
                Ok(Err(err)) if !route_unavailable(&err) => return Err(err),
                missing => {
                    self.history
                        .lock()
                        .unwrap()
                        .sample(kind)
                        .finish(0, Duration::ZERO, true);
                    if !resuming && (!auto || round != 0) {
                        return missing?;
                    }
                    if auto {
                        eprintln!("carrier unavailable, retrying authenticated alternative");
                        kind = kind.other();
                    }
                    // The outer deadline also cancels an in-progress dial or sleep.
                    if !auto || round > 0 {
                        let backoff = 80u64 << round.min(2);
                        let mut salt = [0u8; 1];
                        let _ = getrandom::fill(&mut salt);
                        sleep(Duration::from_millis(backoff + u64::from(salt[0] % 51))).await;
                    }
                    round = round.saturating_add(1);
                }
            }
        }
    }
}
// Limit concurrent setup, independently of long-lived connections. Leave
// room in the 32-slot handshake pool for interrupted streams to reattach.
static NEW_CONNECTIONS: Semaphore = Semaphore::const_new(20);
static REATTACH: Semaphore = Semaphore::const_new(8);
async fn admission(
    profile: Profile,
    epoch: u64,
) -> Result<Option<tokio::sync::SemaphorePermit<'static>>> {
    if !matches!(profile, Profile::Browser) {
        return Ok(None);
    }
    let slots = if epoch == 0 {
        &NEW_CONNECTIONS
    } else {
        &REATTACH
    };
    Ok(Some(slots.acquire().await?))
}
const RECOVERY: Duration = Duration::from_secs(8);
fn route_unavailable(e: &anyhow::Error) -> bool {
    // No string matching, TLS alerts, application-level denials, invalid
    // certificates and uncertain OPEN/RESUME acknowledgements are terminal.
    e.downcast_ref::<std::io::Error>().is_some_and(|io| {
        matches!(
            io.kind(),
            std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::AddrNotAvailable
        )
    }) || matches!(
        e.downcast_ref::<quinn::ConnectionError>(),
        Some(quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset)
    )
}
#[derive(Default)]
struct Losses(u8);
impl Losses {
    fn observe(&mut self, stalled: bool) -> Result<()> {
        if stalled {
            self.0 = self.0.saturating_add(1);
        } else {
            self.0 = 0;
        }
        ensure!(self.0 < 4, "repeated recovery without progress");
        Ok(())
    }
}

pub(crate) async fn measurement(
    socket: &mut tokio::io::DuplexStream,
    dialer: Dialer,
    addr: SocketAddr,
    mode: Mode,
    forced: watch::Receiver<Option<PathKind>>,
) -> Result<()> {
    session(
        socket,
        Arc::new(Settings {
            dialer,
            addr,
            mode,
            profile: Profile::Balanced,
            history: Mutex::default(),
        }),
        forced,
    )
    .await
}

async fn session(
    socket: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    cfg: Arc<Settings>,
    mut forced: watch::Receiver<Option<PathKind>>,
) -> Result<()> {
    let mut losses = Losses::default();
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| anyhow::anyhow!("OS RNG unavailable"))?;
    let mut epoch = 0u64;
    let mut state = State::default();
    let mut owner: Option<Vec<u8>> = None;
    let mut preferred = match cfg.mode {
        Mode::Tcp => PathKind::Tcp,
        Mode::Quic => PathKind::Quic,
        Mode::H2 => PathKind::H2,
        Mode::Auto => cfg.auto(cfg.profile),
    };
    loop {
        let prior = state.checkpoint();
        let requested = *forced.borrow_and_update();
        let auto = matches!(cfg.mode, Mode::Auto) && requested.is_none();
        let begin = Instant::now();
        let deadline = begin + RECOVERY;
        let grant = timeout_at(deadline, admission(cfg.profile, epoch)).await??;
        // Queueing time for a local slot is not a network RTT sample.
        let dial_started = Instant::now();
        let mut link = timeout_at(
            deadline,
            cfg.connect(requested.unwrap_or(preferred), auto, epoch > 0),
        )
        .await
        .map_err(|_| anyhow::anyhow!("network recovery deadline reached"))??;
        let kind = link.kind;
        if let Some(cert) = &owner {
            ensure!(
                *cert == link.peer,
                "server identity changed during recovery"
            )
        } else {
            owner = Some(link.peer.clone())
        }
        // Never open a second target if acceptance of the first OPEN is ambiguous.
        let hello_started = Instant::now();
        let ack = timeout_at(
            deadline.min(Instant::now() + Duration::from_secs(3)),
            wire::hello(&mut link, &id, epoch, state.next),
        )
        .await??;
        // OL01 is the first complete round trip measured on this carrier.
        // Do not include dialing, TLS, or any time spent waiting to reconnect.
        link.rtt = Some(hello_started.elapsed());
        state.commit(ack)?;
        drop(grant);
        let setup_ms = dial_started.elapsed().as_secs_f64() * 1e3;
        cfg.history.lock().unwrap().sample(kind).success(setup_ms);
        eprintln!(
            "connected path={} epoch={epoch} setup_ms={setup_ms:.3}",
            kind.name()
        );
        let started = Instant::now();
        let before = state.total;
        let event = wire::relay(
            socket,
            link,
            &mut state,
            cfg.profile,
            Control::Client(&mut forced),
        )
        .await?;
        let lost = matches!(event, Event::Lost) && !state.complete();
        cfg.history.lock().unwrap().sample(kind).finish(
            state.total - before,
            started.elapsed(),
            lost,
        );
        losses.observe(lost && prior == state.checkpoint() && started.elapsed() < RECOVERY)?;
        if lost {
            crate::diag::emit("recovery", &anyhow::anyhow!("carrier interrupted"));
        }
        match event {
            Event::Complete => return Ok(()),
            Event::Lost if state.complete() => return Ok(()),
            Event::Lost => {
                preferred = if auto { kind.other() } else { kind };
                sleep(Duration::from_millis(40)).await;
            }
            Event::Switch => {
                preferred = kind.other();
            }
            Event::Attach(_) => bail!("unexpected inbound offer"),
        }
        epoch = epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("epoch exhausted"))?;
    }
}
pub async fn run(
    listen: SocketAddr,
    addr: SocketAddr,
    dir: PathBuf,
    mode: Mode,
    control: Option<PathBuf>,
    profile: Profile,
    https_name: Option<String>,
) -> Result<()> {
    serve(
        listen,
        addr,
        Dialer::new(&dir, https_name)?,
        mode,
        control,
        profile,
    )
    .await
}
pub(crate) async fn serve(
    listen: SocketAddr,
    addr: SocketAddr,
    dialer: Dialer,
    mode: Mode,
    control: Option<PathBuf>,
    profile: Profile,
) -> Result<()> {
    let cfg = Arc::new(Settings {
        dialer,
        addr,
        mode,
        profile,
        history: Mutex::default(),
    });
    let listener = TcpListener::bind(listen).await?;
    let (tx, rx) = watch::channel(None);
    if let Some(path) = control {
        let control_tx = tx.clone();
        tokio::spawn(async move {
            loop {
                let requested = match tokio::fs::read_to_string(&path).await {
                    Ok(s) if s.trim() == "tcp" => Some(PathKind::Tcp),
                    Ok(s) if s.trim() == "quic" => Some(PathKind::Quic),
                    _ => None,
                };
                control_tx.send_if_modified(|current| {
                    if *current == requested {
                        false
                    } else {
                        *current = requested;
                        true
                    }
                });
                sleep(Duration::from_millis(20)).await;
            }
        });
    }
    let limit = if matches!(profile, Profile::Browser) {
        crate::personal::LOCAL_SESSIONS
    } else {
        32
    };
    let slots = Arc::new(Semaphore::new(limit));
    eprintln!("client ready");
    loop {
        let (mut socket, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.into()),
        };
        if socket.set_nodelay(true).is_err() {
            let _ = socket.set_zero_linger();
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            crate::diag::emit("local_admission", &anyhow::anyhow!("session limit"));
            // Refusing admission cannot mean a clean application FIN.
            let _ = socket.set_zero_linger();
            continue;
        };
        let cfg = cfg.clone();
        let rx = rx.clone();
        tokio::spawn(async move {
            let _permit = slot;
            if let Err(e) = session(&mut socket, cfg, rx).await {
                // Never report a normal EOF to the application for an incomplete
                // transfer. A FIN is reserved for an authenticated, ordered FIN.
                if socket.set_zero_linger().is_err() {
                    eprintln!("could not request a reset");
                }
                crate::diag::emit("client", &e)
            }
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn browser_recovery_uses_independent_setup_capacity() {
        let mut permits = Vec::new();
        for _ in 0..20 {
            permits.push(admission(Profile::Browser, 0).await.unwrap().unwrap())
        }
        assert!(NEW_CONNECTIONS.try_acquire().is_err());
        assert!(admission(Profile::Browser, 1).await.unwrap().is_some());
        assert!(admission(Profile::Balanced, 0).await.unwrap().is_none());
        permits.pop();
        assert!(NEW_CONNECTIONS.try_acquire().is_ok());
    }
    #[test]
    fn repeated_loss_budget_resets_on_progress() {
        let mut b = Losses::default();
        for _ in 0..3 {
            b.observe(true).unwrap()
        }
        b.observe(false).unwrap();
        for _ in 0..3 {
            b.observe(true).unwrap()
        }
        assert!(b.observe(true).is_err());
    }

    #[test]
    fn only_path_failures_are_retryable() {
        use std::io::{Error, ErrorKind::*};
        for kind in [InvalidData, UnexpectedEof, PermissionDenied, InvalidInput] {
            assert!(!route_unavailable(&Error::from(kind).into()));
        }
        assert!(!route_unavailable(&anyhow::anyhow!("connection refused")));
        for kind in [
            ConnectionRefused,
            TimedOut,
            NetworkUnreachable,
            HostUnreachable,
        ] {
            assert!(route_unavailable(&Error::from(kind).into()));
        }
    }
    #[test]
    fn profile_affects_path_selection() {
        let mut h = History {
            sessions: 3,
            ..Default::default()
        };
        h.sample(PathKind::Quic).success(20.);
        h.sample(PathKind::Tcp).success(60.);
        h.sample(PathKind::Tcp)
            .finish(4_000_000, Duration::from_secs(1), false);
        assert_eq!(h.choose(Profile::Interactive), PathKind::Quic);
        assert_eq!(h.choose(Profile::Bulk), PathKind::Tcp);
        h.sample(PathKind::Tcp).finish(0, Duration::ZERO, true);
        assert_eq!(h.choose(Profile::Bulk), PathKind::Quic);
    }
}
