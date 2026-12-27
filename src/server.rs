use crate::{
    policy::Policy,
    transport,
    wire::{self, Control, Event, Id, Offer, Profile, State},
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, Semaphore},
    time::timeout,
};

struct Entry {
    peer: Vec<u8>,
    offers: mpsc::Sender<Offer>,
}
type Sessions = Arc<Mutex<HashMap<Id, Entry>>>;
const GRACE: Duration = Duration::from_secs(12);
const MAX_SESSIONS: usize = 32;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
static PEAK: AtomicUsize = AtomicUsize::new(0);
static FULL: AtomicUsize = AtomicUsize::new(0);
static OPENED: AtomicUsize = AtomicUsize::new(0);
#[derive(Clone, Copy)]
pub(crate) enum Backend {
    Fixed(SocketAddr),
    Personal(SocketAddr, std::net::Ipv4Addr),
    Test(std::net::Ipv4Addr),
}
impl Backend {
    fn peer(self) -> Option<std::net::Ipv4Addr> {
        match self {
            Self::Personal(_, ip) | Self::Test(ip) => Some(ip),
            Self::Fixed(_) => None,
        }
    }
    fn permits(self, all: usize, device: usize) -> bool {
        match self {
            Self::Test(_) => all < 2,
            Self::Personal(_, _) => {
                all < crate::personal::REMOTE_SESSIONS && device < crate::personal::REMOTE_SESSIONS
            }
            Self::Fixed(_) => all < MAX_SESSIONS && device < 24,
        }
    }
}

// A cancelled session must not make a truncated request look like an orderly
// EOF to a loopback service. The wire protocol alone authorizes a clean FIN.
struct Target {
    stream: TcpStream,
    complete: bool,
}
impl Drop for Target {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.stream.set_zero_linger();
        }
    }
}

async fn session(
    offer: Offer,
    inbox: mpsc::Receiver<Offer>,
    target: Backend,
    profile: Profile,
) -> Result<()> {
    match target {
        Backend::Personal(addr, _) | Backend::Fixed(addr) => {
            let mut target = Target {
                stream: timeout(Duration::from_secs(3), TcpStream::connect(addr)).await??,
                complete: false,
            };
            target.stream.set_nodelay(true)?;
            pump(offer, inbox, &mut target.stream, profile).await?;
            target.complete = true;
        }
        Backend::Test(_) => {
            let (mut channel, app) = tokio::io::duplex(256 * 1024);
            timeout(Duration::from_secs(150), async {
                tokio::try_join!(
                    pump(offer, inbox, &mut channel, profile),
                    crate::bench::respond(app)
                )
            })
            .await??;
        }
    }
    Ok(())
}
async fn pump(
    mut offer: Offer,
    mut inbox: mpsc::Receiver<Offer>,
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    profile: Profile,
) -> Result<()> {
    let mut state = State::default();
    loop {
        (offer.link.verify)()?;
        state.commit(offer.ack)?;
        let epoch = offer.epoch;
        if let Ok(Ok(())) = timeout(Duration::from_secs(2), offer.confirm(state.next)).await {
            eprintln!("accepted path={} epoch={epoch}", offer.link.kind.name());
            match wire::relay(
                stream,
                offer.link,
                &mut state,
                profile,
                Control::Server(&mut inbox, epoch),
            )
            .await?
            {
                Event::Complete => {
                    return Ok(());
                }
                Event::Attach(next) => {
                    offer = next;
                    continue;
                }
                Event::Lost if state.complete() => {
                    return Ok(());
                }
                Event::Lost => {}
                Event::Switch => bail!("unexpected switch"),
            }
        }
        offer = timeout(GRACE, async {
            loop {
                let next = inbox.recv().await.context("session expired")?;
                if state.may_attach(&next, epoch) {
                    return Ok::<_, anyhow::Error>(next);
                }
            }
        })
        .await
        .context("recovery deadline")??;
    }
}
async fn dispatch(
    link: transport::Link,
    table: Sessions,
    allow: Policy,
    target: Backend,
    profile: Profile,
) -> Result<()> {
    let offer = timeout(Duration::from_secs(4), Offer::accept(link)).await??;
    let id = offer.id;
    ensure!(allow.admit(&offer.link.peer).await, "device denied");
    (offer.link.verify)()?;
    let peer = offer.link.peer.clone();
    let inbox = {
        let mut sessions = table.lock().unwrap();
        if offer.epoch != 0 {
            let live = sessions.get(&id).context("unknown session")?;
            ensure!(live.peer == peer, "wrong session owner");
            return live
                .offers
                .try_send(offer)
                .map_err(|_| anyhow::anyhow!("session busy"));
        }
        ensure!(
            offer.ack == 0 && !sessions.contains_key(&id),
            "invalid new session"
        );
        let count = sessions.values().filter(|s| s.peer == peer).count();
        if !target.permits(sessions.len(), count) {
            if matches!(target, Backend::Personal(..)) {
                FULL.fetch_add(1, Relaxed);
            }
            bail!("session limit");
        }
        if matches!(target, Backend::Personal(..)) {
            PEAK.fetch_max(sessions.len() + 1, Relaxed);
            OPENED.fetch_add(1, Relaxed);
        }
        let (offers, inbox) = mpsc::channel(2);
        sessions.insert(
            id,
            Entry {
                peer: peer.clone(),
                offers,
            },
        );
        inbox
    };
    tokio::spawn(async move {
        // A revocation drops both endpoints, the mailbox and all cached records.
        let result = tokio::select! {
         biased;
         _=allow.revoked(&peer)=>Err(anyhow::anyhow!("device revoked or policy unavailable")),
         result=session(offer,inbox,target,profile)=>result,
        };
        table.lock().unwrap().remove(&id);
        if let Err(e) = result {
            crate::diag::emit("session", &e)
        }
    });
    Ok(())
}
pub async fn run(
    listen: SocketAddr,
    target: Backend,
    identity: PathBuf,
    allow: PathBuf,
    profile: Profile,
    https_name: Option<String>,
) -> Result<()> {
    let allow = Policy::new(allow)?;
    let sessions = Sessions::default();
    let slots = Arc::new(Semaphore::new(32));
    let (send, mut recv) = mpsc::channel(32);
    let listening = transport::listen(
        &identity,
        listen,
        send,
        https_name,
        allow.clone(),
        target.peer(),
    );
    tokio::pin!(listening);
    // One bounded aggregate per active minute. No session IDs or destinations.
    let mut summary = tokio::time::interval(Duration::from_secs(60));
    summary.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
         _=summary.tick(),if matches!(target,Backend::Personal(..))=>{
             let table=sessions.lock().unwrap();
             let active=table.len();
             let peak=PEAK.swap(active,Relaxed);
             let opened=OPENED.swap(0,Relaxed);
             let refused=FULL.swap(0,Relaxed);
             drop(table);
             if peak>0 || refused>0{
                 eprintln!("event=admission_summary active={active} peak={peak} opened={opened} refused={refused}");
             }
         }
         result=&mut listening=>return result,
         Some(link)=recv.recv()=>{
          let Ok(permit)=slots.clone().try_acquire_owned() else{continue};
          let table=sessions.clone();
          let allow=allow.clone();
          tokio::spawn(async move{
            let _guard=permit;
            if let Err(e)=dispatch(link,table,allow,target,profile).await{
             crate::diag::emit("admission",&e);
            }
          });
         }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{Link, PathKind};
    use tokio::io::{empty, sink};

    // Model the post-mTLS boundary using two opaque, pre-authenticated
    // identities. Real certificate validation runs separately in the VM.
    #[test]
    fn a_single_device_cannot_exhaust_the_session_table() {
        let fixed = Backend::Fixed("127.0.0.1:8000".parse().unwrap());
        assert!(!fixed.permits(24, 24));
        assert!(fixed.permits(31, 0));
        assert!(!fixed.permits(32, 0));
        assert!(!Backend::Test(std::net::Ipv4Addr::LOCALHOST).permits(2, 0));
    }
    #[test]
    fn browser_quota_leaves_room_for_recovery() {
        let address = "127.0.0.1:8080".parse().unwrap();
        let site = Backend::Personal(address, std::net::Ipv4Addr::LOCALHOST);
        let n = crate::personal::LOCAL_SESSIONS;
        assert!(site.permits(n + 63, n + 63));
        assert!(!site.permits(n + 64, n + 64));
        assert!(!site.permits(n + 64, 1));
        assert!(!Backend::Fixed(address).permits(24, 24));
    }
    fn offer(id: Id, leaf: u8, epoch: u64) -> Link {
        let mut request = Vec::from(&b"OL01"[..]);
        request.extend_from_slice(&id);
        request.extend_from_slice(&epoch.to_be_bytes());
        request.extend_from_slice(&0u64.to_be_bytes());
        Link {
            reader: Box::new(std::io::Cursor::new(request)),
            writer: Box::new(sink()),
            peer: vec![leaf],
            verify: std::sync::Arc::new(|| Ok(())),
            rtt: None,
            quic_feedback: None,
            kind: PathKind::Tcp,
        }
    }
    #[tokio::test]
    async fn same_ca_does_not_imply_same_session_owner() {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!("onelink-{:x}", u128::from_be_bytes(nonce)));
        std::fs::create_dir(&dir).unwrap();
        let dir = Arc::new(dir);
        for (name, body) in [("a.pem", "AQ=="), ("b.pem", "Ag==")] {
            std::fs::write(
                dir.join(name),
                format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"),
            )
            .unwrap();
        }
        let table = Sessions::default();
        let (offers, mut inbox) = mpsc::channel(2);
        let id = [0x45; 32];
        table.lock().unwrap().insert(
            id,
            Entry {
                peer: vec![1],
                offers,
            },
        );
        let policy = Policy::new(dir.as_ref().clone()).unwrap();
        let check = |l| {
            dispatch(
                l,
                table.clone(),
                policy.clone(),
                Backend::Fixed("127.0.0.1:0".parse().unwrap()),
                Profile::Balanced,
            )
        };
        assert!(policy.permits(&[2]));
        assert!(check(offer(id, 2, 1)).await.is_err());
        assert!(check(offer(id, 1, 0)).await.is_err());
        assert!(check(offer([0; 32], 1, 1)).await.is_err());
        assert!(inbox.try_recv().is_err());
        check(offer(id, 1, 1)).await.unwrap();
        assert_eq!(inbox.try_recv().unwrap().epoch, 1);
        std::fs::remove_file(dir.join("a.pem")).unwrap();
        assert!(check(offer(id, 1, 2)).await.is_err());
        assert!(inbox.try_recv().is_err());
        std::fs::remove_file(dir.join("b.pem")).unwrap();
        std::fs::remove_dir(dir.as_ref()).unwrap();
    }
    #[tokio::test]
    async fn truncated_session_header_fails_closed() {
        let mut link = offer([1; 32], 1, 1);
        link.reader = Box::new(empty());
        assert!(Offer::accept(link).await.is_err());
    }
}
