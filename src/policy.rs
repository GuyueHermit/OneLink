//! The mTLS verifier establishes certificate validity. This module answers
//! a different question: is this exact leaf still authorized for this service?
use anyhow::{ensure, Context, Result};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{watch, Mutex},
    time::{sleep, timeout, Instant},
};

const MAX_FILES: usize = 128;
const MAX_PEM: u64 = 32 * 1024;
const POLL: Duration = Duration::from_millis(180);
const MAX_AGE: Duration = Duration::from_millis(900);

type Leaf = Vec<u8>;
// A grant survives re-scans but never survives its removal and re-addition.
type Grant = Arc<()>;
struct Snapshot {
    valid_until: Instant,
    grants: HashMap<Leaf, Grant>,
}
impl Snapshot {
    fn replace(&mut self, leaves: HashSet<Leaf>) {
        let reuse = Instant::now() < self.valid_until;
        self.grants = leaves
            .into_iter()
            .map(|leaf| {
                let grant = if reuse {
                    self.grants.remove(&leaf).unwrap_or_default()
                } else {
                    Arc::new(())
                };
                (leaf, grant)
            })
            .collect();
        self.valid_until = Instant::now() + MAX_AGE;
    }
    fn grant(&self, leaf: &[u8]) -> Option<Grant> {
        if self.valid_until <= Instant::now() {
            return None;
        }
        self.grants.get(leaf).cloned()
    }
}
fn parse(buf: &[u8]) -> Result<Leaf> {
    let text = std::str::from_utf8(buf)?.trim();
    ensure!(
        text.starts_with("-----BEGIN CERTIFICATE-----")
            && text.ends_with("-----END CERTIFICATE-----")
            && text.matches("-----BEGIN ").count() == 1
            && text.matches("-----END ").count() == 1,
        "expected exactly one PEM leaf"
    );
    let cert = CertificateDer::from_pem_slice(buf)?;
    ensure!(!cert.is_empty(), "empty leaf");
    Ok(cert.as_ref().to_vec())
}
fn read(dir: &Path) -> Result<HashSet<Leaf>> {
    crate::local_files::directory(dir)?;
    let mut leaves = HashSet::new();
    let mut count = 0;
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        if !path.extension().is_some_and(|x| x == "pem") {
            continue;
        }
        count += 1;
        ensure!(
            count <= MAX_FILES && item.file_type()?.is_file(),
            "invalid policy entry or capacity exceeded"
        );
        let mut bytes = Vec::new();
        crate::local_files::open(&path, false)?
            .take(MAX_PEM + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_PEM, "oversized policy entry");
        leaves.insert(parse(&bytes)?);
    }
    Ok(leaves)
}

struct Inner {
    dir: PathBuf,
    tx: watch::Sender<Snapshot>,
    gate: Mutex<()>,
}
#[derive(Clone)]
pub struct Policy(Arc<Inner>);
impl Policy {
    pub fn new(dir: PathBuf) -> Result<Self> {
        let leaves = read(&dir).context("read device allowlist")?;
        let mut initial = Snapshot {
            grants: HashMap::new(),
            valid_until: Instant::now(),
        };
        initial.replace(leaves);
        let (tx, _) = watch::channel(initial);
        let policy = Self(Arc::new(Inner {
            dir,
            tx,
            gate: Mutex::new(()),
        }));
        let weak = Arc::downgrade(&policy.0);
        tokio::spawn(async move {
            loop {
                sleep(POLL).await;
                let Some(inner) = weak.upgrade() else { return };
                Self(inner).refresh().await;
            }
        });
        Ok(policy)
    }
    async fn refresh(&self) {
        // Serialize reads to prevent a slow, older scan overriding a revocation.
        // The permit remains held while blocked. Snapshot expiry is independent.
        let _guard = self.0.gate.lock().await;
        let dir = self.0.dir.clone();
        let began = Instant::now();
        let leaves = match tokio::task::spawn_blocking(move || read(&dir)).await {
            Ok(Ok(snapshot)) if began.elapsed() < MAX_AGE => snapshot,
            _ => HashSet::new(),
        };
        self.0.tx.send_modify(|s| s.replace(leaves));
    }
    pub fn permits(&self, peer: &[u8]) -> bool {
        self.0.tx.borrow().grant(peer).is_some()
    }
    pub async fn admit(&self, peer: &[u8]) -> bool {
        timeout(MAX_AGE, self.refresh()).await.is_ok() && self.permits(peer)
    }
    pub async fn revoked(&self, peer: &[u8]) {
        let mut rx = self.0.tx.subscribe();
        let Some(initial) = rx.borrow_and_update().grant(peer) else {
            return;
        };
        loop {
            let expiry = {
                let s = rx.borrow_and_update();
                let Some(grant) = s.grant(peer) else { return };
                if !Arc::ptr_eq(&grant, &initial) {
                    return;
                }
                s.valid_until
            };
            if !matches!(
                tokio::time::timeout_at(expiry, rx.changed()).await,
                Ok(Ok(()))
            ) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_rejects_ambiguous_or_malformed_files() {
        let cert = "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n";
        assert_eq!(parse(cert.as_bytes()).unwrap(), [1u8]);
        assert!(parse(format!("{cert}{cert}").as_bytes()).is_err());
        assert!(parse(b"").is_err());
        assert!(parse(b"garbage").is_err());
    }
    #[test]
    fn reissue_is_a_new_grant() {
        let mut s = Snapshot {
            valid_until: Instant::now(),
            grants: HashMap::new(),
        };
        let leaf = vec![1, 2];
        let keys = HashSet::from([leaf.clone()]);
        s.replace(keys.clone());
        let grant = s.grant(&leaf).unwrap();
        s.replace(keys.clone());
        assert!(Arc::ptr_eq(&grant, &s.grant(&leaf).unwrap()));
        s.replace(HashSet::new());
        assert!(s.grant(&leaf).is_none());
        s.replace(keys);
        assert!(!Arc::ptr_eq(&grant, &s.grant(&leaf).unwrap()));
        s.valid_until = Instant::now();
        assert!(s.grant(&leaf).is_none());
    }
}
