//! Trust files must live under a trusted parent. Never reopen a checked key
//! by path. Unix also refuses symlinks at open and private keys with links.
use anyhow::{ensure, Result};
use std::{
    fs::{File, Metadata, OpenOptions},
    path::Path,
};

fn check(info: &Metadata, secret: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            info.mode() & 0o022 == 0,
            "trust path writable by another user"
        );
        if secret {
            ensure!(
                info.mode() & 0o077 == 0 && info.nlink() == 1,
                "key.pem requires owner-only permissions and a single link"
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            info.file_attributes() & 0x400 == 0,
            "reparse point in trust path"
        );
    }
    let _ = (info, secret);
    Ok(())
}

pub fn directory(path: &Path) -> Result<()> {
    let m = path.symlink_metadata()?;
    ensure!(m.is_dir(), "trust directory must be a real directory");
    check(&m, false)
}
pub fn open(path: &Path, secret: bool) -> Result<File> {
    let before = path.symlink_metadata()?;
    ensure!(before.is_file(), "regular file required");
    check(&before, secret)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = opts.open(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file() && info.len() <= 256 * 1024,
        "unexpected credential type or file size"
    );
    check(&info, secret)?;
    Ok(file)
}

// A changed trust root, leaf or key invalidates the process. Never combine
// live sessions from one identity with replacement files from another.
fn stamp(dir: &Path) -> Result<[[u8; 32]; 3]> {
    use std::io::Read;
    directory(dir)?;
    let mut out = [[0; 32]; 3];
    for (i, name) in ["ca.pem", "cert.pem", "key.pem"].iter().enumerate() {
        let file = open(&dir.join(name), i == 2)?;
        let mut data = zeroize::Zeroizing::new(Vec::with_capacity(256 * 1024 + 1));
        file.take(256 * 1024 + 1).read_to_end(&mut data)?;
        ensure!(data.len() <= 256 * 1024, "file size");
        out[i].copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &data).as_ref());
    }
    Ok(out)
}
pub async fn guard(
    dir: std::path::PathBuf,
    work: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    use tokio::time::{sleep, timeout, Duration};
    let original = stamp(&dir)?;
    let monitor = async {
        loop {
            sleep(Duration::from_secs(2)).await;
            let path = dir.clone();
            let read = tokio::task::spawn_blocking(move || stamp(&path));
            if !matches!(timeout(Duration::from_secs(2),read).await,Ok(Ok(Ok(new))) if new==original)
            {
                return Err(anyhow::anyhow!("identity changed or unavailable"));
            }
        }
    };
    tokio::select! { biased; r=monitor=>r, r=work=>r }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuse_wrong_kinds_and_oversize() {
        let p = std::env::temp_dir().join(format!("ol-files-{}", std::process::id()));
        let f = File::create_new(&p).unwrap();
        f.set_len(256 * 1024 + 1).unwrap();
        assert!(directory(&p).is_err());
        assert!(open(&p, false).is_err());
        assert!(open(p.parent().unwrap(), false).is_err());
        drop(f);
        std::fs::remove_file(p).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn enforce_owner_only_and_no_links() {
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("ol-perms-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let p = dir.join("key");
        let other = dir.join("link");
        File::create_new(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open(&p, true).is_err() && open(&p, false).is_ok());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(open(&p, true).is_ok());
        symlink(&p, &other).unwrap();
        assert!(open(&other, true).is_err());
        fs::remove_file(&other).unwrap();
        fs::hard_link(&p, &other).unwrap();
        assert!(open(&p, true).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(directory(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
