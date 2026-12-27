//! Companion deployment. Separate entry points keep the existing lab commands
//! private. Neither endpoint accepts a backend address from the remote peer.
use crate::{client, server, transport::Dialer, wire::Profile, Mode};
use anyhow::{ensure, Result};
use clap::Args;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
};

// One browser can keep dozens of active or idle sockets. Leave room on
// the server for previous sessions awaiting their recovery deadline.
pub(crate) const LOCAL_SESSIONS: usize = 192;
pub(crate) const REMOTE_SESSIONS: usize = 256;
#[derive(Args)]
pub struct Server {
    #[arg(long)]
    listen: SocketAddrV4,
    #[arg(long)]
    only_peer: Ipv4Addr,
    /// Fixed loopback service, no target host option.
    #[arg(long,value_parser=clap::value_parser!(u16).range(1024..))]
    backend_port: u16,
    #[arg(long)]
    pub identity: PathBuf,
    #[arg(long)]
    allow: PathBuf,
}

#[derive(Args)]
pub struct Client {
    /// Only 127.0.0.1 is bound.
    #[arg(long,value_parser=clap::value_parser!(u16).range(1024..))]
    port: u16,
    #[arg(long)]
    server: SocketAddrV4,
    #[arg(long)]
    pub identity: PathBuf,
    /// Local interface index (Windows or Linux). No system route changes.
    #[arg(long,value_parser=clap::value_parser!(u32).range(1..))]
    interface: u32,
    #[arg(long, default_value = "0.0.0.0")]
    source: Ipv4Addr,
}

fn site(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    (1..224).contains(&a)
        && !ip.is_loopback()
        && !ip.is_documentation()
        && !ip.is_link_local()
        && !ip.is_private()
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 198 && (18..=19).contains(&b))
}
fn endpoint(socket: SocketAddrV4) -> bool {
    site(*socket.ip()) && socket.port() >= 1024
}
pub async fn server(s: Server) -> Result<()> {
    ensure!(
        endpoint(s.listen)
            && site(s.only_peer)
            && s.only_peer != *s.listen.ip()
            && s.backend_port != s.listen.port(),
        "invalid site"
    );
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, s.backend_port);
    server::run(
        s.listen.into(),
        server::Backend::Personal(target.into(), s.only_peer),
        s.identity,
        s.allow,
        Profile::Browser,
        None,
    )
    .await
}
pub async fn client(c: Client) -> Result<()> {
    ensure!(
        cfg!(any(windows, target_os = "linux")),
        "unsupported personal client"
    );
    ensure!(endpoint(c.server), "invalid site");
    ensure!(
        c.source.is_unspecified()
            || !(c.source.is_loopback()
                || c.source.is_multicast()
                || c.source.is_broadcast()
                || c.source.is_documentation()
                || c.source.octets()[0] == 0),
        "invalid source"
    );
    let mut dialer = Dialer::new(&c.identity, None)?;
    dialer.bind_source(c.source, Some(c.interface));
    let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, c.port);
    client::serve(
        listen.into(),
        c.server.into(),
        dialer,
        Mode::Auto,
        None,
        Profile::Browser,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_local_or_wildcard_service() {
        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "100.105.1.1",
            "192.168.1.1",
            "172.31.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "192.0.2.34",
            "198.18.1.1",
            "255.255.255.255",
        ] {
            assert!(!site(ip.parse().unwrap()));
        }
        assert!(endpoint("8.8.8.8:8080".parse().unwrap()));
        assert!(!endpoint("8.8.8.8:22".parse().unwrap()));
    }
}
