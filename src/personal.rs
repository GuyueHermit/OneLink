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
// Omission must never silently select native TLS and disclose its protocol ID.
// This is a certificate identity, not a DNS lookup or a destination selector.
#[derive(Args)]
#[group(required = true, multiple = false)]
struct Transport {
    /// HTTPS only. Use the exact DNS name enrolled on your own service.
    #[arg(long, value_parser = service_name)]
    https_name: Option<String>,
    /// Use the original QUIC/TLS auto mode with its public protocol ID.
    #[arg(long)]
    native: bool,
}

fn service_name(raw: &str) -> Result<String, &'static str> {
    let dns = raw.to_ascii_lowercase();
    let Some((_, suffix)) = dns.rsplit_once('.') else {
        return Err("expected a qualified service name");
    };
    if dns.len() > 253
        || matches!(
            suffix,
            "test" | "local" | "invalid" | "localhost" | "onion" | "internal" | "arpa" | "example"
        )
        || suffix.bytes().all(|c| c.is_ascii_digit())
        || dns.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        || rustls::pki_types::DnsName::try_from(dns.as_str()).is_err()
    {
        return Err("expected an ASCII DNS name for a service you administer");
    }
    Ok(dns)
}

#[derive(Args)]
pub struct Server {
    #[command(flatten)]
    transport: Transport,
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
    #[command(flatten)]
    transport: Transport,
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
        s.transport.https_name,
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
    let mode = if c.transport.native {
        Mode::Auto
    } else {
        Mode::H2
    };
    let mut dialer = Dialer::personal(&c.identity, c.transport.https_name)?;
    dialer.bind_source(c.source, Some(c.interface));
    let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, c.port);
    client::serve(
        listen.into(),
        c.server.into(),
        dialer,
        mode,
        None,
        Profile::Browser,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_identity_is_a_single_dns_name() {
        assert_eq!(
            service_name("Relay.Example.org").unwrap(),
            "relay.example.org"
        );
        for bad in [
            "localhost",
            "",
            "bad..net",
            "a.example.com.",
            "-a.org",
            "a-.com",
            "127.0.0.1",
            "a.123",
            "192.0.2.1:443",
            "one.test",
            "*.example.org",
            "site@a.org",
            "relay.local",
            "host.ARPA",
            "domain.example",
            "a_2.org",
            "a/b.com",
            "a.internal",
            "a.invalid",
            "a.localhost",
            "a.onion",
            "a\nb.org",
            "é.org",
            &format!("{}.org", "a".repeat(64)),
            &format!("{}org", "123456789.".repeat(26)),
        ] {
            assert!(service_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn transport_selection_is_mandatory_and_exclusive() {
        use clap::Parser;
        for args in [
            vec![
                "onelink",
                "personal-client",
                "--port",
                "8080",
                "--server",
                "8.8.8.8:8080",
                "--interface",
                "1",
                "--identity",
                "client",
            ],
            vec![
                "onelink",
                "personal-server",
                "--listen",
                "8.8.8.8:8080",
                "--only-peer",
                "1.1.1.1",
                "--backend-port",
                "8081",
                "--identity",
                "server",
                "--allow",
                "allowed",
            ],
        ] {
            let parse =
                |extra: &[&str]| crate::Cli::try_parse_from(args.iter().chain(extra).copied());
            assert!(parse(&[]).is_err());
            assert!(parse(&["--native"]).is_ok());
            assert!(parse(&["--https-name", "Relay.Example.org"]).is_ok());
            assert!(parse(&["--native", "--https-name", "relay.example.org"]).is_err());
            assert!(parse(&["--https-name", "onelink.test"]).is_err());
        }
    }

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
