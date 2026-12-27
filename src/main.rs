//! OneLink lab reference implementation. No arbitrary destinations or routes.
mod bench;
mod client;
mod datagram;
mod diag;
mod https;
mod local_files;
mod personal;
mod policy;
mod server;
mod transport;
mod wire;

use anyhow::{ensure, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::{net::SocketAddr, path::PathBuf};
use transport::PathKind;
use wire::Profile;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Authenticated fixed-loopback relay for a single authorized site.
    PersonalServer(personal::Server),
    /// Automatic reliable transport to the personal server on a physical interface.
    PersonalClient(personal::Client),
    /// Short-lived, single-source test responder. No user-selected backend.
    BenchServer(bench::Server),
    /// Generate synthetic transfers directly to a test responder.
    BenchClient(bench::Client),
    /// Deliver authorized QUIC datagrams to one fixed loopback UDP service.
    UdpServer {
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        allow: PathBuf,
    },
    /// Bind one local UDP endpoint. Never fall back to raw UDP.
    UdpClient {
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        server: SocketAddr,
        #[arg(long)]
        identity: PathBuf,
    },
    /// Offer exactly one local service to explicitly allowed devices.
    Server {
        /// HTTPS-only listener. Use the DNS name from the private lab certificate.
        #[arg(long)]
        https_name: Option<String>,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        identity: PathBuf,
        /// Directory of device leaf certificates (*.pem), rechecked during use.
        #[arg(long)]
        allow: PathBuf,
        #[arg(long, value_enum, default_value = "balanced")]
        profile: Profile,
    },
    /// Bind a loopback-only client endpoint for one fixed server.
    Client {
        /// Required for h2. This is a certificate name, never a DNS lookup.
        #[arg(long)]
        https_name: Option<String>,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        server: SocketAddr,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long, value_enum, default_value = "auto")]
        transport: Mode,
        /// Optional lab control file: "tcp" or "quic" forces a fresh authenticated carrier.
        #[arg(long)]
        switch_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "balanced")]
        profile: Profile,
    },
}
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Mode {
    Auto,
    Tcp,
    Quic,
    H2,
}
impl PathKind {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Quic => "quic",
            Self::H2 => "h2",
        }
    }
    fn other(self) -> Self {
        match self {
            Self::Tcp => Self::Quic,
            Self::Quic => Self::Tcp,
            Self::H2 => Self::H2,
        }
    }
}
fn lab(addr: SocketAddr) -> bool {
    addr.port() != 0
        && match addr.ip() {
            std::net::IpAddr::V4(a) => a.is_loopback() || a.is_private(),
            std::net::IpAddr::V6(a) => a.is_loopback() || a.is_unique_local(),
        }
}
#[tokio::main(worker_threads = 2)]
async fn main() -> std::process::ExitCode {
    let cmd = Cli::parse().command;
    let identity = match &cmd {
        Command::PersonalServer(args) => &args.identity,
        Command::PersonalClient(args) => &args.identity,
        Command::BenchServer(args) => &args.identity,
        Command::BenchClient(args) => &args.identity,
        Command::Client { identity, .. }
        | Command::Server { identity, .. }
        | Command::UdpClient { identity, .. }
        | Command::UdpServer { identity, .. } => identity,
    }
    .clone();
    match local_files::guard(identity, execute(cmd)).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            diag::emit("process", &e);
            std::process::ExitCode::FAILURE
        }
    }
}
async fn execute(cmd: Command) -> Result<()> {
    match cmd {
        Command::PersonalServer(args) => personal::server(args).await,
        Command::PersonalClient(args) => personal::client(args).await,
        Command::BenchServer(args) => bench::server(args).await,
        Command::BenchClient(args) => bench::client(args).await,
        Command::UdpServer {
            listen,
            target,
            identity,
            allow,
        } => {
            ensure!(
                lab(listen) && target.ip().is_loopback() && target.port() != 0 && listen != target,
                "use a private lab address and a distinct loopback UDP service"
            );
            datagram::server(listen, target, identity, allow).await
        }
        Command::UdpClient {
            listen,
            server,
            identity,
        } => {
            ensure!(
                lab(server) && listen.ip().is_loopback() && listen.port() != 0 && listen != server,
                "use loopback UDP ingress and a private lab server"
            );
            datagram::client(listen, server, identity).await
        }
        Command::Server {
            https_name,
            listen,
            target,
            identity,
            allow,
            profile,
        } => {
            ensure!(
                lab(listen) && target.ip().is_loopback() && target.port() != 0 && listen != target,
                "use a private lab listener and a distinct loopback service"
            );
            let name = https_name.map(https::lab_name).transpose()?;
            server::run(
                listen,
                server::Backend::Fixed(target),
                identity,
                allow,
                profile,
                name,
            )
            .await
        }
        Command::Client {
            https_name,
            listen,
            server,
            identity,
            transport,
            switch_file,
            profile,
        } => {
            ensure!(
                lab(server) && listen.ip().is_loopback() && listen.port() != 0 && server != listen,
                "use loopback ingress and a private lab server"
            );
            ensure!(
                https_name.is_some() == matches!(transport, Mode::H2),
                "h2 requires --https-name, other modes forbid it"
            );
            ensure!(
                https_name.is_none() || switch_file.is_none(),
                "h2 cannot switch to another transport"
            );
            let name = https_name.map(https::lab_name).transpose()?;
            client::run(
                listen,
                server,
                identity,
                transport,
                switch_file,
                profile,
                name,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_scope() {
        for s in ["0.0.0.0:5000", "10.0.0.1:0", "192.0.2.1:4444", "[::]:111"] {
            assert!(!lab(s.parse().unwrap()));
        }
        for s in ["127.0.0.1:9800", "10.203.0.1:4433", "[::1]:2000"] {
            assert!(lab(s.parse().unwrap()));
        }
    }
}
