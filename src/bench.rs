//! Finite synthetic trials. The endpoint is an in-memory service, never a
//! user-selected TCP/UDP target. Only the authenticated OL01 data path is used.
use crate::{client, server, transport::Dialer, wire::Profile, Mode, PathKind};
use anyhow::{bail, ensure, Result};
use clap::{Args, ValueEnum};
use ring::digest::{Context, SHA256};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::watch,
    time::{sleep, timeout, Instant},
};

#[derive(Args)]
pub struct Server {
    /// Concrete local IPv4 and an unprivileged port. Wildcards are not accepted.
    #[arg(long)]
    listen: SocketAddrV4,
    /// Only this source may start the TLS handshake. mTLS is also mandatory.
    #[arg(long)]
    only_peer: Ipv4Addr,
    #[arg(long)]
    pub identity: PathBuf,
    #[arg(long)]
    allow: PathBuf,
    #[arg(long, default_value_t = false)]
    h2: bool,
    #[arg(long,default_value_t=180,value_parser=clap::value_parser!(u16).range(5..=900))]
    seconds: u16,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Exercise {
    Download,
    Upload,
    Ping,
    Switch,
}

#[derive(Args)]
pub struct Client {
    #[arg(long)]
    server: SocketAddrV4,
    #[arg(long)]
    source: Ipv4Addr,
    /// Windows and Linux. Set the interface on these sockets, never system routes.
    #[arg(long,value_parser=clap::value_parser!(u32).range(1..))]
    interface: Option<u32>,
    #[arg(long)]
    pub identity: PathBuf,
    #[arg(long, value_enum)]
    transport: Mode,
    #[arg(long, value_enum)]
    exercise: Exercise,
    #[arg(long,default_value_t=4,value_parser=clap::value_parser!(u8).range(1..=16))]
    mib: u8,
    #[arg(long,default_value_t=20,value_parser=clap::value_parser!(u16).range(4..=120))]
    seconds: u16,
}

fn unicast(ip: Ipv4Addr) -> bool {
    ip.octets()[0] != 0 && ip.octets()[0] < 224 && !ip.is_link_local() && !ip.is_documentation()
}
fn pair(endpoint: SocketAddrV4, other: Ipv4Addr) -> Result<()> {
    ensure!(
        endpoint.port() >= 1024
            && unicast(*endpoint.ip())
            && unicast(other)
            && endpoint.ip().is_loopback() == other.is_loopback(),
        "invalid test endpoint"
    );
    Ok(())
}

pub async fn server(s: Server) -> Result<()> {
    pair(s.listen, s.only_peer)?;
    let name = s.h2.then(|| "relay.lab.test".to_owned());
    let service = server::run(
        s.listen.into(),
        server::Backend::Test(s.only_peer),
        s.identity,
        s.allow,
        Profile::Balanced,
        name,
    );
    match timeout(Duration::from_secs(s.seconds.into()), service).await {
        Ok(r) => r,
        Err(_) => {
            eprintln!("event=finished reason=test_deadline");
            Ok(())
        }
    }
}

const MIB: usize = 1 << 20;
const BLOCK: usize = 64 * 1024;
const DOWN: u8 = 1;
const UP: u8 = 2;
const PING: u8 = 3;

fn random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| anyhow::anyhow!("random source unavailable"))
}
async fn send(pipe: &mut DuplexStream, size: u8) -> Result<()> {
    let mut hash = Context::new(&SHA256);
    let mut block = vec![0; BLOCK];
    for _ in 0..size as usize * (MIB / BLOCK) {
        random(&mut block)?;
        hash.update(&block);
        pipe.write_all(&block).await?;
    }
    pipe.write_all(hash.finish().as_ref()).await?;
    ensure!(pipe.read_u8().await? == 1, "transfer not confirmed");
    Ok(())
}
async fn receive(pipe: &mut DuplexStream, size: u8) -> Result<()> {
    let mut hash = Context::new(&SHA256);
    let mut block = vec![0; BLOCK];
    for _ in 0..size as usize * (MIB / BLOCK) {
        pipe.read_exact(&mut block).await?;
        hash.update(&block);
    }
    let mut check = [0; 32];
    pipe.read_exact(&mut check).await?;
    ensure!(hash.finish().as_ref() == check, "transfer digest mismatch");
    pipe.write_u8(1).await?;
    Ok(())
}

pub async fn respond(mut app: DuplexStream) -> Result<()> {
    let task = app.read_u8().await?;
    let count = app.read_u16().await?;
    match task {
        UP | DOWN => {
            ensure!((1..=16).contains(&count), "invalid benchmark size");
            for size in [1, count as u8] {
                if task == DOWN {
                    send(&mut app, size).await?;
                } else {
                    receive(&mut app, size).await?;
                }
            }
        }
        PING => {
            ensure!((1..=240).contains(&count), "invalid sample count");
            let mut msg = [0; 32];
            for _ in 0..count {
                app.read_exact(&mut msg).await?;
                app.write_all(ring::digest::digest(&SHA256, &msg).as_ref())
                    .await?;
            }
        }
        _ => bail!("unknown benchmark request"),
    }
    app.shutdown().await?;
    ensure!(app.read(&mut [0]).await? == 0, "trailing test data");
    Ok(())
}

async fn exercise(
    mut app: DuplexStream,
    c: &Client,
    change: watch::Sender<Option<PathKind>>,
) -> Result<String> {
    let report = match c.exercise {
        Exercise::Download | Exercise::Upload => {
            let down = matches!(c.exercise, Exercise::Download);
            app.write_u8(if down { DOWN } else { UP }).await?;
            app.write_u16(c.mib.into()).await?;
            if down {
                receive(&mut app, 1).await?;
            } else {
                send(&mut app, 1).await?;
            }
            let start = Instant::now();
            if down {
                receive(&mut app, c.mib).await?;
            } else {
                send(&mut app, c.mib).await?;
            }
            let seconds = start.elapsed().as_secs_f64();
            let bytes = c.mib as usize * MIB;
            format!(
                "bytes={bytes} seconds={seconds:.6} mbps={:.3}",
                bytes as f64 * 8.0 / seconds / 1e6
            )
        }
        Exercise::Ping | Exercise::Switch => {
            let count = c.seconds * 2;
            app.write_u8(PING).await?;
            app.write_u16(count).await?;
            let mut samples = Vec::new();
            let mut message = [0; 32];
            let mut result = [0; 32];
            let mut transfers = 0;
            let start = Instant::now();
            for i in 0..count {
                let tick = Instant::now();
                if matches!(c.exercise, Exercise::Switch) && i > 0 && i % 8 == 0 {
                    change.send(Some(if transfers % 2 == 0 {
                        PathKind::Tcp
                    } else {
                        PathKind::Quic
                    }))?;
                    transfers += 1;
                }
                random(&mut message)?;
                app.write_all(&message).await?;
                app.read_exact(&mut result).await?;
                ensure!(
                    ring::digest::digest(&SHA256, &message).as_ref() == result,
                    "transfer digest mismatch"
                );
                if i > 0 {
                    samples.push(tick.elapsed().as_micros());
                }
                if i + 1 < count {
                    sleep(Duration::from_millis(500).saturating_sub(tick.elapsed())).await;
                }
            }
            samples.sort_unstable();
            let pct = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1];
            format!("verified={count} samples={} p50_us={} p95_us={} max_us={} requested_switches={transfers} seconds={:.3}",
                samples.len(),pct(50),pct(95),pct(100),start.elapsed().as_secs_f64())
        }
    };
    app.shutdown().await?;
    ensure!(app.read(&mut [0]).await? == 0, "incomplete test");
    Ok(report)
}

pub async fn client(c: Client) -> Result<()> {
    pair(c.server, c.source)?;
    let switching = matches!(c.exercise, Exercise::Switch);
    ensure!(
        !switching || matches!(c.transport, Mode::Auto),
        "switch requires auto"
    );
    let mut dialer = Dialer::new(
        &c.identity,
        matches!(c.transport, Mode::H2).then(|| "relay.lab.test".to_owned()),
    )?;
    dialer.bind_source(c.source, c.interface);
    let (app, mut wire) = duplex(256 * 1024);
    let (tx, rx) = watch::channel(switching.then_some(PathKind::Quic));
    let result = timeout(Duration::from_secs(148), async {
        tokio::try_join!(
            client::measurement(&mut wire, dialer, c.server.into(), c.transport, rx),
            exercise(app, &c, tx.clone())
        )
    })
    .await
    .map_err(|_| anyhow::anyhow!("test expired"))??;
    println!("verified_ok {}", result.1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn benchmark_rejects_wildcards_low_ports_and_multicast() {
        let lo = Ipv4Addr::LOCALHOST;
        for (a, b) in [
            ("0.0.0.0:9000", lo),
            ("127.0.0.1:443", lo),
            ("127.0.0.1:8080", Ipv4Addr::BROADCAST),
            ("224.0.0.1:8000", lo),
        ] {
            assert!(pair(a.parse().unwrap(), b).is_err());
        }
        assert!(pair("127.0.0.1:8901".parse().unwrap(), lo).is_ok());
    }
    #[tokio::test]
    async fn reject_unknown_or_excessive_tasks() {
        for (t, n) in [(DOWN, 17), (UP, 0), (PING, 241), (4, 1)] {
            let (mut a, b) = duplex(64);
            a.write_u8(t).await.unwrap();
            a.write_u16(n).await.unwrap();
            assert!(respond(b).await.is_err());
        }
    }
}
