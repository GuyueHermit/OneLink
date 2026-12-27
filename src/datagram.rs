//! One loopback UDP source per authenticated QUIC association. No destination
//! address appears on the wire. Only admission uses a reliable stream.
use crate::{policy::Policy, transport};
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use quinn::{Connection, Endpoint};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, Semaphore},
    time::{sleep, timeout, Instant},
};

const OPEN: &[u8] = b"OD01";
const READY: &[u8] = b"OK01";
const DATA: u8 = 1;
const MAX: usize = 1152;
const MAX_FLOWS: usize = 32;
const HANDSHAKE: Duration = Duration::from_secs(4);
const IDLE: Duration = Duration::from_secs(15);
const MAX_AGE: Duration = Duration::from_secs(1);
// A full-size receive buffer avoids accepting a truncated datagram and
// avoids WSAEMSGSIZE on Windows. The wire limit remains much smaller.
const UDP_BUF: usize = 65536;

fn encode(packet: &[u8]) -> Option<Bytes> {
    if packet.len() > MAX {
        return None;
    }
    let mut data = Vec::with_capacity(1 + packet.len());
    data.push(DATA);
    data.extend_from_slice(packet);
    Some(data.into())
}

fn decode(packet: &[u8]) -> Result<&[u8]> {
    ensure!(
        packet.first() == Some(&DATA) && packet.len() <= MAX + 1,
        "invalid datagram envelope"
    );
    Ok(&packet[1..])
}

fn capacity(conn: &Connection) -> Result<()> {
    ensure!(
        conn.max_datagram_size().is_some_and(|n| n > MAX),
        "insufficient datagram capacity"
    );
    Ok(())
}

async fn authorize(
    incoming: quinn::Incoming,
    policy: &Policy,
    trust: transport::Trust,
    target: SocketAddr,
) -> Result<(Connection, transport::Peer, UdpSocket)> {
    let conn = incoming.await?;
    let peer = transport::datagram_identity(&conn, trust)?;
    ensure!(policy.admit(&peer.leaf).await, "access denied");
    capacity(&conn)?;
    let (mut tx, mut rx) = conn.accept_bi().await?;
    ensure!(rx.read_to_end(OPEN.len()).await? == OPEN, "wrong request");
    let local = if target.is_ipv4() {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    } else {
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
    };
    // A connected socket only accepts responses from this fixed service.
    let service = UdpSocket::bind(local).await?;
    service.connect(target).await?;
    ensure!(policy.permits(&peer.leaf), "access revoked");
    tx.write_all(READY).await?;
    tx.finish()?;
    Ok((conn, peer, service))
}

async fn serve(
    incoming: quinn::Incoming,
    policy: Policy,
    trust: transport::Trust,
    target: SocketAddr,
) -> Result<()> {
    let (conn, peer, service) =
        timeout(HANDSHAKE, authorize(incoming, &policy, trust, target)).await??;
    let mut buf = vec![0; UDP_BUF];
    let revoked = policy.revoked(&peer.leaf);
    tokio::pin!(revoked);
    (peer.verify)()?;
    let expired = transport::expired(peer.verify);
    tokio::pin!(expired);
    loop {
        tokio::select! {
            error=&mut expired=>{
                conn.close(1u32.into(),b"access ended");
                return Err(error)
            }
            _=&mut revoked=>{
                conn.close(1u32.into(),b"access ended");
                return Ok(())
            }
            _=sleep(IDLE)=>return Ok(()),
            message=conn.read_datagram()=>{
                let message=message?;
                let payload=decode(&message)?;
                ensure!(policy.permits(&peer.leaf),"access revoked");
                // The loopback send gets one opportunity. No retry queue.
                let _ = timeout(Duration::from_millis(20), service.send(payload)).await;
            }
            n=service.recv(&mut buf)=>{
                if let Some(frame)=encode(&buf[..n?]){
                    ensure!(policy.permits(&peer.leaf),"access revoked");
                    conn.send_datagram(frame)?;
                }
            }
        }
    }
}

pub async fn server(
    listen: SocketAddr,
    target: SocketAddr,
    identity: PathBuf,
    allow: PathBuf,
) -> Result<()> {
    ensure!(
        crate::lab(listen) && target.ip().is_loopback() && target.port() != 0 && listen != target,
        "private listener and fixed loopback UDP service required"
    );
    let policy = Policy::new(allow)?;
    let (endpoint, trust) = transport::datagram_server(&identity, listen)?;
    let slots = Arc::new(Semaphore::new(MAX_FLOWS));
    eprintln!("udp server ready");
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let policy = policy.clone();
        let trust = trust.clone();
        tokio::spawn(async move {
            let _guard = permit;
            if let Err(e) = serve(incoming, policy, trust, target).await {
                crate::diag::emit("udp_server", &e);
            }
        });
    }
    Ok(())
}

async fn connect(
    endpoint: &Endpoint,
    server: SocketAddr,
    trust: transport::Trust,
) -> Result<(Connection, transport::Peer)> {
    let (conn, peer) = transport::dial_datagram(endpoint, server, trust).await?;
    capacity(&conn)?;
    let (mut tx, mut rx) = conn.open_bi().await?;
    tx.write_all(OPEN).await?;
    tx.finish()?;
    ensure!(rx.read_to_end(READY.len()).await? == READY, "not admitted");
    Ok((conn, peer))
}

type Packet = (Instant, Bytes);
async fn associate(
    endpoint: Endpoint,
    trust: transport::Trust,
    server: SocketAddr,
    app: Arc<UdpSocket>,
    source: SocketAddr,
    mut input: mpsc::Receiver<Packet>,
) -> Result<()> {
    let (conn, peer) = timeout(HANDSHAKE, connect(&endpoint, server, trust)).await??;
    (peer.verify)()?;
    let expired = transport::expired(peer.verify);
    tokio::pin!(expired);
    loop {
        tokio::select! {
            error=&mut expired=>{
                conn.close(1u32.into(),b"access ended");
                return Err(error)
            }
            _=sleep(IDLE)=>return Ok(()),
            packet=input.recv()=>{
                let (arrival,frame)=packet.context("source gone")?;
                if arrival.elapsed()<=MAX_AGE {
                    conn.send_datagram(frame)?;
                }
            }
            message=conn.read_datagram()=>{
                let message=message?;
                let data=decode(&message)?;
                let _ = timeout(Duration::from_millis(20),app.send_to(data,source)).await;
            }
        }
    }
}

pub async fn client(listen: SocketAddr, server: SocketAddr, identity: PathBuf) -> Result<()> {
    ensure!(
        listen.ip().is_loopback() && listen.port() != 0 && crate::lab(server) && listen != server,
        "loopback ingress and private UDP server required"
    );
    let (endpoint, trust) = transport::datagram_client(&identity, server)?;
    let app = Arc::new(UdpSocket::bind(listen).await?);
    let mut flows = HashMap::<SocketAddr, mpsc::Sender<Packet>>::new();
    let mut buf = vec![0; UDP_BUF];
    eprintln!("udp client ready");
    loop {
        let (n, source) = match app.recv_from(&mut buf).await {
            Ok(address) => address,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.into()),
        };
        if !source.ip().is_loopback() {
            continue;
        }
        let Some(frame) = encode(&buf[..n]) else {
            continue;
        };
        flows.retain(|_, tx| !tx.is_closed());
        if flows.len() >= MAX_FLOWS && !flows.contains_key(&source) {
            continue;
        }
        let tx = flows.entry(source).or_insert_with(|| {
            let (tx, rx) = mpsc::channel(8);
            let app = app.clone();
            let endpoint = endpoint.clone();
            let trust = trust.clone();
            tokio::spawn(async move {
                if let Err(e) = associate(endpoint, trust, server, app, source, rx).await {
                    crate::diag::emit("udp_client", &e);
                }
            });
            tx
        });
        // During authentication keep at most eight small packets per source.
        // Drop on overflow; never convert datagram loss into head-of-line blocking.
        let _ = tx.try_send((Instant::now(), frame));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries_and_empty_datagram() {
        for n in [0, 1, MAX] {
            let payload = vec![42; n];
            assert_eq!(decode(&encode(&payload).unwrap()).unwrap(), payload);
        }
        assert!(encode(&[0; MAX + 1]).is_none());
        for bad in [&[][..], &[2][..], &[DATA; MAX + 2][..]] {
            assert!(decode(bad).is_err());
        }
    }
}
