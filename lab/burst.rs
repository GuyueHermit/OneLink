// Compiled only by lab/burst.py in a temporary copy of the crate.
#[cfg(test)]
mod burst {
    use super::*;
    use std::{
        collections::HashMap,
        io,
        net::{Ipv4Addr, SocketAddr},
        sync::{
            atomic::{AtomicUsize, Ordering::SeqCst},
            Arc,
        },
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{tcp::OwnedReadHalf, tcp::OwnedWriteHalf, TcpListener, TcpStream, UdpSocket},
        sync::mpsc,
        task::JoinSet,
        time::{sleep, sleep_until, timeout, Duration, Instant},
    };

    const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const WARM: usize = 32;
    const BODY: usize = 16384;
    const SESSIONS: usize = 192;

    // Preserve one upstream socket per QUIC endpoint. Cancelling this task
    // also drops its return tasks. Keep the bound socket alive across the cut.
    async fn udp_path(front: Arc<UdpSocket>, target: SocketAddr) -> io::Result<()> {
        let mut upstream = HashMap::new();
        let mut replies = JoinSet::<io::Result<()>>::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, addr) = front.recv_from(&mut buf).await?;
            if addr.ip() != HOST {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(entry) = upstream.entry(addr) {
                if replies.len() >= SESSIONS {
                    return Err(io::Error::other("unexpected extra QUIC connection"));
                }
                let socket = Arc::new(UdpSocket::bind((HOST, 0)).await?);
                socket.connect(target).await?;
                entry.insert(socket.clone());
                let back = front.clone();
                replies.spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        let n = socket.recv(&mut buf).await?;
                        back.send_to(&buf[..n], addr).await?;
                    }
                });
            }
            upstream[&addr].send(&buf[..n]).await?;
        }
    }

    // Delay each chunk relative to the time it was read. A bounded FIFO
    // lets adjacent chunks progress together, with ordered EOF in both legs.
    async fn leg(mut r: OwnedReadHalf, mut w: OwnedWriteHalf, delay: Duration) -> io::Result<()> {
        let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(8);
        let read = async move {
            loop {
                let mut b = vec![0; 32768];
                let n = r.read(&mut b).await?;
                b.truncate(n);
                if tx.send((Instant::now() + delay, b)).await.is_err() || n == 0 {
                    return Ok(());
                }
            }
        };
        let write = async move {
            while let Some((at, b)) = rx.recv().await {
                sleep_until(at).await;
                if b.is_empty() {
                    return w.shutdown().await;
                }
                w.write_all(&b).await?;
            }
            Ok(())
        };
        tokio::try_join!(read, write)?;
        Ok(())
    }

    async fn tcp_path(listener: TcpListener, target: SocketAddr, rtt: Duration) -> io::Result<()> {
        loop {
            let (front, _) = listener.accept().await?;
            tokio::spawn(async move {
                // Model a TCP connect in addition to the TLS and OL01 trips.
                // The relay never terminates TLS or sees application data.
                sleep(rtt).await;
                let back = TcpStream::connect(target).await?;
                front.set_nodelay(true)?;
                back.set_nodelay(true)?;
                let (fr, fw) = front.into_split();
                let (br, bw) = back.into_split();
                tokio::try_join!(leg(fr, bw, rtt / 2), leg(br, fw, rtt / 2))?;
                Ok::<(), io::Error>(())
            });
        }
    }

    #[derive(Default)]
    struct Counts {
        accepted: AtomicUsize,
        bytes: AtomicUsize,
        finished: AtomicUsize,
    }

    async fn backend(listener: TcpListener, counts: Arc<Counts>) -> io::Result<()> {
        loop {
            let (mut stream, _) = listener.accept().await?;
            let id = counts.accepted.fetch_add(1, SeqCst) as u32;
            let stats = counts.clone();
            tokio::spawn(async move {
                stream.set_nodelay(true)?;
                for len in [WARM, BODY] {
                    let mut payload = vec![0; len];
                    stream.read_exact(&mut payload).await?;
                    stats.bytes.fetch_add(len, SeqCst);
                    stream.write_u32(id).await?;
                    stream.write_all(&payload).await?;
                }
                if stream.read(&mut [0]).await? == 0 {
                    stream.shutdown().await?;
                    stats.finished.fetch_add(1, SeqCst);
                }
                Ok::<(), io::Error>(())
            });
        }
    }

    async fn check(stream: &mut TcpStream, len: usize) -> Result<u32> {
        let mut data = vec![0; len];
        getrandom::fill(&mut data).map_err(|_| anyhow::anyhow!("random source unavailable"))?;
        stream.write_all(&data).await?;
        let id = stream.read_u32().await?;
        let mut echo = vec![0; len];
        stream.read_exact(&mut echo).await?;
        ensure!(echo == data, "echo mismatch");
        Ok(id)
    }

    async fn free_port() -> SocketAddr {
        TcpListener::bind((HOST, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn recover() -> Result<()> {
        assert_eq!(personal::LOCAL_SESSIONS, SESSIONS);
        let keys = PathBuf::from(std::env::var_os("ONELINK_FIXTURE").unwrap());
        let delay: u64 = std::env::var("ONELINK_TEST_RTT_MS")?.parse()?;
        let echo = TcpListener::bind((HOST, 0)).await?;
        let target = echo.local_addr()?;
        let counts = Arc::new(Counts::default());
        let back = tokio::spawn(backend(echo, counts.clone()));
        let tcp = TcpListener::bind((HOST, 0)).await?;
        let front = tcp.local_addr()?;
        let udp = Arc::new(UdpSocket::bind(front).await?);
        let addr = free_port().await;
        let server = tokio::spawn(server::run(
            addr,
            server::Backend::Personal(target, HOST),
            keys.join("server"),
            keys.join("allow"),
            Profile::Browser,
            None,
        ));
        let mut dial = transport::Dialer::new(&keys.join("client"), None)?;
        dial.bind_source(HOST, None);
        let local = free_port().await;
        ensure!(local != addr);
        let client = tokio::spawn(client::serve(
            local,
            front,
            dial,
            Mode::Auto,
            None,
            Profile::Browser,
        ));
        let forward = tokio::spawn(udp_path(udp.clone(), addr));
        let fallback = tokio::spawn(tcp_path(tcp, addr, Duration::from_millis(delay)));
        sleep(Duration::from_millis(400)).await;
        ensure!(!client.is_finished() && !server.is_finished());

        // Only the interruption is simultaneous. Keep the fixture's initial
        // connections within the normal dial budget even on a slow CI runner.
        let mut streams = Vec::new();
        for _ in 0..SESSIONS / 8 {
            let mut batch = JoinSet::new();
            for _ in 0..8 {
                batch.spawn(async move {
                    let mut c = TcpStream::connect(local).await?;
                    c.set_nodelay(true)?;
                    let id = check(&mut c, WARM).await?;
                    Ok::<_, anyhow::Error>((c, id))
                });
            }
            while let Some(item) = timeout(Duration::from_secs(12), batch.join_next()).await? {
                streams.push(item??);
            }
        }
        ensure!(counts.accepted.load(SeqCst) == SESSIONS && !forward.is_finished());
        let cut = Instant::now();
        forward.abort();
        ensure!(forward.await.unwrap_err().is_cancelled());
        let mut probes = JoinSet::new();
        for (mut stream, id) in streams {
            probes.spawn(async move {
                let sent = cut.elapsed().as_micros();
                ensure!(
                    check(&mut stream, BODY).await? == id,
                    "backend socket changed"
                );
                let elapsed = cut.elapsed().as_micros();
                stream.shutdown().await?;
                ensure!(stream.read(&mut [0]).await? == 0, "trailing bytes");
                Ok::<_, anyhow::Error>((sent, elapsed))
            });
        }
        let mut ok = 0;
        while let Some(result) = timeout(Duration::from_secs(20), probes.join_next()).await? {
            if let Ok((sent, elapsed)) = result? {
                eprintln!("burst_echo send_us={sent} echo_us={elapsed}");
                ok += 1;
            }
        }
        let accepted = counts.accepted.load(SeqCst);
        let bytes = counts.bytes.load(SeqCst);
        let finished = counts.finished.load(SeqCst);
        eprintln!(
            "burst_counts verified={ok} accepted={accepted} bytes={bytes} finished={finished}"
        );
        ensure!(!fallback.is_finished() && !server.is_finished() && !client.is_finished());
        ensure!(accepted == SESSIONS && finished == SESSIONS && ok == SESSIONS);
        ensure!(bytes == SESSIONS * (WARM + BODY));
        drop(udp);
        client.abort();
        server.abort();
        back.abort();
        fallback.abort();
        Ok(())
    }

    // Personal service fixture
}
