// Standalone integration case linked only into a temporary test build.
#[cfg(test)]
mod single_browser {
    use super::*;
    use std::{net::Ipv4Addr, path::PathBuf};
    use tokio::task::JoinSet;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{sleep, timeout, Duration},
    };
    async fn challenge(s: &mut TcpStream, n: usize, i: usize) {
        let msg = vec![(i % 251) as u8; n];
        let mut buf = vec![0u8; n];
        timeout(Duration::from_secs(12), async {
            s.write_all(&msg).await.unwrap();
            s.read_exact(&mut buf).await.unwrap();
            assert!(msg == buf);
        })
        .await
        .unwrap();
    }
    #[tokio::test(worker_threads = 4, flavor = "multi_thread")]
    async fn browser_parallel_reuse_and_reject() {
        let root = PathBuf::from(std::env::var_os("ONELINK_FIXTURE").unwrap());
        let host = Ipv4Addr::LOCALHOST;
        let echo = TcpListener::bind((host, 0)).await.unwrap();
        let backend = echo.local_addr().unwrap();
        let addr = TcpListener::bind((host, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let local = TcpListener::bind((host, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = conn.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
        let mut dial = transport::Dialer::new(&root.join("client"), None).unwrap();
        dial.bind_source(host, None);
        let a = tokio::spawn(server::run(
            addr,
            server::Backend::Personal(backend, host),
            root.join("server"),
            root.join("allow"),
            wire::Profile::Browser,
            None,
        ));
        let b = tokio::spawn(client::serve(
            local,
            addr,
            dial,
            Mode::Auto,
            None,
            wire::Profile::Browser,
        ));
        sleep(Duration::from_millis(320)).await;
        assert!(!a.is_finished() && !b.is_finished());
        let limit = personal::LOCAL_SESSIONS;
        for round in 1..=2 {
            let mut pending = JoinSet::new();
            for i in 0..limit {
                pending.spawn(async move {
                    let mut c = TcpStream::connect(local).await.unwrap();
                    challenge(&mut c, 2048, i).await;
                    c
                });
            }
            let mut streams = Vec::new();
            while let Some(entry) = pending.join_next().await {
                streams.push(entry.unwrap());
            }
            assert_eq!(streams.len(), limit);
            let mut excess = TcpStream::connect(local).await;
            if let Ok(ref mut sock) = excess {
                let _ = sock.write_all(b"extra").await;
                assert!(matches!(
                    timeout(Duration::from_secs(2), sock.read_u8()).await,
                    Ok(Err(_))
                ));
            }
            while let Some(mut c) = streams.pop() {
                let i = streams.len();
                pending.spawn(async move {
                    challenge(&mut c, if i < 6 { 512 * 1024 } else { 8192 }, i + round).await;
                    c.shutdown().await.unwrap();
                    let mut buf = [0u8];
                    assert_eq!(
                        timeout(Duration::from_secs(8), c.read(&mut buf))
                            .await
                            .unwrap()
                            .unwrap(),
                        0
                    );
                    c
                });
            }
            while let Some(entry) = pending.join_next().await {
                drop(entry.unwrap());
            }
            sleep(Duration::from_millis(750)).await;
            assert_eq!(client::test_setup_availability(), (20, 24, 32));
            eprintln!(
                "PASS round={round} held={limit} excess=refused payload=verified setup=released"
            );
        }
        a.abort();
        b.abort();
    }
}
