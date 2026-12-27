// Compiled into the loopback burst fixture only. The two directions meter
// ciphertext length. Dropping bytes must not deliver FIN to either endpoint.
#[derive(Default)]
struct Meters {
    carriers: AtomicUsize,
    checked: AtomicUsize,
    up: AtomicUsize,
    down: AtomicUsize,
}

async fn counted(
    mut reader: OwnedReadHalf,
    mut writer: OwnedWriteHalf,
    bytes: &AtomicUsize,
) -> io::Result<()> {
    let mut block = [0; 16384];
    loop {
        let n = reader.read(&mut block).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        bytes.fetch_add(n, SeqCst);
        writer.write_all(&block[..n]).await?;
    }
}

// Only inspect our own fixture's public ClientHello. No TLS secrets are
// available to this meter. Keep only a count of exact name + protocol matches.
async fn check_hello(client: &mut TcpStream, server: &mut TcpStream, https: bool) -> Result<()> {
    let mut hello = rustls::server::Acceptor::default();
    let mut block = [0; 4096];
    for _ in 0..16 {
        let n = client.read(&mut block).await?;
        ensure!(n > 0);
        server.write_all(&block[..n]).await?;
        let mut remaining = &block[..n];
        while !remaining.is_empty() {
            ensure!(hello.read_tls(&mut remaining)? > 0);
            if let Some(accepted) = hello
                .accept()
                .map_err(|_| anyhow::anyhow!("invalid hello"))?
            {
                let ch = accepted.client_hello();
                let (name, protocol): (&str, &[u8]) = if https {
                    ("service.example.org", b"h2")
                } else {
                    ("onelink.test", b"onelink/1")
                };
                ensure!(ch.server_name() == Some(name));
                ensure!(ch.alpn().is_some_and(
                    |mut values| values.next() == Some(protocol) && values.next().is_none()
                ));
                return Ok(());
            }
        }
    }
    anyhow::bail!("incomplete fixture ClientHello")
}

async fn metered_path(
    net: TcpListener,
    service: SocketAddr,
    stats: Arc<Meters>,
    https: bool,
    cut: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let mut relays = JoinSet::new();
    loop {
        let (mut client, _) = net.accept().await?;
        let mut server = TcpStream::connect(service).await?;
        client.set_nodelay(true)?;
        server.set_nodelay(true)?;
        let m = stats.clone();
        let mut stop = cut.clone();
        let original = !*stop.borrow_and_update();
        m.carriers.fetch_add(1, SeqCst);
        relays.spawn(async move {
            if check_hello(&mut client, &mut server, https).await.is_err() {
                return;
            }
            m.checked.fetch_add(1, SeqCst);
            let (cr, cw) = client.into_split();
            let (sr, sw) = server.into_split();
            let link = async { tokio::try_join!(counted(cr, sw, &m.up), counted(sr, cw, &m.down)) };
            tokio::pin!(link);
            tokio::select! {
                _ = stop.changed(), if original => {
                    // Keep the original sockets open without forwarding anything.
                    std::future::pending::<()>().await;
                }
                _ = &mut link => {}
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service() -> Result<()> {
    const DNS: &str = "service.example.org";
    let keys = PathBuf::from(std::env::var_os("ONELINK_FIXTURE").unwrap());
    let https = std::env::var("ONELINK_TEST_MODE")? == "h2";
    let idle_loss = std::env::var("ONELINK_TEST_LOSS")? == "idle";
    let name = https.then(|| DNS.to_owned());
    let expected = if https {
        SESSIONS.div_ceil(32)
    } else {
        SESSIONS
    };
    let echo = TcpListener::bind((HOST, 0)).await?;
    let target = echo.local_addr()?;
    let counts = Arc::new(Counts::default());
    let _backend = tokio::spawn(backend(echo, counts.clone()));
    let net = TcpListener::bind((HOST, 0)).await?;
    let front = net.local_addr()?;
    // Same port on two loopback addresses. The real personal server checks
    // both the HTTP authority (including port) and the peer IPv4 address.
    let addr = SocketAddr::from(([127, 0, 0, 2], front.port()));
    let server = tokio::spawn(server::run(
        addr,
        server::Backend::Personal(target, HOST),
        keys.join("server"),
        keys.join("allow"),
        Profile::Browser,
        name.clone(),
    ));
    let mut dial = transport::Dialer::personal(&keys.join("client"), name)?;
    dial.bind_source(HOST, None);
    let local = free_port().await;
    let client = tokio::spawn(client::serve(
        local,
        front,
        dial,
        if https { Mode::H2 } else { Mode::Tcp },
        None,
        Profile::Browser,
    ));
    let (stop, cut) = tokio::sync::watch::channel(false);
    let stats = Arc::new(Meters::default());
    let relay = tokio::spawn(metered_path(net, addr, stats.clone(), https, cut));
    sleep(Duration::from_millis(300)).await;
    ensure!(!server.is_finished() && !client.is_finished());
    let mut streams = Vec::new();
    let start = Instant::now();
    for _ in 0..SESSIONS / 8 {
        let mut group = JoinSet::new();
        for _ in 0..8 {
            group.spawn(async move {
                let mut s = TcpStream::connect(local).await?;
                s.set_nodelay(true)?;
                let id = check(&mut s, WARM).await?;
                Ok::<_, anyhow::Error>((s, id))
            });
        }
        while let Some(result) = timeout(Duration::from_secs(12), group.join_next()).await? {
            streams.push(result??);
        }
    }
    let warm_ms = start.elapsed().as_millis();
    ensure!(stats.carriers.load(SeqCst) == expected && counts.accepted.load(SeqCst) == SESSIONS);
    sleep(Duration::from_millis(450)).await;
    let up = stats.up.load(SeqCst);
    let down = stats.down.load(SeqCst);
    let idle = Instant::now();
    sleep(Duration::from_secs(8)).await;
    let idle_ms = idle.elapsed().as_millis();
    let idle_up = stats.up.load(SeqCst) - up;
    let idle_down = stats.down.load(SeqCst) - down;
    ensure!(idle_up > 0 && idle_down > 0 && stats.carriers.load(SeqCst) == expected);
    let lost = Instant::now();
    stop.send(true)?;
    // Withhold all application writes until the transport alone has noticed.
    if idle_loss {
        timeout(Duration::from_secs(10), async {
            while stats.carriers.load(SeqCst) < expected * 2 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
    }
    let resume_ms = lost.elapsed().as_millis();
    // Keep every resumed stream alive until the final echo. Otherwise
    // non-overlapping streams can legitimately need fewer replacement sockets.
    let gate = Arc::new(tokio::sync::Barrier::new(SESSIONS));
    let mut probes = JoinSet::new();
    for (mut s, id) in streams {
        let gate = gate.clone();
        probes.spawn(async move {
            ensure!(check(&mut s, BODY).await? == id, "changed backend");
            let elapsed = lost.elapsed().as_micros();
            gate.wait().await;
            s.shutdown().await?;
            ensure!(s.read(&mut [0]).await? == 0, "extra bytes");
            Ok::<_, anyhow::Error>(elapsed)
        });
    }
    let mut verified = 0;
    while let Some(row) = timeout(Duration::from_secs(20), probes.join_next()).await? {
        let elapsed = row??;
        eprintln!("service_echo us={elapsed}");
        verified += 1;
    }
    let opened = stats.carriers.load(SeqCst);
    let hellos = stats.checked.load(SeqCst);
    ensure!(hellos == opened, "unexpected TLS metadata");
    let accepted = counts.accepted.load(SeqCst);
    let bytes = counts.bytes.load(SeqCst);
    let finished = counts.finished.load(SeqCst);
    eprintln!("service_counts warm_ms={warm_ms} idle_ms={idle_ms} up={idle_up} down={idle_down} initial={expected} total={opened} hellos={hellos} resume_ms={resume_ms} accepted={accepted} verified={verified} bytes={bytes} finished={finished}");
    ensure!(!relay.is_finished() && !server.is_finished() && !client.is_finished());
    ensure!(accepted == SESSIONS && finished == SESSIONS && verified == SESSIONS);
    ensure!(bytes == SESSIONS * (WARM + BODY) && opened == expected * 2);
    Ok(())
}
