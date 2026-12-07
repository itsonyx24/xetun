use std::net::TcpListener as StdTcpListener;
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

struct LbMember {
    #[allow(dead_code)]
    pub id: String,
    pub port: u16,
    pub active_conns: AtomicUsize,
    pub fail_until_ms: AtomicU64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub struct SmartLoadBalancer {
    shutdown_tx: Option<oneshot::Sender<()>>,
    pub listen_port: Option<u16>,
}

impl SmartLoadBalancer {
    pub fn new() -> Self {
        Self {
            shutdown_tx: None,
            listen_port: None,
        }
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.listen_port = None;
    }

    /// Start local multi-stream SOCKS5 load balancer across `members` `(profile_id, internal_socks_port)`.
    pub fn start(&mut self, members: Vec<(String, u16)>, strategy: &str) -> Result<u16, String> {
        self.stop();
        if members.is_empty() {
            return Err("Load balancer requires at least one selected proxy".to_string());
        }

        let std_listener = StdTcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Failed binding load balancer port: {e}"))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("Failed setting nonblocking LB listener: {e}"))?;
        let port = std_listener
            .local_addr()
            .map_err(|e| format!("Failed reading LB local addr: {e}"))?
            .port();

        let (tx, mut rx) = oneshot::channel::<()>();
        let least_conns = strategy == "least_connections";
        let shared_members: Arc<Vec<LbMember>> = Arc::new(
            members
                .into_iter()
                .map(|(id, p)| LbMember {
                    id,
                    port: p,
                    active_conns: AtomicUsize::new(0),
                    fail_until_ms: AtomicU64::new(0),
                })
                .collect(),
        );
        let rr_counter = Arc::new(AtomicUsize::new(0));

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let Ok(listener) = TcpListener::from_std(std_listener) else {
                    return;
                };
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accept_res = listener.accept() => {
                            let Ok((client, _)) = accept_res else {
                                continue;
                            };
                            let pool = Arc::clone(&shared_members);
                            let rr = Arc::clone(&rr_counter);
                            tokio::spawn(async move {
                                let _ = handle_lb_socks5_client(client, pool, rr, least_conns).await;
                            });
                        }
                    }
                }
            });
        }

        self.shutdown_tx = Some(tx);
        self.listen_port = Some(port);
        Ok(port)
    }
}

impl Drop for SmartLoadBalancer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct SmartLoadBalancerManager {
    instances: Vec<SmartLoadBalancer>,
}

impl SmartLoadBalancerManager {
    pub fn new() -> Self {
        Self {
            instances: Vec::new(),
        }
    }

    pub fn stop_all(&mut self) {
        for lb in &mut self.instances {
            lb.stop();
        }
        self.instances.clear();
    }

    pub fn start_group(
        &mut self,
        members: Vec<(String, u16)>,
        strategy: &str,
    ) -> Result<u16, String> {
        let mut lb = SmartLoadBalancer::new();
        let port = lb.start(members, strategy)?;
        self.instances.push(lb);
        Ok(port)
    }
}

impl Drop for SmartLoadBalancerManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

async fn read_socks5_packet_head(stream: &mut TcpStream) -> Result<Vec<u8>, ()> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(|_| ())?;
    if head[0] != 0x05 {
        return Err(());
    }
    let mut pkt = head.to_vec();
    match head[3] {
        0x01 => {
            // IPv4 (4) + port (2)
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.map_err(|_| ())?;
            pkt.extend_from_slice(&rest);
        }
        0x03 => {
            // Domain: len (1) + domain (len) + port (2)
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).await.map_err(|_| ())?;
            let dlen = len_b[0] as usize;
            pkt.push(len_b[0]);
            let mut rest = vec![0u8; dlen + 2];
            stream.read_exact(&mut rest).await.map_err(|_| ())?;
            pkt.extend_from_slice(&rest);
        }
        0x04 => {
            // IPv6 (16) + port (2)
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.map_err(|_| ())?;
            pkt.extend_from_slice(&rest);
        }
        _ => return Err(()),
    }
    Ok(pkt)
}

async fn handle_lb_socks5_client(
    mut client: TcpStream,
    pool: Arc<Vec<LbMember>>,
    rr: Arc<AtomicUsize>,
    least_conns: bool,
) -> Result<(), ()> {
    let _ = client.set_nodelay(true);

    // 1. SOCKS5 Auth negotiation (No Auth)
    let mut greet = [0u8; 2];
    client.read_exact(&mut greet).await.map_err(|_| ())?;
    if greet[0] != 0x05 {
        return Err(());
    }
    let nmethods = greet[1] as usize;
    if nmethods > 0 {
        let mut methods = vec![0u8; nmethods];
        client.read_exact(&mut methods).await.map_err(|_| ())?;
    }
    client.write_all(&[0x05, 0x00]).await.map_err(|_| ())?;

    // 2. Read SOCKS5 CONNECT request
    let connect_req = read_socks5_packet_head(&mut client).await?;
    if connect_req[1] != 0x01 {
        // Only CONNECT is handled here; UDP goes natively through lb-urltest in sing-box
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(());
    }

    // 3. Build candidate order
    let n = pool.len();
    let start = rr.fetch_add(1, Ordering::Relaxed) % n;
    let now = now_ms();

    let mut order: Vec<usize> = (0..n).map(|i| (start + i) % n).collect();
    if least_conns {
        order.sort_by_key(|&idx| {
            let m = &pool[idx];
            let unhealthy = if m.fail_until_ms.load(Ordering::Relaxed) > now {
                1usize
            } else {
                0usize
            };
            (unhealthy, m.active_conns.load(Ordering::Relaxed))
        });
    } else {
        // Put healthy nodes ahead of temporarily cooled-down nodes while preserving round-robin order
        order.sort_by_key(|&idx| {
            if pool[idx].fail_until_ms.load(Ordering::Relaxed) > now {
                1u8
            } else {
                0u8
            }
        });
    }

    // 4. Try candidates with automatic failover
    for idx in order {
        let member = &pool[idx];
        let addr = ("127.0.0.1", member.port);
        let Ok(Ok(mut upstream)) =
            tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(addr)).await
        else {
            member
                .fail_until_ms
                .store(now_ms() + 18_000, Ordering::Relaxed);
            continue;
        };
        let _ = upstream.set_nodelay(true);

        if upstream.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
            member
                .fail_until_ms
                .store(now_ms() + 18_000, Ordering::Relaxed);
            continue;
        }
        let mut up_auth = [0u8; 2];
        if upstream.read_exact(&mut up_auth).await.is_err() || up_auth != [0x05, 0x00] {
            member
                .fail_until_ms
                .store(now_ms() + 18_000, Ordering::Relaxed);
            continue;
        }
        if upstream.write_all(&connect_req).await.is_err() {
            member
                .fail_until_ms
                .store(now_ms() + 18_000, Ordering::Relaxed);
            continue;
        }

        let Ok(Ok(reply_pkt)) = tokio::time::timeout(
            Duration::from_millis(4000),
            read_socks5_packet_head(&mut upstream),
        )
        .await
        else {
            member
                .fail_until_ms
                .store(now_ms() + 18_000, Ordering::Relaxed);
            continue;
        };

        if reply_pkt[1] != 0x00 {
            member
                .fail_until_ms
                .store(now_ms() + 18_000, Ordering::Relaxed);
            continue;
        }

        // Upstream connected! Forward SOCKS5 success reply and splice streams
        member.fail_until_ms.store(0, Ordering::Relaxed);
        if client.write_all(&reply_pkt).await.is_err() {
            return Err(());
        }

        member.active_conns.fetch_add(1, Ordering::Relaxed);
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        member.active_conns.fetch_sub(1, Ordering::Relaxed);
        return Ok(());
    }

    let _ = client
        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
    Err(())
}
