use crate::{
    hub::{
        Hub,
        tests::{message, viewer},
    },
    model::tests::{parent, room},
    redis_bus::{RedisBus, parse_redis},
    ticket::{TicketError, Tickets, hash_hex},
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::{Mutex, broadcast, watch},
};

struct MockRedisState {
    kv: Mutex<HashMap<String, String>>,
    pubsub: broadcast::Sender<(String, String)>,
}

struct MockRedisServer {
    addr: SocketAddr,
    state: Arc<MockRedisState>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockRedisServer {
    async fn start(addr: SocketAddr) -> Self {
        let listener = TcpListener::bind(addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (pubsub, _) = broadcast::channel(64);
        let state = Arc::new(MockRedisState {
            kv: Mutex::default(),
            pubsub,
        });
        let (stop, mut stop_rx) = watch::channel(false);
        let server_state = state.clone();
        let task = tokio::spawn(async move {
            let mut conns = Vec::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let st = server_state.clone();
                        let mut conn_stop = stop_rx.clone();
                        conns.push(tokio::spawn(async move {
                            handle_conn(stream, st, &mut conn_stop).await;
                        }));
                    }
                    _ = stop_rx.changed() => break,
                }
            }
            for handle in conns {
                handle.abort();
            }
        });
        Self {
            addr,
            state,
            stop,
            task,
        }
    }

    async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

fn bulk(s: &str) -> String {
    format!("${}\r\n{s}\r\n", s.len())
}

async fn read_command(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Option<Vec<String>> {
    let mut line = String::new();
    if reader.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if let Some(count) = trimmed.strip_prefix('*') {
        let count: usize = count.parse().ok()?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            line.clear();
            if reader.read_line(&mut line).await.ok()? == 0 {
                return None;
            }
            let len: usize = line.trim().strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0_u8; len + 2];
            reader.read_exact(&mut buf).await.ok()?;
            args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
        }
        Some(args)
    } else {
        Some(trimmed.split_whitespace().map(str::to_owned).collect())
    }
}

async fn handle_conn(
    stream: tokio::net::TcpStream,
    state: Arc<MockRedisState>,
    stop: &mut watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut subscribed: Option<(String, broadcast::Receiver<(String, String)>)> = None;

    loop {
        if let Some((ref ch, ref mut rx)) = subscribed {
            tokio::select! {
                cmd = read_command(&mut reader) => {
                    let Some(args) = cmd else { break };
                    let verb = args.first().map(|s| s.to_ascii_uppercase()).unwrap_or_default();
                    if verb == "PING" {
                        let reply = format!("*2\r\n{}{}", bulk("pong"), bulk(""));
                        if write_half.write_all(reply.as_bytes()).await.is_err() {
                            break;
                        }
                    } else if verb == "UNSUBSCRIBE" {
                        break;
                    }
                }
                msg = rx.recv() => {
                    if let Ok((msg_ch, payload)) = msg && msg_ch == *ch {
                        let frame = format!("*3\r\n{}{}{}", bulk("message"), bulk(&msg_ch), bulk(&payload));
                        if write_half.write_all(frame.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
                _ = stop.changed() => break,
            }
            continue;
        }

        let args = tokio::select! {
            cmd = read_command(&mut reader) => match cmd {
                Some(args) => args,
                None => break,
            },
            _ = stop.changed() => break,
        };
        let verb = args
            .first()
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_default();
        let reply = match verb.as_str() {
            "PING" => "+PONG\r\n".to_owned(),
            "HELLO" => "-ERR unknown command\r\n".to_owned(),
            "CLIENT" => "+OK\r\n".to_owned(),
            "SET" => {
                if let (Some(k), Some(v)) = (args.get(1), args.get(2)) {
                    state.kv.lock().await.insert(k.clone(), v.clone());
                }
                "+OK\r\n".to_owned()
            }
            "EVAL" => {
                let key = args.get(3).cloned().unwrap_or_default();
                match state.kv.lock().await.remove(&key) {
                    Some(val) => bulk(&val),
                    None => "$-1\r\n".to_owned(),
                }
            }
            "PUBLISH" => {
                let ch = args.get(1).cloned().unwrap_or_default();
                let payload = args.get(2).cloned().unwrap_or_default();
                let receivers = state.pubsub.receiver_count() as i64;
                let _ = state.pubsub.send((ch, payload));
                format!(":{receivers}\r\n")
            }
            "SUBSCRIBE" => {
                let ch = args.get(1).cloned().unwrap_or_default();
                let rx = state.pubsub.subscribe();
                let ack = format!("*3\r\n{}{}:1\r\n", bulk("subscribe"), bulk(&ch));
                if write_half.write_all(ack.as_bytes()).await.is_err() {
                    break;
                }
                subscribed = Some((ch, rx));
                continue;
            }
            _ => "+OK\r\n".to_owned(),
        };
        if write_half.write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
}

fn make_bus(addr: SocketAddr, channel: &str) -> Arc<RedisBus> {
    let url = format!("redis://{addr}/0");
    let cfg = parse_redis(|k| match k {
        "REDIS_URL" => Some(url.clone()),
        "CHAT_REDIS_CHANNEL" => Some(channel.to_owned()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    RedisBus::from_config(cfg)
}

async fn wait_ready(bus: &RedisBus, expected: bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while bus.ready().await != expected {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("redis bus readiness transition");
}

#[tokio::test]
async fn cross_instance_tickets_pubsub_and_reconnect() {
    let server = MockRedisServer::start("127.0.0.1:0".parse().unwrap()).await;
    let addr = server.addr;
    let bus_a = make_bus(addr, "test:chat:events");
    let bus_b = make_bus(addr, "test:chat:events");
    let tickets_a = Tickets::with_redis(bus_a.clone());
    let tickets_b = Tickets::with_redis(bus_b.clone());
    let hub_a = Hub::with_redis(bus_a.clone());
    let hub_b = Hub::with_redis(bus_b.clone());
    wait_ready(&bus_a, true).await;
    wait_ready(&bus_b, true).await;

    // 1. Cross-instance single-use ticket (only SHA-256 hash stored in Redis).
    let now = OffsetDateTime::now_utc();
    let actor = parent();
    let (raw_ticket, _) = tickets_a.issue(actor, None, now).await.unwrap();
    {
        let keys: Vec<String> = server.state.kv.lock().await.keys().cloned().collect();
        assert_eq!(keys.len(), 1);
        assert!(!keys[0].contains(&raw_ticket));
        assert!(keys[0].ends_with(&hash_hex(&raw_ticket)));
    }
    let consumed = tickets_b.consume(&raw_ticket, now).await.unwrap().unwrap();
    assert_eq!(consumed.0.user, actor.user);
    assert!(tickets_a.consume(&raw_ticket, now).await.unwrap().is_none());
    assert!(tickets_b.consume(&raw_ticket, now).await.unwrap().is_none());

    // Concurrent race across both instances: exactly 1 winner.
    let (race_ticket, _) = tickets_a.issue(actor, None, now).await.unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for i in 0..8 {
        let store = if i % 2 == 0 {
            Tickets::with_redis(bus_a.clone())
        } else {
            Tickets::with_redis(bus_b.clone())
        };
        let t = race_ticket.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            store.consume(&t, now).await.unwrap().is_some()
        }));
    }
    let mut wins = 0;
    for h in handles {
        if h.await.unwrap() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);

    // 2. Cross-instance Pub/Sub fan-out (no self-echo duplicate, scoped visibility).
    let r = room("schedule_request", &actor);
    let mut sub_a = hub_a.register(viewer(actor)).unwrap();
    let mut sub_b = hub_b.register(viewer(actor)).unwrap();
    let mut stranger_b = hub_b.register(viewer(parent())).unwrap();

    let msg = message(&r, "halo lintas pod");
    hub_a.message(&r, &msg);
    let ev_a = tokio::time::timeout(Duration::from_secs(2), sub_a.events.recv())
        .await
        .unwrap()
        .unwrap();
    let ev_b = tokio::time::timeout(Duration::from_secs(2), sub_b.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(ev_a.payload.contains("halo lintas pod"));
    assert!(ev_b.payload.contains("halo lintas pod"));
    // Ensure Hub A did not receive its own published echo.
    assert!(
        tokio::time::timeout(Duration::from_millis(120), sub_a.events.recv())
            .await
            .is_err()
    );
    // Ensure unauthorized viewer on Hub B received nothing.
    assert!(
        tokio::time::timeout(Duration::from_millis(120), stranger_b.events.recv())
            .await
            .is_err()
    );

    hub_a.read(&r, actor.user);
    let read_b = tokio::time::timeout(Duration::from_secs(2), sub_b.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(read_b.payload.contains("conversation.read"));

    // 3. Redis outage fails safely (503/Unavailable, readiness false), then recovers.
    server.shutdown().await;
    wait_ready(&bus_a, false).await;
    wait_ready(&bus_b, false).await;
    assert_eq!(
        tickets_a.issue(actor, None, now).await.unwrap_err(),
        TicketError::Unavailable
    );
    assert_eq!(
        tickets_b.consume("missing", now).await.unwrap_err(),
        TicketError::Unavailable
    );

    let restarted = MockRedisServer::start(addr).await;
    wait_ready(&bus_a, true).await;
    wait_ready(&bus_b, true).await;

    hub_a.message(&r, &message(&r, "sesudah reconnect"));
    let ev_after = tokio::time::timeout(Duration::from_secs(2), sub_b.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(ev_after.payload.contains("sesudah reconnect"));

    hub_a.close();
    hub_b.close();
    restarted.shutdown().await;
}
