//! Shared Redis bus for multi-instance single-use WebSocket tickets and
//! cross-instance Pub/Sub event fan-out. Supports both plain `redis://` and
//! TLS (`rediss://` or `REDIS_TLS=true`).
use futures_util::StreamExt;
use redis::{
    AsyncConnectionConfig, ConnectionAddr, IntoConnectionInfo, ProtocolVersion,
    RedisConnectionInfo, aio::MultiplexedConnection,
};
use std::{
    env,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
use url::Url;
use uuid::Uuid;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
const PING_TIMEOUT: Duration = Duration::from_secs(1);
const RECONNECT_BACKOFF: Duration = Duration::from_secs(1);
const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const DEFAULT_CHANNEL: &str = "kelolakelas:chat:events";
const DEFAULT_TICKET_PREFIX: &str = "kelolakelas:chat:ws_ticket:";

const CONSUME_TICKET_SCRIPT: &str = "
local val = redis.call('GET', KEYS[1])
if val then
  redis.call('DEL', KEYS[1])
end
return val
";

pub struct RedisConfig {
    pub client: redis::Client,
    pub channel: String,
    pub ticket_prefix: String,
}

fn parse_bool(raw: &str) -> Result<bool, &'static str> {
    match raw.trim() {
        "" | "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        _ => Err("invalid REDIS_TLS"),
    }
}

pub fn parse_redis(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<RedisConfig>, &'static str> {
    let val = |k: &str| get(k).map(|s| s.trim().to_owned()).unwrap_or_default();
    let url_raw = val("REDIS_URL");
    let host_raw = val("REDIS_HOST");
    if url_raw.is_empty() && host_raw.is_empty() {
        return Ok(None);
    }

    let tls = parse_bool(&val("REDIS_TLS"))?;
    let channel = {
        let c = val("CHAT_REDIS_CHANNEL");
        if c.is_empty() {
            DEFAULT_CHANNEL.to_owned()
        } else {
            c
        }
    };
    let ticket_prefix = {
        let p = val("CHAT_REDIS_TICKET_PREFIX");
        if p.is_empty() {
            DEFAULT_TICKET_PREFIX.to_owned()
        } else {
            p
        }
    };

    let client = if !url_raw.is_empty() {
        let effective_url = if tls && url_raw.starts_with("redis://") {
            format!("rediss://{}", &url_raw["redis://".len()..])
        } else {
            url_raw
        };
        let parsed = Url::parse(&effective_url).map_err(|_| "invalid REDIS_URL")?;
        if !matches!(parsed.scheme(), "redis" | "rediss") || parsed.host_str().is_none() {
            return Err("invalid REDIS_URL");
        }
        let info = effective_url
            .into_connection_info()
            .map_err(|_| "invalid REDIS_URL")?;
        let mut redis_settings = info.redis_settings().clone();
        redis_settings = redis_settings
            .set_protocol(ProtocolVersion::RESP2)
            .set_skip_set_lib_name();
        redis::Client::open(info.set_redis_settings(redis_settings))
            .map_err(|_| "invalid REDIS_URL")?
    } else {
        let port: u16 = {
            let p = val("REDIS_PORT");
            if p.is_empty() {
                6379
            } else {
                p.parse().map_err(|_| "invalid REDIS_PORT")?
            }
        };
        let db: i64 = {
            let d = val("REDIS_DB");
            if d.is_empty() {
                0
            } else {
                d.parse::<i64>()
                    .ok()
                    .filter(|n| *n >= 0)
                    .ok_or("invalid REDIS_DB")?
            }
        };
        let host = host_raw
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(&host_raw)
            .to_owned();
        if host.is_empty() {
            return Err("invalid REDIS_HOST");
        }
        let addr = if tls {
            ConnectionAddr::TcpTls {
                host,
                port,
                insecure: false,
                tls_params: None,
            }
        } else {
            ConnectionAddr::Tcp(host, port)
        };
        let mut options = RedisConnectionInfo::default()
            .set_db(db)
            .set_protocol(ProtocolVersion::RESP2)
            .set_skip_set_lib_name();
        let password = get("REDIS_PASSWORD").filter(|s| !s.is_empty());
        if let Some(password) = password {
            let username = get("REDIS_USERNAME")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "default".to_owned());
            options = options.set_username(username).set_password(password);
        }
        let info = addr
            .into_connection_info()
            .map_err(|_| "invalid Redis connection settings")?
            .set_redis_settings(options);
        redis::Client::open(info).map_err(|_| "invalid Redis connection settings")?
    };

    Ok(Some(RedisConfig {
        client,
        channel,
        ticket_prefix,
    }))
}

#[derive(Default)]
struct ConnState {
    conn: Option<(u64, MultiplexedConnection)>,
    generation: u64,
    connecting: bool,
    retry_at: Option<Instant>,
}

struct ConnectingGuard<'a> {
    state: &'a StdMutex<ConnState>,
    finished: bool,
}

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.connecting = false;
        if !self.finished {
            state.retry_at = Some(Instant::now() + RECONNECT_BACKOFF);
        }
    }
}

pub struct RedisBus {
    client: redis::Client,
    conn: StdMutex<ConnState>,
    channel: Arc<str>,
    ticket_prefix: Arc<str>,
    node_id: Uuid,
    subscriber_ready: Arc<AtomicBool>,
}

impl RedisBus {
    pub fn from_config(config: RedisConfig) -> Arc<Self> {
        Arc::new(Self {
            client: config.client,
            conn: StdMutex::new(ConnState::default()),
            channel: Arc::from(config.channel),
            ticket_prefix: Arc::from(config.ticket_prefix),
            node_id: Uuid::new_v4(),
            subscriber_ready: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn from_env() -> Result<Option<Arc<Self>>, &'static str> {
        parse_redis(|key| env::var(key).ok()).map(|cfg| cfg.map(Self::from_config))
    }

    pub(crate) fn node_id(&self) -> Uuid {
        self.node_id
    }

    pub async fn ready(&self) -> bool {
        self.subscriber_ready.load(Ordering::Relaxed) && self.ping().await
    }

    pub async fn ping(&self) -> bool {
        let (generation, mut conn) =
            match tokio::time::timeout(PING_TIMEOUT, self.connection()).await {
                Ok(Ok(pair)) => pair,
                _ => return false,
            };
        let result = tokio::time::timeout(
            PING_TIMEOUT,
            redis::cmd("PING").query_async::<String>(&mut conn),
        )
        .await;
        match result {
            Ok(Ok(reply)) => reply.eq_ignore_ascii_case("PONG"),
            Ok(Err(err)) => {
                self.reset_if_broken(generation, &err);
                false
            }
            Err(_) => {
                self.clear_generation(generation);
                false
            }
        }
    }

    async fn connection(&self) -> Result<(u64, MultiplexedConnection), ()> {
        {
            let mut state = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((generation, conn)) = &state.conn {
                return Ok((*generation, conn.clone()));
            }
            if state.connecting || state.retry_at.is_some_and(|at| Instant::now() < at) {
                return Err(());
            }
            state.connecting = true;
        }
        let mut guard = ConnectingGuard {
            state: &self.conn,
            finished: false,
        };
        let cfg = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(CONNECT_TIMEOUT))
            .set_response_timeout(Some(RESPONSE_TIMEOUT));
        let result = self
            .client
            .get_multiplexed_async_connection_with_config(&cfg)
            .await;
        guard.finished = true;
        let mut state = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        state.connecting = false;
        match result {
            Ok(conn) => {
                state.generation = state.generation.wrapping_add(1);
                let generation = state.generation;
                state.conn = Some((generation, conn.clone()));
                state.retry_at = None;
                Ok((generation, conn))
            }
            Err(_) => {
                state.retry_at = Some(Instant::now() + RECONNECT_BACKOFF);
                Err(())
            }
        }
    }

    fn clear_generation(&self, generation: u64) {
        let mut state = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if state.conn.as_ref().is_some_and(|(g, _)| *g == generation) {
            state.conn = None;
        }
    }

    fn reset_if_broken(&self, generation: u64, error: &redis::RedisError) {
        if error.is_io_error() || error.is_connection_dropped() || error.is_timeout() {
            self.clear_generation(generation);
        }
    }

    fn ticket_key(&self, hash_hex: &str) -> String {
        format!("{}{hash_hex}", self.ticket_prefix)
    }

    pub(crate) async fn set_ticket(
        &self,
        hash_hex: &str,
        payload: &str,
        ttl_ms: u64,
    ) -> Result<(), ()> {
        let (generation, mut conn) = self.connection().await?;
        let res = redis::cmd("SET")
            .arg(self.ticket_key(hash_hex))
            .arg(payload)
            .arg("PX")
            .arg(ttl_ms)
            .query_async::<()>(&mut conn)
            .await;
        if let Err(err) = res {
            self.reset_if_broken(generation, &err);
            return Err(());
        }
        Ok(())
    }

    pub(crate) async fn take_ticket(&self, hash_hex: &str) -> Result<Option<String>, ()> {
        let (generation, mut conn) = self.connection().await?;
        let res = redis::cmd("EVAL")
            .arg(CONSUME_TICKET_SCRIPT)
            .arg(1)
            .arg(self.ticket_key(hash_hex))
            .query_async::<Option<String>>(&mut conn)
            .await;
        match res {
            Ok(value) => Ok(value),
            Err(err) => {
                self.reset_if_broken(generation, &err);
                Err(())
            }
        }
    }

    pub(crate) async fn publish(&self, payload: &str) -> Result<(), ()> {
        let (generation, mut conn) = self.connection().await?;
        let res = redis::cmd("PUBLISH")
            .arg(self.channel.as_ref())
            .arg(payload)
            .query_async::<i64>(&mut conn)
            .await;
        if let Err(err) = res {
            self.reset_if_broken(generation, &err);
            return Err(());
        }
        Ok(())
    }

    pub(crate) fn spawn_subscriber(
        self: &Arc<Self>,
        on_message: impl Fn(String) + Send + Sync + 'static,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let client = self.client.clone();
        let channel = self.channel.clone();
        let ready = self.subscriber_ready.clone();
        tokio::spawn(async move {
            let mut backoff = INITIAL_BACKOFF;
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let connect = tokio::select! {
                    res = tokio::time::timeout(CONNECT_TIMEOUT, client.get_async_pubsub()) => res,
                    _ = shutdown.changed() => break,
                };
                let mut pubsub = match connect {
                    Ok(Ok(ps)) => ps,
                    _ => {
                        ready.store(false, Ordering::Relaxed);
                        eprintln!("chat-server: Redis pub/sub unavailable; retrying");
                        tokio::select! {
                            _ = tokio::time::sleep(backoff) => {},
                            _ = shutdown.changed() => break,
                        }
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                };
                let subscribed = tokio::select! {
                    res = tokio::time::timeout(RESPONSE_TIMEOUT, pubsub.subscribe(channel.as_ref())) => res,
                    _ = shutdown.changed() => break,
                };
                if !matches!(subscribed, Ok(Ok(()))) {
                    ready.store(false, Ordering::Relaxed);
                    eprintln!("chat-server: Redis pub/sub subscribe failed; retrying");
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {},
                        _ = shutdown.changed() => break,
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }

                ready.store(true, Ordering::Relaxed);
                backoff = INITIAL_BACKOFF;
                let mut stream = pubsub.on_message();
                loop {
                    tokio::select! {
                        msg = stream.next() => {
                            let Some(msg) = msg else {
                                ready.store(false, Ordering::Relaxed);
                                eprintln!("chat-server: Redis pub/sub disconnected; reconnecting");
                                break;
                            };
                            if let Ok(payload) = msg.get_payload::<String>() {
                                on_message(payload);
                            }
                        }
                        _ = shutdown.changed() => {
                            ready.store(false, Ordering::Relaxed);
                            return;
                        }
                    }
                }
                drop(stream);
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {},
                    _ = shutdown.changed() => break,
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            ready.store(false, Ordering::Relaxed);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn parse_map(pairs: &[(&str, &str)]) -> Result<Option<RedisConfig>, &'static str> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        parse_redis(|k| map.get(k).cloned())
    }

    #[test]
    fn parses_empty_plain_tls_and_invalid_redis_env() {
        assert!(parse_map(&[]).unwrap().is_none());

        let plain = parse_map(&[("REDIS_URL", "redis://127.0.0.1:6379/0")])
            .unwrap()
            .unwrap();
        assert_eq!(plain.channel, DEFAULT_CHANNEL);
        assert_eq!(plain.ticket_prefix, DEFAULT_TICKET_PREFIX);

        let tls_url = parse_map(&[
            ("REDIS_URL", "redis://cache.example.test:6380/1"),
            ("REDIS_TLS", "true"),
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(
            tls_url.client.get_connection_info().addr(),
            ConnectionAddr::TcpTls { port: 6380, .. }
        ));

        let rediss = parse_map(&[("REDIS_URL", "rediss://user:pass@cache.example.test:6380/0")])
            .unwrap()
            .unwrap();
        assert!(matches!(
            rediss.client.get_connection_info().addr(),
            ConnectionAddr::TcpTls { port: 6380, .. }
        ));

        let host_tls = parse_map(&[
            ("REDIS_HOST", "cache.example.test"),
            ("REDIS_PORT", "6380"),
            ("REDIS_PASSWORD", "secret"),
            ("REDIS_TLS", "1"),
            ("CHAT_REDIS_CHANNEL", "custom:events"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(host_tls.channel, "custom:events");
        assert!(matches!(
            host_tls.client.get_connection_info().addr(),
            ConnectionAddr::TcpTls { port: 6380, .. }
        ));

        assert!(parse_map(&[("REDIS_URL", "http://127.0.0.1:6379")]).is_err());
        assert!(parse_map(&[("REDIS_HOST", "127.0.0.1"), ("REDIS_PORT", "nope")]).is_err());
        assert!(parse_map(&[("REDIS_HOST", "127.0.0.1"), ("REDIS_TLS", "maybe")]).is_err());
        assert!(parse_map(&[("REDIS_HOST", "127.0.0.1"), ("REDIS_DB", "-1")]).is_err());
    }
}
