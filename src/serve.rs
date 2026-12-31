//! The HTTP listener: Go `net/http` accept loop and per-connection deadlines.
//!
//! `serve` is the counterpart of Go's `Server.Serve`: accept, spawn a task per
//! connection, and on shutdown stop accepting and wait for the connections that
//! are still running. `connection` wires one accepted socket to hyper with the
//! `Clock` and `track` layer from `limits`, so the four Go timeouts are real
//! socket deadlines rather than handler checks.

use crate::limits::{Clock, Limited, Limits, track};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Serve `app` on `listener` until `shutdown` resolves, then stop accepting,
/// tell every keep-alive connection to close after its current response (Go's
/// `Server.Shutdown` closes idle connections and waits for active ones), and
/// wait for them to finish.
pub async fn serve(
    listener: TcpListener,
    app: axum::Router,
    limits: Limits,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), &'static str> {
    let (stop, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop.send(true);
    });
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (socket, _) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        eprintln!("chat-server: accept error: {error}");
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                            _ = stop_rx.changed() => break,
                        }
                        continue;
                    }
                };
                let _ = socket.set_nodelay(true);
                let app = app.clone();
                connections.spawn(connection(socket, app, limits, stop_rx.clone()));
            }
            _ = stop_rx.changed() => break,
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
    Ok(())
}

/// Serve one HTTP connection with Go `net/http` deadline semantics.
///
/// - The request head must arrive within `read_header` from its first byte.
/// - Once the head is parsed, the request body must arrive within `read`
///   from the request start (`wholeReqDeadline`).
/// - The response must be written within `write` of the request start.
/// - Between requests on a keep-alive connection, the client may stay quiet
///   for `idle` before the next byte.
///
/// The socket is wrapped in `Limited` so the limits are real socket
/// read/write deadlines. After a 101 upgrade the `track` layer disarms the
/// clock: hyper owns the upgraded IO, which mirrors the Go server losing its
/// deadlines to a hijack.
pub async fn connection(
    socket: TcpStream,
    app: axum::Router,
    limits: Limits,
    mut stop: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;

    let clock = Clock::new(limits);
    let io = Limited::new(socket, clock.clone());
    let app = app.layer(axum::middleware::from_fn_with_state(clock, track));
    let mut builder = Builder::new(TokioExecutor::new());
    builder.http1();
    let service = TowerToHyperService::new(app);
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
    tokio::pin!(conn);
    tokio::select! {
        result = &mut conn => result?,
        _ = async {
            // Already shutting down: stop the keep-alive loop right away.
            if *stop.borrow() { return }
            let _ = stop.changed().await;
        } => {
            // Go's `Server.Shutdown`: idle connections close now, an active one
            // closes after its current response instead of being cut.
            conn.as_mut().graceful_shutdown();
            conn.await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Service, router};
    use axum::Router;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::hmac;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Instant;
    use uuid::Uuid;

    fn test_router() -> Router {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/chat")
            .unwrap();
        router_with_pool(pool)
    }

    fn router_with_pool(pool: sqlx::PgPool) -> Router {
        let service = Service::new(
            pool,
            crate::Identity::new("localhost:50051", Duration::from_millis(50)).unwrap(),
            crate::Academic::new("http://localhost:8081", "test", Duration::from_millis(50))
                .unwrap(),
        );
        router(service, "test".into(), "shared-secret".into())
    }

    /// A parent token signed with the router's test secret.
    fn parent_token(exp: i64) -> String {
        let claims = serde_json::json!({"user_id": Uuid::new_v4(), "is_parent": true, "exp": exp});
        let raw = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, b"test"), raw.as_bytes());
        format!("{raw}.{}", URL_SAFE_NO_PAD.encode(tag))
    }

    fn limits(read_header: u64, read: u64, write: u64, idle: u64) -> Limits {
        Limits {
            read_header: Duration::from_secs(read_header),
            read: Duration::from_secs(read),
            write: Duration::from_secs(write),
            idle: Duration::from_secs(idle),
        }
    }

    async fn start(limits: Limits) -> std::net::SocketAddr {
        let (address, tx, handle) = start_with_shutdown(limits).await;
        // Dropping the sender would resolve `shutdown` and stop the server, so
        // hold it (and the task) for the whole test.
        tokio::spawn(async move {
            let _keep = (tx, handle);
            std::future::pending::<()>().await;
        });
        address
    }

    /// Starts a server whose shutdown is triggered by sending `()`.
    async fn start_with_shutdown(
        limits: Limits,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<Result<(), &'static str>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = test_router();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            serve(listener, app, limits, async move {
                let _ = rx.await;
            })
            .await
        });
        (address, tx, handle)
    }

    #[tokio::test]
    async fn stalled_database_times_out_without_affecting_liveness() {
        // Accept the TCP connection but never finish the PostgreSQL handshake.
        let database = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "postgres://user:secret@{}/chat",
            database.local_addr().unwrap()
        );
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy(&url)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(
            listener,
            router_with_pool(pool),
            limits(5, 30, 30, 120),
            std::future::pending(),
        ));

        let mut socket = TcpStream::connect(address).await.unwrap();
        socket
            .write_all(b"GET /ready HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let (_connection, _) = tokio::time::timeout(Duration::from_secs(3), database.accept())
            .await
            .unwrap()
            .unwrap();
        let (head, body) = read_response(&mut socket, Duration::from_secs(3)).await;
        assert!(head.starts_with("HTTP/1.1 503 "));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "status": "unavailable",
                "service": "chat-service",
                "components": {"database": "unavailable"}
            })
        );

        socket
            .write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let (head, body) = read_response(&mut socket, Duration::from_secs(3)).await;
        assert!(head.starts_with("HTTP/1.1 200 "));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"status": "healthy", "service": "chat-service"})
        );
    }

    /// Go's `Server.Shutdown`: an idle keep-alive connection is closed at once
    /// when shutdown runs, so the server exits well before the shutdown budget.
    #[tokio::test]
    async fn shutdown_closes_an_idle_keep_alive_connection_promptly() {
        let (address, trigger, server) = start_with_shutdown(limits(5, 30, 30, 120)).await;
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket
            .write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let (text, _) = read_response(&mut socket, Duration::from_secs(3)).await;
        assert!(text.starts_with("HTTP/1.1 200 "), "status: {text}");
        // Idle keep-alive socket, then ask the server to shut down.
        trigger.send(()).unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server did not finish shutdown promptly")
            .expect("join");
        assert!(stopped.is_ok(), "server error: {stopped:?}");
        let (extra, closed) = read_to_close(&mut socket, Duration::from_secs(2)).await;
        assert!(closed, "idle connection not closed by shutdown");
        assert!(extra.is_empty(), "unexpected bytes: {extra:?}");
    }

    /// A request in flight when shutdown runs still gets its response, then the
    /// connection closes (Go's Shutdown waits for active requests).
    #[tokio::test]
    async fn shutdown_waits_for_an_in_flight_request_then_closes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/slow",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_millis(600)).await;
                axum::Json(serde_json::json!({"served": true}))
            }),
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve(listener, app, limits(5, 30, 30, 120), async move {
                let _ = rx.await;
            })
            .await
        });
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket
            .write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(()).unwrap();
        let (text, body) = read_response(&mut socket, Duration::from_secs(3)).await;
        assert!(text.starts_with("HTTP/1.1 200 "), "status: {text}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"served": true})
        );
        let stopped = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server did not finish shutdown")
            .expect("join");
        assert!(stopped.is_ok(), "server error: {stopped:?}");
        let (_, closed) = read_to_close(&mut socket, Duration::from_secs(2)).await;
        assert!(closed, "connection not closed after shutdown");
    }

    /// Reads until the peer closes or `budget` elapses; returns the bytes read
    /// and whether the peer closed.
    async fn read_to_close(socket: &mut TcpStream, budget: Duration) -> (Vec<u8>, bool) {
        let deadline = Instant::now() + budget;
        let mut data = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return (data, false);
            }
            match tokio::time::timeout(left, socket.read(&mut chunk)).await {
                Ok(Ok(0)) => return (data, true),
                Ok(Ok(n)) => data.extend_from_slice(&chunk[..n]),
                Ok(Err(_)) => return (data, true),
                Err(_) => return (data, false),
            }
        }
    }

    /// Reads one response head (through the blank line), or what arrived
    /// before `budget` ran out.
    async fn read_head(socket: &mut TcpStream, budget: Duration) -> Vec<u8> {
        let deadline = Instant::now() + budget;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if head.ends_with(b"\r\n\r\n") {
                return head;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return head;
            }
            match tokio::time::timeout(left, socket.read(&mut byte)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return head,
                Ok(Ok(_)) => head.push(byte[0]),
                Err(_) => return head,
            }
        }
    }

    /// Reads one full response (head plus a Content-Length body), leaving the
    /// connection positioned at the next response.
    async fn read_response(socket: &mut TcpStream, budget: Duration) -> (String, Vec<u8>) {
        let head = read_head(socket, budget).await;
        let text = String::from_utf8_lossy(&head).to_string();
        let length = text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let mut body = vec![0u8; length];
        if length > 0 {
            tokio::time::timeout(budget, socket.read_exact(&mut body))
                .await
                .expect("body timeout")
                .expect("body eof");
        }
        (text, body)
    }

    /// Go's ReadHeaderTimeout: a client that sends a partial head and then
    /// stalls is closed with no response at the configured deadline.
    #[tokio::test]
    async fn slow_header_is_closed_with_no_response_at_the_read_header_deadline() {
        let address = start(limits(1, 4, 4, 4)).await;
        let mut socket = TcpStream::connect(address).await.unwrap();
        let started = Instant::now();
        socket
            .write_all(b"POST /api/v1/chat/conversations HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let (data, closed) = read_to_close(&mut socket, Duration::from_secs(5)).await;
        let elapsed = started.elapsed();
        assert!(closed, "connection not closed: {data:?}");
        assert!(data.is_empty(), "unexpected response bytes: {data:?}");
        assert!(
            elapsed >= Duration::from_millis(800) && elapsed < Duration::from_millis(3500),
            "closed at {elapsed:?}"
        );
    }

    /// Go's ReadTimeout: a slow request body fails the handler's body read,
    /// which chat maps to 400 Invalid request, and the server adds
    /// `Connection: close`.
    #[tokio::test]
    async fn slow_body_is_answered_400_with_connection_close_at_the_read_deadline() {
        let address = start(limits(5, 2, 30, 30)).await;
        let token = parent_token(4_000_000_000);
        let mut socket = TcpStream::connect(address).await.unwrap();
        let wire = format!(
            "POST /api/v1/chat/conversations HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
Content-Type: application/json\r\nContent-Length: 80\r\n\r\n{{\"kind\":\"staff\""
        );
        let started = Instant::now();
        socket.write_all(wire.as_bytes()).await.unwrap();
        // Never send the rest of the body.
        let (data, closed) = read_to_close(&mut socket, Duration::from_secs(6)).await;
        let elapsed = started.elapsed();
        let text = String::from_utf8_lossy(&data).to_string();
        assert!(closed, "connection not closed: {text}");
        assert!(
            text.starts_with("HTTP/1.1 400 "),
            "unexpected response: {text}"
        );
        let lower = text.to_ascii_lowercase();
        assert!(
            lower.contains("connection: close"),
            "missing Connection: close: {text}"
        );
        let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).unwrap(),
            serde_json::json!({"status":"error","message":"Invalid request","data":null})
        );
        assert!(
            elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_millis(3800),
            "answered at {elapsed:?}"
        );
    }

    /// Go's IdleTimeout: after a 200 on a keep-alive connection the server
    /// waits `idle` for the next request byte and then closes.
    #[tokio::test]
    async fn idle_keep_alive_connection_is_closed_at_the_idle_deadline() {
        let address = start(limits(5, 30, 30, 1)).await;
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket
            .write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let (text, body) = read_response(&mut socket, Duration::from_secs(3)).await;
        assert!(text.starts_with("HTTP/1.1 200 "), "status: {text}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"status":"healthy","service":"chat-service"})
        );
        let replied = Instant::now();
        let (extra, closed) = read_to_close(&mut socket, Duration::from_secs(5)).await;
        let idle = replied.elapsed();
        assert!(closed, "keep-alive connection not closed");
        assert!(extra.is_empty(), "unexpected bytes: {extra:?}");
        assert!(
            idle >= Duration::from_millis(800) && idle < Duration::from_millis(3500),
            "idle close at {idle:?}"
        );
    }

    /// A second request on the same connection is served before the idle
    /// deadline, so an active keep-alive connection is not cut.
    #[tokio::test]
    async fn keep_alive_serves_a_second_request_before_the_idle_deadline() {
        let address = start(limits(5, 30, 30, 3)).await;
        let mut socket = TcpStream::connect(address).await.unwrap();
        for _ in 0..2 {
            socket
                .write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
                .await
                .unwrap();
            let (text, body) = read_response(&mut socket, Duration::from_secs(3)).await;
            assert!(text.starts_with("HTTP/1.1 200 "), "status: {text}");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({"status":"healthy","service":"chat-service"})
            );
        }
    }

    /// Go's WriteTimeout: a handler that does not return until after the
    /// write deadline has passed is closed with no response when its reply is
    /// written (the write fails on the expired socket deadline).
    #[tokio::test]
    async fn handler_blocked_past_the_write_deadline_is_closed_without_a_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // A handler that waits 2 s and then answers; the write deadline is 1 s.
        let app = Router::new().route(
            "/slow",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_millis(2000)).await;
                axum::Json(serde_json::json!({"slow": true}))
            }),
        );
        tokio::spawn(async move {
            let _ = serve(listener, app, limits(5, 30, 1, 30), std::future::pending()).await;
        });
        let mut socket = TcpStream::connect(address).await.unwrap();
        let started = Instant::now();
        socket
            .write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let (data, closed) = read_to_close(&mut socket, Duration::from_secs(6)).await;
        let elapsed = started.elapsed();
        assert!(closed, "connection not closed: {data:?}");
        assert!(
            data.is_empty(),
            "response arrived after the write deadline: {}",
            String::from_utf8_lossy(&data)
        );
        assert!(
            elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_millis(4000),
            "closed at {elapsed:?}"
        );
    }

    /// An upgraded WebSocket survives all four HTTP timeouts: Go clears the
    /// socket deadlines at hijack, so a frame still arrives long after the
    /// HTTP limits would have fired.
    #[tokio::test]
    async fn upgraded_websocket_is_not_cut_by_http_timeouts() {
        let address = start(limits(1, 1, 1, 1)).await;
        let token = parent_token(4_000_000_000);
        // Mint a ws ticket over plain HTTP.
        let mut http = TcpStream::connect(address).await.unwrap();
        let request = format!(
            "POST /api/v1/chat/ws-tickets HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
Connection: close\r\nContent-Length: 0\r\n\r\n"
        );
        http.write_all(request.as_bytes()).await.unwrap();
        let (raw, _) = read_to_close(&mut http, Duration::from_secs(3)).await;
        let text = String::from_utf8_lossy(&raw).to_string();
        let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().trim();
        let json: serde_json::Value = serde_json::from_str(body).expect("ticket json");
        let ticket = json["data"]["ticket"].as_str().expect("ticket").to_owned();
        // Upgrade on a fresh socket and keep it past every HTTP deadline.
        let mut socket = TcpStream::connect(address).await.unwrap();
        let upgrade = format!(
            "GET /api/v1/chat/ws?ticket={ticket} HTTP/1.1\r\nHost: x\r\nOrigin: http://x\r\n\
Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        socket.write_all(upgrade.as_bytes()).await.unwrap();
        let head = read_head(&mut socket, Duration::from_secs(3)).await;
        let text = String::from_utf8_lossy(&head).to_string();
        assert!(text.starts_with("HTTP/1.1 101 "), "upgrade status: {text}");
        // Sleep past all four 1 s HTTP limits, then send a masked ping
        // (payload "ping", mask key 1,2,3,4).
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let mask = [1u8, 2, 3, 4];
        let mut ping = vec![0x89u8, 0x80 | 4];
        ping.extend(mask);
        for (byte, key) in b"ping".iter().zip(mask.iter()) {
            ping.push(*byte ^ *key);
        }
        socket.write_all(&ping).await.unwrap();
        let mut frame_head = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut frame_head))
            .await
            .expect("no pong after HTTP timeouts")
            .expect("socket ended");
        assert_eq!(frame_head[0] & 0x0f, 10, "expected a pong frame");
        let length = (frame_head[1] & 0x7f) as usize;
        let mut payload = vec![0u8; length];
        socket.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, b"ping");
    }
}
