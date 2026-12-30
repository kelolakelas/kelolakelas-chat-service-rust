//! Real Redis 7 cross-instance WebSocket ticket & Pub/Sub integration test.

use std::{
    future::Future,
    pin::Pin,
    process::Stdio,
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use prost_types::{Struct, Value as ProtoValue, value::Kind};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::oneshot,
    time::timeout,
};
use tonic::{
    Request, Response, Status,
    body::Body as TonicBody,
    codegen::http::{Request as HttpRequest, Response as HttpResponse},
    server::{Grpc, NamedService, UnaryService},
    transport::Server,
};
use tonic_prost::ProstCodec;
use uuid::Uuid;

const JWT_SECRET: &str = "chat-redis-test-jwt-secret";
const INTERNAL_CRED: &str = "chat-redis-test-internal";

#[derive(Clone)]
struct AllowAllPermMock;
impl NamedService for AllowAllPermMock {
    const NAME: &'static str = "tenant.PermissionService";
}
struct AllowAllSvc;
impl UnaryService<Struct> for AllowAllSvc {
    type Response = Struct;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Struct>, Status>> + Send>>;
    fn call(&mut self, _req: Request<Struct>) -> Self::Future {
        let reply = Struct {
            fields: [(
                "allowed".to_string(),
                ProtoValue {
                    kind: Some(Kind::BoolValue(true)),
                },
            )]
            .into_iter()
            .collect(),
        };
        Box::pin(async move { Ok(Response::new(reply)) })
    }
}
impl tonic::codegen::Service<HttpRequest<TonicBody>> for AllowAllPermMock {
    type Response = HttpResponse<TonicBody>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: HttpRequest<TonicBody>) -> Self::Future {
        Box::pin(async move {
            let mut grpc = Grpc::new(ProstCodec::default());
            Ok(grpc.unary(AllowAllSvc, req).await)
        })
    }
}

#[derive(Clone)]
struct ActiveMemberMock;
impl NamedService for ActiveMemberMock {
    const NAME: &'static str = "tenant.MembershipService";
}
struct ActiveMemberSvc;
impl UnaryService<Struct> for ActiveMemberSvc {
    type Response = Struct;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Struct>, Status>> + Send>>;
    fn call(&mut self, _req: Request<Struct>) -> Self::Future {
        let reply = Struct {
            fields: [(
                "active".to_string(),
                ProtoValue {
                    kind: Some(Kind::BoolValue(true)),
                },
            )]
            .into_iter()
            .collect(),
        };
        Box::pin(async move { Ok(Response::new(reply)) })
    }
}
impl tonic::codegen::Service<HttpRequest<TonicBody>> for ActiveMemberMock {
    type Response = HttpResponse<TonicBody>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: HttpRequest<TonicBody>) -> Self::Future {
        Box::pin(async move {
            let mut grpc = Grpc::new(ProstCodec::default());
            Ok(grpc.unary(ActiveMemberSvc, req).await)
        })
    }
}

fn require_env() -> Option<(String, String)> {
    let db = std::env::var("TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let redis = std::env::var("TEST_REDIS_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    match (db, redis) {
        (Some(d), Some(r)) => Some((d, r)),
        _ => {
            if std::env::var("CI_REQUIRE_REDIS_TESTS").as_deref() == Ok("1")
                || std::env::var("CI_REQUIRE_DB_TESTS").as_deref() == Ok("1")
            {
                panic!(
                    "CI_REQUIRE_REDIS_TESTS/CI_REQUIRE_DB_TESTS=1 but TEST_DATABASE_URL or TEST_REDIS_URL is not set"
                );
            }
            None
        }
    }
}

fn mint_token(user_id: Uuid, tenant_id: Uuid) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "user_id": user_id.to_string(),
            "tenant_id": tenant_id.to_string(),
            "role_id": Uuid::new_v4().to_string(),
            "member_id": Uuid::new_v4().to_string(),
            "is_parent": false,
            "exp": now + 300
        }))
        .unwrap(),
    );
    let signing = format!("{header}.{body}");
    let sig = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, JWT_SECRET.as_bytes()),
        signing.as_bytes(),
    );
    format!("{signing}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

async fn spawn_instance(
    db_url: &str,
    redis_url: &str,
    grpc_port: u16,
    channel: &str,
    prefix: &str,
) -> (u16, Child) {
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(env!("CARGO_BIN_EXE_chat-server"))
        .env_clear()
        .envs([
            ("PORT", port.to_string()),
            ("DATABASE_URL", db_url.to_string()),
            ("REDIS_URL", redis_url.to_string()),
            ("CHAT_REDIS_CHANNEL", channel.to_string()),
            ("CHAT_REDIS_TICKET_PREFIX", prefix.to_string()),
            ("JWT_SECRET", JWT_SECRET.into()),
            ("INTERNAL_SERVICE_CREDENTIAL", INTERNAL_CRED.into()),
            ("IDENTITY_GRPC_HOST", format!("127.0.0.1:{grpc_port}")),
            ("ACADEMIC_SERVICE_URL", "http://127.0.0.1:1".into()),
            ("DB_MAX_CONNECTIONS", "4".into()),
        ])
        .kill_on_drop(true)
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn chat-server");

    let client = Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(r) = client
                .get(format!("http://127.0.0.1:{port}/ready"))
                .send()
                .await
                && r.status() == StatusCode::OK
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("chat-server instance ready with Redis");
    (port, child)
}

async fn ws_upgrade(port: u16, ticket: &str) -> (u16, Option<TcpStream>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET /api/v1/chat/ws?ticket={ticket} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = vec![0_u8; 1024];
    let n = stream.read(&mut buf).await.unwrap();
    let head = String::from_utf8_lossy(&buf[..n]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if status == 101 {
        (status, Some(stream))
    } else {
        (status, None)
    }
}

#[tokio::test]
#[ignore = "requires Redis"]
async fn real_redis_cross_instance_single_use_ticket_and_pubsub() {
    let Some((db_url, redis_url)) = require_env() else {
        return;
    };

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_port = grpc_listener.local_addr().unwrap().port();
    let (grpc_stop, grpc_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let incoming = tonic::transport::server::TcpIncoming::from(grpc_listener);
        let _ = Server::builder()
            .add_service(AllowAllPermMock)
            .add_service(ActiveMemberMock)
            .serve_with_incoming_shutdown(incoming, async {
                let _ = grpc_rx.await;
            })
            .await;
    });

    let run_id = Uuid::new_v4().simple().to_string();
    let channel = format!("kel:test:chat:{run_id}:events");
    let prefix = format!("kel:test:chat:{run_id}:ticket:");

    let (port_a, mut child_a) =
        spawn_instance(&db_url, &redis_url, grpc_port, &channel, &prefix).await;
    let (port_b, mut child_b) =
        spawn_instance(&db_url, &redis_url, grpc_port, &channel, &prefix).await;

    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let tenant = Uuid::new_v4();
    let user = Uuid::new_v4();
    let tok = mint_token(user, tenant);

    // 1. Issue ticket on instance A, race two upgrades on instance B -> exactly 1 gets 101.
    let ticket_body: Value = client
        .post(format!("http://127.0.0.1:{port_a}/api/v1/chat/ws-tickets"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ticket = ticket_body["data"]["ticket"].as_str().unwrap().to_string();

    let t1 = ticket.clone();
    let t2 = ticket.clone();
    let (u1, u2) = tokio::join!(ws_upgrade(port_b, &t1), ws_upgrade(port_b, &t2));
    let wins = [u1.0, u2.0].into_iter().filter(|s| *s == 101).count();
    assert_eq!(
        wins, 1,
        "expected exactly 1 upgrade 101, got ({}, {})",
        u1.0, u2.0
    );
    let mut ws = u1.1.or(u2.1).expect("winning websocket");

    // 2. Create conversation & send message on instance A -> instance B WS receives realtime frame.
    let conv: Value = client
        .post(format!(
            "http://127.0.0.1:{port_a}/api/v1/chat/conversations"
        ))
        .bearer_auth(&tok)
        .json(&json!({"kind": "staff"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_id = conv["data"]["id"].as_str().unwrap().to_string();

    let msg_res = client
        .post(format!(
            "http://127.0.0.1:{port_a}/api/v1/chat/conversations/{conv_id}/messages"
        ))
        .bearer_auth(&tok)
        .json(&json!({
            "body": "Cross-instance Redis PubSub!",
            "client_message_id": format!("pubsub-{}", Uuid::new_v4())
        }))
        .send()
        .await
        .unwrap();
    assert!(msg_res.status().is_success());

    let mut frame = vec![0_u8; 4096];
    let n = timeout(Duration::from_secs(5), ws.read(&mut frame))
        .await
        .expect("realtime frame via Redis pubsub")
        .unwrap();
    let text = String::from_utf8_lossy(&frame[..n]);
    assert!(
        text.contains("Cross-instance Redis PubSub!"),
        "unexpected WS frame payload: {text}"
    );

    drop(ws);
    for child in [&mut child_a, &mut child_b] {
        let pid = child.id().unwrap().to_string();
        let _ = Command::new("/bin/kill")
            .args(["-TERM", &pid])
            .status()
            .await;
        let _ = timeout(Duration::from_secs(10), child.wait()).await;
    }
    let _ = grpc_stop.send(());
}
