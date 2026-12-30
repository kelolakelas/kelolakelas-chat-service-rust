//! Real PostgreSQL 18 integration tests for `chat-server`.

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
use sqlx::PgPool;
use tokio::{net::TcpListener, process::Command, sync::oneshot, time::timeout};
use tonic::{
    Request, Response, Status,
    body::Body as TonicBody,
    codegen::http::{Request as HttpRequest, Response as HttpResponse},
    server::{Grpc, NamedService, UnaryService},
    transport::Server,
};
use tonic_prost::ProstCodec;
use uuid::Uuid;

const JWT_SECRET: &str = "chat-test-jwt-secret";
const INTERNAL_CRED: &str = "chat-test-internal-cred";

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

fn database_url() -> Option<String> {
    if let Ok(url) = std::env::var("TEST_DATABASE_URL")
        && !url.trim().is_empty()
    {
        return Some(url);
    }
    if std::env::var("CI_REQUIRE_DB_TESTS").as_deref() == Ok("1") {
        panic!("CI_REQUIRE_DB_TESTS=1 but TEST_DATABASE_URL is not set");
    }
    None
}

fn mint_jwt(payload: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signing = format!("{header}.{body}");
    let sig = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, JWT_SECRET.as_bytes()),
        signing.as_bytes(),
    );
    format!("{signing}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn member_token(user_id: Uuid, tenant_id: Uuid) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    mint_jwt(&json!({
        "user_id": user_id.to_string(),
        "tenant_id": tenant_id.to_string(),
        "role_id": Uuid::new_v4().to_string(),
        "member_id": Uuid::new_v4().to_string(),
        "is_parent": false,
        "exp": now + 300
    }))
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn chat_server_rest_idempotency_isolation_and_internal_guards() {
    let Some(db_url) = database_url() else {
        return;
    };

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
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

    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_chat-server"))
        .env_clear()
        .envs([
            ("PORT", port.to_string()),
            ("DATABASE_URL", db_url.clone()),
            ("JWT_SECRET", JWT_SECRET.into()),
            ("INTERNAL_SERVICE_CREDENTIAL", INTERNAL_CRED.into()),
            (
                "IDENTITY_GRPC_HOST",
                format!("127.0.0.1:{}", grpc_addr.port()),
            ),
            ("ACADEMIC_SERVICE_URL", "http://127.0.0.1:1".into()),
            ("DB_MAX_CONNECTIONS", "4".into()),
        ])
        .kill_on_drop(true)
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn chat-server");

    let base = format!("http://127.0.0.1:{port}");
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(r) = client.get(format!("{base}/ready")).send().await
                && r.status() == StatusCode::OK
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("chat-server ready");

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let user_a = Uuid::new_v4();
    let user_b = Uuid::new_v4();
    let tok_a = member_token(user_a, tenant_a);
    let tok_b = member_token(user_b, tenant_b);

    // 1. Create staff conversation for tenant A.
    let conv_res = client
        .post(format!("{base}/api/v1/chat/conversations"))
        .bearer_auth(&tok_a)
        .json(&json!({"kind": "staff"}))
        .send()
        .await
        .unwrap();
    let status = conv_res.status();
    let conv_body: Value = conv_res.json().await.unwrap();
    assert!(
        status == StatusCode::CREATED || status == StatusCode::OK,
        "status={status} body={conv_body}"
    );
    let conv_id = conv_body["data"]["id"].as_str().unwrap().to_string();

    // 2. Send message twice with same client_message_id (idempotent).
    let client_msg_id = format!("msg-{}", Uuid::new_v4());
    let send1: Value = client
        .post(format!(
            "{base}/api/v1/chat/conversations/{conv_id}/messages"
        ))
        .bearer_auth(&tok_a)
        .json(&json!({"body": "Halo tim", "client_message_id": client_msg_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_id = send1["data"]["id"].as_str().unwrap().to_string();

    let send2: Value = client
        .post(format!(
            "{base}/api/v1/chat/conversations/{conv_id}/messages"
        ))
        .bearer_auth(&tok_a)
        .json(&json!({"body": "Halo tim", "client_message_id": client_msg_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(send2["data"]["id"], msg_id);

    // 3. List messages + cross-tenant isolation.
    let list_a: Value = client
        .get(format!(
            "{base}/api/v1/chat/conversations/{conv_id}/messages"
        ))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_a["data"].as_array().unwrap().len(), 1);

    let cross = client
        .get(format!("{base}/api/v1/chat/conversations/{conv_id}"))
        .bearer_auth(&tok_b)
        .send()
        .await
        .unwrap();
    assert_eq!(cross.status(), StatusCode::NOT_FOUND);

    // 4. Mark read succeeds.
    let mark = client
        .post(format!("{base}/api/v1/chat/conversations/{conv_id}/read"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(mark.status(), StatusCode::OK);

    // 5. Internal notification requires valid credential.
    let unauth_notify = client
        .post(format!("{base}/internal/notifications"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_notify.status(), StatusCode::UNAUTHORIZED);

    // Verify row committed in real Postgres.
    let pool = PgPool::connect(&db_url).await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE conversation_id=$1")
        .bind(Uuid::parse_str(&conv_id).unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // Graceful shutdown.
    let pid = child.id().unwrap().to_string();
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid])
        .status()
        .await;
    let exit = timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(exit.success(), "exit status: {exit}");
    let _ = grpc_stop.send(());
}
