use crate::{Error, Result, Service, auth::authenticate};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

const BASE: &str = "/api/v1/chat/conversations";
#[derive(Clone)]
struct App {
    service: Service,
    secret: Arc<[u8]>,
}

pub fn router(service: Service, secret: String) -> Router {
    Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({"status":"healthy","service":"chat-service"})) }),
        )
        .route(BASE, any(dispatch))
        .route(&format!("{BASE}/"), any(dispatch))
        .route(&format!("{BASE}/{{*path}}"), any(dispatch))
        .with_state(App {
            service,
            secret: Arc::from(secret.into_bytes()),
        })
}

fn envelope(code: u16, message: &str, data: Value) -> Response {
    (
        StatusCode::from_u16(code).expect("known status"),
        Json(
            json!({"status":if code<400 {"success"} else {"error"},"message":message,"data":data}),
        ),
    )
        .into_response()
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (code, msg) = match self {
            Self::Invalid => (400, "Invalid request"),
            Self::Unauthorized => (401, "Invalid or expired token"),
            Self::NotFound => (404, "Conversation not found"),
            Self::Forbidden => (403, "Operation not allowed"),
            Self::Unavailable => (503, "Upstream service unavailable"),
            Self::Internal => (500, "Internal server error"),
        };
        envelope(code, msg, Value::Null)
    }
}
fn id(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s)
        .ok()
        .filter(|x| !x.is_nil())
        .ok_or(Error::Invalid)
}
fn positive(raw: &str, default: i64, max: i64) -> Result<i64> {
    if raw.is_empty() {
        return Ok(default);
    }
    raw.parse::<i64>()
        .ok()
        .filter(|n| (1..=max).contains(n))
        .ok_or(Error::Invalid)
}

async fn decode<T: DeserializeOwned>(req: Request) -> Result<T> {
    let body = to_bytes(req.into_body(), 8192)
        .await
        .map_err(|_| Error::Invalid)?;
    serde_json::from_slice(&body).map_err(|_| Error::Invalid)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    kind: Option<String>,
    subject_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Send {
    body: Option<String>,
    client_message_id: Option<String>,
}

async fn dispatch(State(app): State<App>, req: Request) -> Result<Response> {
    let a = authenticate(req.headers(), &app.secret)?;
    let method = req.method().clone();
    let path = req
        .uri()
        .path()
        .strip_prefix(BASE)
        .ok_or(Error::Invalid)?
        .trim_matches('/');
    let query: Vec<_> =
        url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes()).collect();
    let param = |name: &str| {
        query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_ref())
            .unwrap_or_default()
    };
    let s = &app.service;
    if path.is_empty() {
        return match method {
            Method::GET => {
                let page = positive(param("page"), 1, 1_000_000)?;
                let size = positive(param("page_size"), 20, 100)?;
                Ok(envelope(200, "OK", json!(s.list(a, page, size).await?)))
            }
            Method::POST => {
                let input: Create = decode(req).await?;
                let kind = input.kind.unwrap_or_default();
                let raw = input.subject_id.unwrap_or_default();
                let subject = match kind.as_str() {
                    "staff" if raw.is_empty() => None,
                    "schedule_request" | "report" => Some(id(&raw)?),
                    _ => return Err(Error::Invalid),
                };
                let (c, created) = s.create(a, kind, subject).await?;
                Ok(envelope(if created { 201 } else { 200 }, "OK", json!(c)))
            }
            _ => Ok(envelope(405, "Method not allowed", Value::Null)),
        };
    }
    let parts: Vec<_> = path.split('/').collect();
    let room = id(parts[0])?;
    match (parts.as_slice(), method) {
        ([_], Method::GET) => Ok(envelope(200, "OK", json!(s.get(a, room).await?))),
        ([_, "messages"], Method::GET) => {
            let limit = positive(param("limit"), 20, 100)?;
            let before = match param("before") {
                "" => None,
                v => Some(id(v)?),
            };
            Ok(envelope(
                200,
                "OK",
                json!(s.messages(a, room, before, limit).await?),
            ))
        }
        ([_, "messages"], Method::POST) => {
            let input: Send = decode(req).await?;
            let m = s
                .send(
                    a,
                    room,
                    &input.body.unwrap_or_default(),
                    &input.client_message_id.unwrap_or_default(),
                )
                .await?;
            Ok(envelope(201, "OK", json!(m)))
        }
        ([_, "messages"], _) => Ok(envelope(405, "Method not allowed", Value::Null)),
        ([_, "read"], Method::POST) => {
            s.read(a, room).await?;
            Ok(envelope(200, "OK", Value::Null))
        }
        _ => Ok(envelope(404, "Not found", Value::Null)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use std::time::Duration;
    use tower::ServiceExt;
    #[test]
    fn pagination_bounds_and_uuid_validation() {
        assert_eq!(positive("", 20, 100), Ok(20));
        assert_eq!(positive("100", 20, 100), Ok(100));
        for raw in ["0", "-1", "101", "abc", " 1"] {
            assert_eq!(positive(raw, 20, 100), Err(Error::Invalid));
        }
        assert_eq!(id(&Uuid::nil().to_string()), Err(Error::Invalid));
    }
    #[tokio::test]
    async fn scoped_routes_guard_before_database_and_unowned_routes_not_mounted() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/chat")
            .unwrap();
        let service = Service::new(
            pool,
            crate::Identity::new("localhost:50051", Duration::from_millis(50)).unwrap(),
            crate::Academic::new("http://localhost:8081", "test", Duration::from_millis(50))
                .unwrap(),
        );
        let router = router(service, "test".into());
        for (path, method) in [
            (BASE, "GET"),
            (BASE, "POST"),
            ("/api/v1/chat/conversations/bad", "GET"),
            ("/api/v1/chat/conversations/bad/messages", "POST"),
            ("/api/v1/chat/conversations/bad/messages", "GET"),
            ("/api/v1/chat/conversations/bad/read", "POST"),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .method(method)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 401);
            assert_eq!(
                serde_json::from_slice::<Value>(
                    &to_bytes(response.into_body(), 8192).await.unwrap()
                )
                .unwrap(),
                json!({"status":"error","message":"Invalid or expired token","data":null})
            );
        }
        for path in [
            "/api/v1/chat/ws",
            "/internal/notifications",
            "/internal/private-request-events",
        ] {
            assert_eq!(
                router
                    .clone()
                    .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status(),
                404
            );
        }
    }
}
