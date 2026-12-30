use crate::{
    Error, Result, Service,
    auth::authenticate_any,
    internal::{LifecycleInput, PaymentLinkInput},
    ticket::Tickets,
    ws,
};
use axum::{
    Json, Router,
    body::HttpBody,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use ring::{digest, hmac};
use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeOwned, MapAccess, Visitor},
};
use serde_json::{Value, json};
use std::{fmt, sync::Arc};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

const BASE: &str = "/api/v1/chat/conversations";
const WS: &str = "/api/v1/chat/ws";
const WS_TICKETS: &str = "/api/v1/chat/ws-tickets";
const NOTIFY: &str = "/internal/notifications";
const PAYMENT: &str = "/internal/schedule-request-payment-links";
const LIFECYCLE: &str = "/internal/private-request-events";
const INTERNAL_CREDENTIAL: &str = "x-internal-service-credential";

#[derive(Clone)]
struct App {
    service: Service,
    secret: Arc<[u8]>,
    previous_secret: Option<Arc<[u8]>>,
    credential: Option<digest::Digest>,
    previous_credential: Option<digest::Digest>,
    tickets: Arc<Tickets>,
}

pub fn router(service: Service, secret: String, internal_credential: String) -> Router {
    router_with_previous(service, secret, None, internal_credential, None)
}

pub fn router_with_previous(
    service: Service,
    secret: String,
    previous_secret: Option<String>,
    internal_credential: String,
    previous_internal_credential: Option<String>,
) -> Router {
    let credential = (!internal_credential.is_empty())
        .then(|| digest::digest(&digest::SHA256, internal_credential.as_bytes()));
    let previous_credential = previous_internal_credential
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| digest::digest(&digest::SHA256, s.as_bytes()));
    let previous_secret = previous_secret
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|s| Arc::from(s.into_bytes()));
    let tickets = match service.redis() {
        Some(bus) => Arc::new(Tickets::with_redis(bus.clone())),
        None => Arc::new(Tickets::default()),
    };
    Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({"status":"healthy","service":"chat-service"})) }),
        )
        .route("/ready", get(ready))
        .route(BASE, any(dispatch))
        .route(&format!("{BASE}/"), any(dispatch))
        .route(&format!("{BASE}/{{*path}}"), any(dispatch))
        .route(WS_TICKETS, any(issue_ticket))
        .route(WS, any(open_socket))
        .route(NOTIFY, any(dispatch_internal))
        .route(PAYMENT, any(dispatch_internal))
        .route(LIFECYCLE, any(dispatch_internal))
        .fallback(not_found)
        .with_state(App {
            service,
            secret: Arc::from(secret.into_bytes()),
            previous_secret,
            credential,
            previous_credential,
            tickets,
        })
}

async fn ready(State(app): State<App>) -> (StatusCode, Json<Value>) {
    let db_ok = app.service.database_ready().await;
    let redis_ok = app.service.redis_ready().await;
    let all_ok = db_ok && redis_ok.unwrap_or(true);
    let (code, status) = if all_ok {
        (StatusCode::OK, "healthy")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    };
    let mut components = json!({"database": if db_ok { "healthy" } else { "unavailable" }});
    if let Some(ok) = redis_ok {
        components["redis"] = json!(if ok { "healthy" } else { "unavailable" });
    }
    (
        code,
        Json(json!({
            "status": status,
            "service": "chat-service",
            "components": components
        })),
    )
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
            Self::PaymentLinkInactive => (409, "Payment link is inactive"),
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

// Go's per-request body decoder (handler.go:124-136, pinned 2ddc1be):
// `json.NewDecoder(io.LimitReader(r.Body, 8192))`, `DisallowUnknownFields`,
// one `Decode`, then a second `Decode` that must report `io.EOF`.
//
// Consequences that differ from serde_json's defaults:
// - only the first 8192 bytes are ever read; an object that ends inside that
//   prefix is accepted even when the client keeps sending padding past 8192;
// - keys match struct fields case-insensitively ("Body", "CLIENT_MESSAGE_ID");
// - duplicate keys are last-wins in document order, including keys differing
//   only in case ("body" then "Body"); a later null leaves the zero value;
// - an unknown key or a second top-level value is rejected.
//
// Every failure maps to `Error::Invalid` (400) with no detail.
fn go_decode<T: DeserializeOwned>(prefix: &[u8]) -> Result<T> {
    let mut de = serde_json::Deserializer::from_slice(prefix);
    // Go's first Decode: an object (or null, which leaves a struct alone).
    let raw = GoFields::deserialize(&mut de).map_err(|_| Error::Invalid)?;
    // Go's second Decode must report io.EOF, which happens only when nothing
    // but JSON whitespace follows the first value: a second top-level value or
    // any other trailing byte is a rejection.
    de.end().map_err(|_| Error::Invalid)?;
    let mut map = serde_json::Map::new();
    for (key, value) in raw.0 {
        let canonical = go_canonical(&key).ok_or(Error::Invalid)?;
        // `null` is kept: for the `Option<String>` fields it deserializes to
        // None, which is Go's zero value, so `{"body":"x","body":null}` is ""
        // exactly as Go's decoder leaves it.
        map.insert(canonical.to_owned(), value);
    }
    serde_json::from_value::<T>(Value::Object(map)).map_err(|_| Error::Invalid)
}

/// The fields of the first JSON value in document order, as the body spelled
/// them. Go's decoder walks the object once in order, so last-wins for
/// duplicate keys (including `"body"` followed by `"Body"`) is document order;
/// a `serde_json::Value` map would sort the keys instead.
struct GoFields(Vec<(String, Value)>);
impl<'de> Deserialize<'de> for GoFields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct FieldsVisitor;
        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = GoFields;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object or null")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(GoFields(Vec::new()))
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                let mut fields = Vec::new();
                while let Some(entry) = map.next_entry::<String, Value>()? {
                    fields.push(entry);
                }
                Ok(GoFields(fields))
            }
        }
        deserializer.deserialize_any(FieldsVisitor)
    }
}

/// The public REST decode target fields, by JSON tag name: create
/// `{kind, subject_id}`, send `{body, client_message_id}`. Both structs carry
/// `deny_unknown_fields`, so a field of the other struct is still rejected.
const GO_PUBLIC_FIELDS: &[&str] = &["kind", "subject_id", "body", "client_message_id"];

fn go_canonical(key: &str) -> Option<&'static str> {
    GO_PUBLIC_FIELDS
        .iter()
        .find(|field| field.eq_ignore_ascii_case(key))
        .copied()
}

async fn decode<T: DeserializeOwned>(req: Request) -> Result<T> {
    // io.LimitReader(r.Body, 8192): read at most 8192 bytes, then treat that
    // boundary as EOF. Never buffer more.
    let clock = req.extensions().get::<crate::Clock>().cloned();
    let mut body = req.into_body();
    let mut bytes = Vec::new();
    while bytes.len() < 8192 {
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await;
        let Some(frame) = frame else { break };
        let frame = frame.map_err(|_| Error::Invalid)?;
        if let Ok(data) = frame.into_data() {
            let remaining = 8192 - bytes.len();
            bytes.extend_from_slice(&data[..remaining.min(data.len())]);
        }
    }
    if let Some(clock) = clock {
        // The body is consumed: Go's startBackgroundRead clears the read
        // deadline so the handler is bounded by WriteTimeout only.
        clock.clear_read();
    }
    go_decode(&bytes)
}
// Go's internal decoder reads at most 8192 bytes, then treats that boundary
// as EOF. Keep the same bounded prefix semantics without buffering an
// arbitrarily large request or changing public REST decoding.
async fn decode_internal(req: Request) -> Result<InternalFields> {
    let mut body = req.into_body();
    let mut bytes = Vec::new();
    while bytes.len() < 8192 {
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await;
        let Some(frame) = frame else { break };
        let frame = frame.map_err(|_| Error::Invalid)?;
        if let Ok(data) = frame.into_data() {
            let remaining = 8192 - bytes.len();
            bytes.extend_from_slice(&data[..remaining.min(data.len())]);
        }
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
}

// Internal requests have Go struct decoding semantics: absent or null fields
// retain their defaults (or an earlier duplicate's value), duplicate strings
// replace prior strings, and unknown fields or non-string values are errors.
// Keep this separate from the existing public REST decoder.
struct InternalFields(Vec<(String, Option<String>)>);
impl<'de> Deserialize<'de> for InternalFields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct FieldsVisitor;
        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = InternalFields;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object or null")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(InternalFields(Vec::new()))
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                let mut fields = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    fields.push(entry);
                }
                Ok(InternalFields(fields))
            }
        }
        deserializer.deserialize_any(FieldsVisitor)
    }
}

impl InternalFields {
    fn allow(&self, names: &[&str]) -> Result<()> {
        if self
            .0
            .iter()
            .any(|(key, _)| !names.iter().any(|name| key.eq_ignore_ascii_case(name)))
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn field<T>(&self, name: &str, mut value: T, parse: impl Fn(&str) -> Result<T>) -> Result<T> {
        for (key, raw) in &self.0 {
            if key.eq_ignore_ascii_case(name)
                && let Some(raw) = raw
            {
                // Validate every typed occurrence: a later valid UUID/time must
                // not erase an earlier decoding error.
                value = parse(raw)?;
            }
        }
        Ok(value)
    }

    fn text(&self, name: &str) -> String {
        self.0
            .iter()
            .rev()
            .find_map(|(key, value)| {
                if key.eq_ignore_ascii_case(name) {
                    value.clone()
                } else {
                    None
                }
            })
            .unwrap_or_default()
    }

    fn uuid(&self, name: &str) -> Result<Uuid> {
        self.field(name, Uuid::nil(), internal_uuid)
    }

    fn notification(&self) -> Result<NotifyInput> {
        self.allow(&[
            "tenant_id",
            "parent_user_id",
            "body",
            "idempotency_key",
            "kind",
            "enrollment_id",
            "transaction_id",
        ])?;
        let kind = crate::push::PushMeta::parse_kind(&self.text("kind")).ok_or(Error::Invalid)?;
        let opt_uuid = |name: &str| -> Result<Option<Uuid>> {
            let raw = self.text(name);
            if raw.trim().is_empty() {
                return Ok(None);
            }
            Ok(Some(nonzero(internal_uuid(&raw)?)?))
        };
        // Go decodes these IDs as strings and parses only the final value.
        Ok(NotifyInput {
            tenant_id: nonzero(internal_uuid(&self.text("tenant_id"))?)?,
            parent_user_id: nonzero(internal_uuid(&self.text("parent_user_id"))?)?,
            body: self.text("body"),
            idempotency_key: self.text("idempotency_key"),
            meta: crate::push::PushMeta {
                kind,
                enrollment_id: opt_uuid("enrollment_id")?,
                transaction_id: opt_uuid("transaction_id")?,
            },
        })
    }

    fn payment(&self) -> Result<PaymentLinkInput> {
        self.allow(&[
            "request_id",
            "tenant_id",
            "parent_user_id",
            "transaction_id",
            "checkout_session_url",
            "invoice_expires_at",
        ])?;
        let zero = OffsetDateTime::parse("0001-01-01T00:00:00Z", &Rfc3339)
            .expect("Go zero time is valid RFC3339");
        let expires = self.field("invoice_expires_at", zero, |raw| {
            OffsetDateTime::parse(raw, &Rfc3339).map_err(|_| Error::Invalid)
        })?;
        if expires == zero {
            return Err(Error::Invalid);
        }
        Ok(PaymentLinkInput {
            request_id: nonzero(self.uuid("request_id")?)?,
            tenant_id: nonzero(self.uuid("tenant_id")?)?,
            parent_user_id: nonzero(self.uuid("parent_user_id")?)?,
            transaction_id: nonzero(self.uuid("transaction_id")?)?,
            checkout_session_url: self.text("checkout_session_url"),
            invoice_expires_at: expires,
        })
    }

    fn lifecycle(&self) -> Result<LifecycleInput> {
        self.allow(&["event_id", "request_id", "tenant_id", "parent_id"])?;
        Ok(LifecycleInput {
            event_id: nonzero(self.uuid("event_id")?)?,
            request_id: nonzero(self.uuid("request_id")?)?,
            tenant_id: nonzero(self.uuid("tenant_id")?)?,
            parent_id: nonzero(self.uuid("parent_id")?)?,
        })
    }
}

struct NotifyInput {
    tenant_id: Uuid,
    parent_user_id: Uuid,
    body: String,
    idempotency_key: String,
    meta: crate::push::PushMeta,
}

fn nonzero(value: Uuid) -> Result<Uuid> {
    if value.is_nil() {
        Err(Error::Invalid)
    } else {
        Ok(value)
    }
}

fn internal_uuid(raw: &str) -> Result<Uuid> {
    // google/uuid.Parse also accepts a case-insensitive URN prefix and the
    // middle 36 bytes of a 38-byte Microsoft-style identifier.
    let candidate = match raw.len() {
        38 => raw.get(1..37).ok_or(Error::Invalid)?,
        45 if raw
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("urn:uuid:")) =>
        {
            &raw[9..]
        }
        _ => raw,
    };
    Uuid::parse_str(candidate).map_err(|_| Error::Invalid)
}

fn credential_ok(expected: Option<digest::Digest>, provided: &[u8]) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    let provided = digest::digest(&digest::SHA256, provided);
    // ring's public constant-time verifier is HMAC::verify. Authenticate
    // equal-length credential hashes with a fixed comparison message rather
    // than using deprecated ring::constant_time or ordinary byte equality.
    let key = hmac::Key::new(hmac::HMAC_SHA256, expected.as_ref());
    let candidate = hmac::Key::new(hmac::HMAC_SHA256, provided.as_ref());
    let message = b"chat-internal-credential";
    let tag = hmac::sign(&candidate, message);
    hmac::verify(&key, message, tag.as_ref()).is_ok()
}

async fn internal_write(app: &App, req: Request) -> Result<Response> {
    let route = req.uri().path().to_owned();
    let provided = req
        .headers()
        .get(INTERNAL_CREDENTIAL)
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    if !credential_ok(app.credential, provided) && !credential_ok(app.previous_credential, provided)
    {
        return Ok(envelope(
            401,
            "Invalid internal service credential",
            Value::Null,
        ));
    }
    let fields = decode_internal(req).await?;
    let service = &app.service;
    let (message, created) = match route.as_str() {
        NOTIFY => {
            let input = fields.notification()?;
            service
                .notify_internal(
                    input.tenant_id,
                    input.parent_user_id,
                    &input.body,
                    &input.idempotency_key,
                    input.meta,
                )
                .await?
        }
        PAYMENT => service.payment_link(fields.payment()?).await?,
        LIFECYCLE => service.private_lifecycle(fields.lifecycle()?).await?,
        _ => unreachable!("only internal write routes use this handler"),
    };
    Ok(envelope(
        if created { 201 } else { 200 },
        "OK",
        json!(message),
    ))
}

async fn dispatch_internal(State(app): State<App>, req: Request) -> Response {
    if req.method() != Method::POST {
        return envelope(405, "Method not allowed", Value::Null);
    }
    let event = req.uri().path() == LIFECYCLE;
    let mut response = internal_write(&app, req).await.into_response();
    if event {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
    }
    response
}

async fn not_found(req: Request) -> Response {
    if req
        .uri()
        .path()
        .strip_suffix('/')
        .is_some_and(|path| matches!(path, WS | WS_TICKETS | NOTIFY | PAYMENT | LIFECYCLE))
    {
        // net/http ServeMux's default 404 for these trailing-slash paths.
        (
            StatusCode::NOT_FOUND,
            [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")],
            "404 page not found\n",
        )
            .into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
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

async fn issue_ticket(State(app): State<App>, req: Request) -> Result<Response> {
    if req.method() != Method::POST {
        return Ok(envelope(405, "Method not allowed", Value::Null));
    }
    let (actor, exp) =
        authenticate_any(req.headers(), &app.secret, app.previous_secret.as_deref())?;
    let (ticket, expires_at) = app
        .tickets
        .issue(actor, exp, OffsetDateTime::now_utc())
        .await
        .map_err(|err| match err {
            crate::ticket::TicketError::Random => Error::Internal,
            crate::ticket::TicketError::Unavailable => Error::Unavailable,
        })?;
    let expires_at = expires_at.format(&Rfc3339).map_err(|_| Error::Internal)?;
    Ok(envelope(
        200,
        "OK",
        json!({"ticket":ticket,"expires_at":expires_at}),
    ))
}

// The ticket is the only credential here. It is spent before the handshake is
// checked, so a failed upgrade cannot be retried with it.
async fn open_socket(State(app): State<App>, req: Request) -> Response {
    if req.method() != Method::GET {
        return envelope(405, "Method not allowed", Value::Null);
    }
    let ticket = url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
        .find(|(key, _)| key == "ticket")
        .map(|(_, value)| value)
        .unwrap_or_default();
    match app
        .tickets
        .consume(&ticket, OffsetDateTime::now_utc())
        .await
    {
        Ok(Some((actor, exp))) => ws::upgrade(app.service, actor, exp, req),
        Ok(None) => envelope(401, "Invalid or expired ticket", Value::Null),
        Err(crate::ticket::TicketError::Unavailable) => {
            envelope(503, "Upstream service unavailable", Value::Null)
        }
        Err(crate::ticket::TicketError::Random) => {
            envelope(500, "Internal server error", Value::Null)
        }
    }
}

async fn dispatch(State(app): State<App>, req: Request) -> Result<Response> {
    let (a, _) = authenticate_any(req.headers(), &app.secret, app.previous_secret.as_deref())?;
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
    use axum::body::{Body, to_bytes};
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
    fn test_router(credential: &str) -> Router {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/chat")
            .unwrap();
        let service = Service::new(
            pool,
            crate::Identity::new("localhost:50051", Duration::from_millis(50)).unwrap(),
            crate::Academic::new("http://localhost:8081", "test", Duration::from_millis(50))
                .unwrap(),
        );
        router(service, "test".into(), credential.into())
    }

    #[tokio::test]
    async fn scoped_routes_guard_before_database() {
        let router = test_router("shared-secret");
        for (path, method) in [
            (BASE, "GET"),
            (BASE, "POST"),
            ("/api/v1/chat/conversations/bad", "GET"),
            ("/api/v1/chat/conversations/bad/messages", "POST"),
            ("/api/v1/chat/conversations/bad/messages", "GET"),
            ("/api/v1/chat/conversations/bad/read", "POST"),
            (WS_TICKETS, "POST"),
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
            "/api/v1/chat/ws/",
            "/api/v1/chat/ws-tickets/",
            "/internal/notifications/",
            "/internal/private-request-events/",
            "/internal/schedule-request-payment-links/",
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

    fn parent_token(exp: i64) -> String {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let claims = json!({"user_id": Uuid::new_v4(), "is_parent": true, "exp": exp});
        let raw = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, b"test"), raw.as_bytes());
        format!("{raw}.{}", URL_SAFE_NO_PAD.encode(tag))
    }

    async fn call(router: &Router, method: &str, uri: &str, token: &str) -> (u16, Value) {
        let request = Request::builder()
            .uri(uri)
            .method(method)
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), 8192).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn mint(router: &Router, exp: i64) -> String {
        let (status, body) = call(router, "POST", WS_TICKETS, &parent_token(exp)).await;
        assert_eq!((status, &body["message"]), (200, &json!("OK")));
        let expires = body["data"]["expires_at"].as_str().unwrap();
        let left = OffsetDateTime::parse(expires, &Rfc3339).unwrap() - OffsetDateTime::now_utc();
        assert!((55..=60).contains(&left.whole_seconds()));
        body["data"]["ticket"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn socket_routes_check_method_and_ticket_before_upgrading() {
        let router = test_router("shared-secret");
        let refused = |message: &str| json!({"status":"error","message":message,"data":null});
        for (method, path) in [("GET", WS_TICKETS), ("POST", WS), ("HEAD", WS)] {
            let (status, body) = call(&router, method, path, "").await;
            assert_eq!(status, 405);
            if method != "HEAD" {
                assert_eq!(body, refused("Method not allowed"));
            }
        }
        for query in ["", "?ticket=", "?ticket=unknown", "?other=1"] {
            assert_eq!(
                call(&router, "GET", &format!("{WS}{query}"), "").await,
                (401, refused("Invalid or expired ticket"))
            );
        }
        // A plain GET is refused by the handshake and still spends the ticket.
        let uri = format!("{WS}?ticket={}", mint(&router, 4_000_000_000).await);
        assert_eq!(call(&router, "GET", &uri, "").await.0, 400);
        assert_eq!(call(&router, "GET", &uri, "").await.0, 401);
    }

    #[tokio::test]
    async fn a_real_socket_upgrades_once_and_ends_with_its_token() {
        use crate::ws::tests::server;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let router = test_router("shared-secret");
        let exp = OffsetDateTime::now_utc().unix_timestamp() + 2;
        let ticket = mint(&router, exp).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        let request = format!(
            "GET {WS}?ticket={ticket} HTTP/1.1\r\nHost: chat\r\nOrigin: https://other.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        let mut heads = Vec::new();
        let mut sockets = Vec::new();
        for _ in 0..2 {
            let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            heads.push(String::from_utf8(head).unwrap());
            sockets.push(socket);
        }
        assert!(heads[0].starts_with("HTTP/1.1 101 "));
        assert!(heads[0].contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(heads[1].starts_with("HTTP/1.1 401 "));
        let mut close = 1000_u16.to_be_bytes().to_vec();
        close.extend(b"lifetime");
        assert_eq!(server(&mut sockets[0]).await, Some((8, close)));
        assert!(OffsetDateTime::now_utc().unix_timestamp() >= exp);
        assert_eq!(server(&mut sockets[0]).await, None);
    }

    async fn assert_internal_response(
        router: &Router,
        path: &str,
        method: &str,
        credential: Option<&str>,
        body: String,
        code: u16,
        message: &str,
    ) {
        let mut request = Request::builder()
            .uri(path)
            .method(method)
            .header("Authorization", "Bearer ignored-user-token");
        if let Some(credential) = credential {
            request = request.header("X-INTERNAL-SERVICE-CREDENTIAL", credential);
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), code, "{method} {path}");
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .map(|v| v.to_str().unwrap()),
            if method == "POST" && path == LIFECYCLE {
                Some("no-store")
            } else {
                None
            }
        );
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&to_bytes(response.into_body(), 8192).await.unwrap())
                .unwrap(),
            json!({"status":"error","message":message,"data":null})
        );
    }

    #[tokio::test]
    async fn internal_methods_credentials_and_invalid_json() {
        let router = test_router("shared-secret");
        let disabled = test_router("");
        for path in [NOTIFY, PAYMENT, LIFECYCLE] {
            for method in ["GET", "PUT", "PATCH", "DELETE", "OPTIONS"] {
                assert_internal_response(
                    &router,
                    path,
                    method,
                    None,
                    "{}".into(),
                    405,
                    "Method not allowed",
                )
                .await;
            }
            for credential in [None, Some(""), Some("wrong"), Some("shared-secret ")] {
                assert_internal_response(
                    &router,
                    path,
                    "POST",
                    credential,
                    "not-json".repeat(2000),
                    401,
                    "Invalid internal service credential",
                )
                .await;
            }
            assert_internal_response(
                &disabled,
                path,
                "POST",
                Some("shared-secret"),
                "{}".into(),
                401,
                "Invalid internal service credential",
            )
            .await;
            for invalid in [
                "",
                "null",
                "{}",
                "{",
                "[]",
                "{} {}",
                r#"{"sender_user_id":"forged"}"#,
                r#"{"tenant_id":false}"#,
            ] {
                assert_internal_response(
                    &router,
                    path,
                    "POST",
                    Some("shared-secret"),
                    invalid.into(),
                    400,
                    "Invalid request",
                )
                .await;
            }
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{path}/"))
                        .method("POST")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 404);
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
            assert_eq!(
                &to_bytes(response.into_body(), 8192).await.unwrap()[..],
                b"404 page not found\n"
            );
        }
    }

    const SOME_ID: &str = "00000000-0000-0000-0000-000000000001";
    fn payment_body(expiry: Option<&str>) -> String {
        let mut value = json!({"request_id": SOME_ID,"tenant_id": SOME_ID,"parent_user_id": SOME_ID,"transaction_id": SOME_ID,"checkout_session_url":"https://pay.example.test/x"});
        if let Some(expiry) = expiry {
            value["invoice_expires_at"] = json!(expiry);
        }
        value.to_string()
    }

    #[tokio::test]
    async fn internal_payment_expiry_and_size_boundary() {
        let router = test_router("shared-secret");
        for expiry in [None, Some(""), Some("bad"), Some("0001-01-01T00:00:00Z")] {
            assert_internal_response(
                &router,
                PAYMENT,
                "POST",
                Some("shared-secret"),
                payment_body(expiry),
                400,
                "Invalid request",
            )
            .await;
        }
        let mut null_expiry: Value = serde_json::from_str(&payment_body(None)).unwrap();
        null_expiry["invoice_expires_at"] = Value::Null;
        assert_internal_response(
            &router,
            PAYMENT,
            "POST",
            Some("shared-secret"),
            null_expiry.to_string(),
            400,
            "Invalid request",
        )
        .await;
        let mut body = payment_body(Some("2000-01-01T00:00:00Z"));
        body.push_str(&" ".repeat(8192 - body.len()));
        assert_internal_response(
            &router,
            PAYMENT,
            "POST",
            Some("shared-secret"),
            body.clone(),
            409,
            "Payment link is inactive",
        )
        .await;
        body.push(' ');
        assert_internal_response(
            &router,
            PAYMENT,
            "POST",
            Some("shared-secret"),
            body,
            409,
            "Payment link is inactive",
        )
        .await;
        let mut truncated = " ".repeat(8191);
        truncated.push_str(&payment_body(Some("2000-01-01T00:00:00Z")));
        assert_internal_response(
            &router,
            PAYMENT,
            "POST",
            Some("shared-secret"),
            truncated,
            400,
            "Invalid request",
        )
        .await;
    }

    #[test]
    fn internal_typed_fields_follow_go_duplicate_and_null_rules() {
        let raw = format!(
            r#"{{"tenant_id":"invalid-but-overridden","TENANT_ID":"{SOME_ID}","tenant_id":null,"parent_user_id":"{SOME_ID}","body":"first","body":"last","body":null,"idempotency_key":"wrong","idempotency_key":"right"}}"#
        );
        let fields: InternalFields = serde_json::from_str(&raw).unwrap();
        let input = fields.notification().unwrap();
        assert_eq!(input.tenant_id, Uuid::parse_str(SOME_ID).unwrap());
        assert_eq!(input.parent_user_id, input.tenant_id);
        assert_eq!(input.body, "last");
        assert_eq!(input.idempotency_key, "right");
        assert!(serde_json::from_str::<InternalFields>(r#"{"body":123,"body":"later"}"#).is_err());
        let fields: InternalFields = serde_json::from_str(&format!(r#"{{"event_id":"bad","event_id":"{SOME_ID}","request_id":"{SOME_ID}","tenant_id":"{SOME_ID}","parent_id":"{SOME_ID}"}}"#)).unwrap();
        assert!(matches!(fields.lifecycle(), Err(Error::Invalid)));
        let raw = payment_body(Some("2000-01-01T00:00:00Z"));
        let fields: InternalFields = serde_json::from_str(&format!(
            r#"{},"invoice_expires_at":null}}"#,
            raw.trim_end_matches('}')
        ))
        .unwrap();
        let input = fields.payment().unwrap();
        assert_eq!(
            input.invoice_expires_at,
            OffsetDateTime::parse("2000-01-01T00:00:00Z", &Rfc3339).unwrap()
        );
        // Public decoding is go_decode, not serde's derived struct decoder:
        // it accepts duplicate keys in document order (last wins).
        let send: Send = go_decode(br#"{"body":"first","body":"second"}"#).unwrap();
        assert_eq!(send.body.as_deref(), Some("second"));
    }

    /// The public REST decoder must behave like Go handler.go:124-136 on the
    /// pinned 2ddc1be binary: a prefix of at most 8192 bytes, case-insensitive
    /// field names, document-order last-wins for duplicate keys, unknown
    /// fields and trailing values rejected.
    #[test]
    fn public_decode_matches_go_prefix_unknown_and_duplicate_rules() {
        let send = |raw: &str| go_decode::<Send>(raw.as_bytes());
        // `decode` hands the decoder at most the first 8192 bytes; every case
        // below is expressed as the bytes that actually reach the decoder.
        let prefix = |raw: &str| -> String { raw[..raw.len().min(8192)].to_owned() };
        let ok = |raw: String, body: &str, key: &str| {
            let bytes = prefix(&raw);
            let decoded = match go_decode::<Send>(bytes.as_bytes()) {
                Ok(decoded) => decoded,
                Err(e) => panic!("rejected {e:?}: {:?}", &raw[..raw.len().min(80)]),
            };
            assert_eq!(decoded.body.as_deref(), Some(body));
            assert_eq!(decoded.client_message_id.as_deref(), Some(key));
        };
        let message = |text: &str, key: &str, pad: Option<usize>, suffix: &str| {
            let mut raw = json!({"body": text, "client_message_id": key}).to_string();
            if let Some(size) = pad {
                raw.push_str(&" ".repeat(size - raw.len()));
                raw.push_str(suffix);
            }
            raw
        };
        // Object ending before 8192 with spaces past 8192: accepted, only the
        // prefix is ever read.
        ok(message("pad", "k-pad", Some(9000), ""), "pad", "k-pad");
        // Exact 8192-byte padded object: accepted.
        ok(
            message("exact", "k-exact", Some(8192), ""),
            "exact",
            "k-exact",
        );
        // Object padded to 8192 followed by bytes past the prefix: ignored.
        ok(
            message("padg", "k-padg", Some(8192), "xxxx"),
            "padg",
            "k-padg",
        );
        // Truncated before the object closes at the prefix boundary.
        let cut = format!(r#"{{"body":"{}"#, "c".repeat(9000));
        assert_eq!(send(&prefix(&cut)).err(), Some(Error::Invalid));
        // Leading whitespace filling the whole prefix before `{`.
        let lead = format!("{}{{}}", " ".repeat(8192));
        assert_eq!(send(&prefix(&lead)).err(), Some(Error::Invalid));
        // Capitalised field names match case-insensitively, both routes.
        ok(
            json!({"Body": "cap", "Client_Message_ID": "k-cap"}).to_string(),
            "cap",
            "k-cap",
        );
        let create = go_decode::<Create>(br#"{"Kind":"staff","SUBJECT_ID":null}"#).unwrap();
        assert_eq!(create.kind.as_deref(), Some("staff"));
        // Duplicate keys: last value wins in document order, also when the
        // duplicate differs only in case.
        ok(
            r#"{"body":"first","body":"dup","client_message_id":"k-dup"}"#.into(),
            "dup",
            "k-dup",
        );
        ok(
            r#"{"body":"low","Body":"high","client_message_id":"k-dupcase"}"#.into(),
            "high",
            "k-dupcase",
        );
        ok(
            r#"{"Body":"high","body":"low","client_message_id":"k-dupcase2"}"#.into(),
            "low",
            "k-dupcase2",
        );
        // A later null leaves the zero value, as Go's decoder does.
        let nulled = go_decode::<Send>(br#"{"body":"x","body":null}"#).unwrap();
        assert_eq!(nulled.body, None);
        // Unknown field is rejected on both routes.
        for raw in [
            r#"{"body":"u","client_message_id":"k-u","extra":1}"#,
            r#"{"kind":"staff","extra":true}"#,
            r#"{"body":"u","kind":"staff"}"#,
        ] {
            assert_eq!(
                go_decode::<Send>(raw.as_bytes()).err(),
                Some(Error::Invalid)
            );
            assert_eq!(
                go_decode::<Create>(raw.as_bytes()).err(),
                Some(Error::Invalid)
            );
        }
        // A second top-level object is rejected (Go's second Decode is not
        // io.EOF), and so is any trailing garbage inside the prefix.
        assert_eq!(
            send(r#"{"body":"two","client_message_id":"k-two"}{"body":"second"}"#).err(),
            Some(Error::Invalid)
        );
        assert_eq!(
            send(r#"{"body":"two","client_message_id":"k-two"} x"#).err(),
            Some(Error::Invalid)
        );
        // Arrays, scalars and empty bodies are rejected; null decodes to the
        // zero struct like Go.
        for raw in ["[]", "1", "\"x\"", "", " ", "{"] {
            assert_eq!(send(raw).err(), Some(Error::Invalid), "{raw:?}");
        }
        let null: Send = go_decode(b"null").unwrap();
        assert_eq!((null.body, null.client_message_id), (None, None));
    }
}
