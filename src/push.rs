//! Durable push notification transactional outbox and FCM HTTP v1 dispatcher.
//! Never logs raw device tokens, OAuth tokens, service account keys, or URLs.
use crate::{
    Result,
    model::{Actor, Conversation, Message},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, Row};
use std::{
    env,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, watch};
use url::Url;
use uuid::Uuid;

const DEFAULT_FCM_BASE_URL: &str = "https://fcm.googleapis.com";
const DEFAULT_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DEFAULT_INTERVAL_SECS: u64 = 5;
const DEFAULT_MAX_ATTEMPTS: i32 = 8;
const MAX_BACKOFF_SECS: u64 = 3600;
const BATCH_SIZE: i64 = 50;
const TITLE_LIMIT: usize = 80;
const BODY_LIMIT: usize = 160;
const FCM_TIMEOUT: Duration = Duration::from_secs(10);
const IDENTITY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Default)]
pub(crate) struct PushMeta {
    pub kind: &'static str,
    pub enrollment_id: Option<Uuid>,
    pub transaction_id: Option<Uuid>,
}

impl PushMeta {
    pub(crate) fn parse_kind(raw: &str) -> Option<&'static str> {
        match raw.trim() {
            "" | "system_notification" => Some("system_notification"),
            "billing_paid" => Some("billing_paid"),
            "billing_failed" => Some("billing_failed"),
            "billing_renewal" => Some("billing_renewal"),
            "billing_expired" => Some("billing_expired"),
            _ => None,
        }
    }

    pub(crate) fn payment_link() -> Self {
        Self {
            kind: "payment_link",
            enrollment_id: None,
            transaction_id: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PushIntent {
    pub idempotency_key: String,
    pub target_user_id: Option<Uuid>,
    pub target_tenant_id: Option<Uuid>,
    pub target_permission: Option<&'static str>,
    pub exclude_user_id: Option<Uuid>,
    pub kind: &'static str,
    pub title: String,
    pub body: String,
    pub data: Value,
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(keep).collect();
    out.push('…');
    out
}

/// Redacts URLs, email addresses, and long digit runs (e.g. VA numbers) so
/// lock-screen previews never leak sensitive payment or contact data.
pub(crate) fn sanitize_lockscreen_text(raw: &str, fallback: &str, max_chars: usize) -> String {
    let mut parts = Vec::new();
    for token in raw.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("www.")
        {
            continue;
        }
        if token.contains('@') && token.contains('.') {
            continue;
        }
        let digit_count = token.bytes().filter(u8::is_ascii_digit).count();
        if digit_count >= 10 {
            continue;
        }
        parts.push(token);
    }
    let joined = parts.join(" ");
    if joined.is_empty() {
        truncate_chars(fallback, max_chars)
    } else {
        truncate_chars(&joined, max_chars)
    }
}

fn build_data(
    kind: &str,
    room: &Conversation,
    enrollment_id: Option<Uuid>,
    transaction_id: Option<Uuid>,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("kind".into(), json!(kind));
    map.insert("conversation_id".into(), json!(room.id.to_string()));
    if !room.tenant_id.is_nil() {
        map.insert("tenant_id".into(), json!(room.tenant_id.to_string()));
    }
    if !room.subject_id.is_nil() {
        map.insert("subject_id".into(), json!(room.subject_id.to_string()));
    }
    if let Some(eid) = enrollment_id.filter(|id| !id.is_nil()) {
        map.insert("enrollment_id".into(), json!(eid.to_string()));
    }
    if let Some(tid) = transaction_id.filter(|id| !id.is_nil()) {
        map.insert("transaction_id".into(), json!(tid.to_string()));
    }
    Value::Object(map)
}

fn safe_copy_for_kind(kind: &str, raw_body: &str) -> (&'static str, String) {
    match kind {
        "payment_link" => (
            "Tautan pembayaran siap",
            "Buka aplikasi KelolaKelas untuk menyelesaikan pembayaran kelas.".into(),
        ),
        "billing_paid" => (
            "Pembayaran berhasil",
            "Pembayaran kelas Anda telah berhasil dikonfirmasi.".into(),
        ),
        "billing_failed" => (
            "Pembayaran gagal",
            "Pembayaran tidak dapat diproses. Silakan coba lagi di aplikasi.".into(),
        ),
        "billing_renewal" => (
            "Tagihan perpanjangan baru",
            "Tagihan perpanjangan kelas Anda sudah tersedia di KelolaKelas.".into(),
        ),
        "billing_expired" => (
            "Tagihan kedaluwarsa",
            "Tagihan pembayaran telah kedaluwarsa. Buka aplikasi untuk membuat ulang.".into(),
        ),
        "schedule_request" => (
            "Update jadwal kelas privat",
            sanitize_lockscreen_text(
                raw_body,
                "Ada pembaruan permintaan jadwal privat.",
                BODY_LIMIT,
            ),
        ),
        "chat_message" => (
            "Pesan baru",
            sanitize_lockscreen_text(raw_body, "Anda menerima pesan baru.", BODY_LIMIT),
        ),
        _ => (
            "Notifikasi KelolaKelas",
            sanitize_lockscreen_text(raw_body, "Ada notifikasi baru di aplikasi.", BODY_LIMIT),
        ),
    }
}

impl PushIntent {
    /// Returns push intents for a newly inserted user chat message. The sender
    /// never receives a push for their own message.
    pub(crate) fn for_chat_message(
        room: &Conversation,
        message: &Message,
        sender: Actor,
    ) -> Vec<Self> {
        let (title, body) = safe_copy_for_kind("chat_message", &message.body);
        let title = truncate_chars(title, TITLE_LIMIT);
        let data = build_data("chat_message", room, None, None);
        let mut intents = Vec::new();
        if sender.parent {
            match room.kind.as_str() {
                "schedule_request" => intents.push(Self {
                    idempotency_key: format!("chat:msg:{}:staff", message.id),
                    target_user_id: None,
                    target_tenant_id: Some(room.tenant_id),
                    target_permission: Some("chat:manage"),
                    exclude_user_id: Some(sender.user),
                    kind: "chat_message",
                    title,
                    body,
                    data,
                }),
                "report" => intents.push(Self {
                    idempotency_key: format!("chat:msg:{}:staff", message.id),
                    target_user_id: None,
                    target_tenant_id: Some(room.tenant_id),
                    target_permission: Some("report:read"),
                    exclude_user_id: Some(sender.user),
                    kind: "chat_message",
                    title,
                    body,
                    data,
                }),
                _ => {}
            }
        } else {
            match room.kind.as_str() {
                "schedule_request" | "report" => {
                    if let Some(parent_id) = room.parent_user_id.filter(|id| !id.is_nil()) {
                        intents.push(Self {
                            idempotency_key: format!("chat:msg:{}:parent", message.id),
                            target_user_id: Some(parent_id),
                            target_tenant_id: None,
                            target_permission: None,
                            exclude_user_id: Some(sender.user),
                            kind: "chat_message",
                            title,
                            body,
                            data,
                        });
                    }
                }
                "staff" => {
                    if let Some(member_user) = room.member_user_id.filter(|id| !id.is_nil())
                        && member_user != sender.user
                    {
                        intents.push(Self {
                            idempotency_key: format!("chat:msg:{}:member", message.id),
                            target_user_id: Some(member_user),
                            target_tenant_id: Some(room.tenant_id),
                            target_permission: None,
                            exclude_user_id: Some(sender.user),
                            kind: "chat_message",
                            title: title.clone(),
                            body: body.clone(),
                            data: data.clone(),
                        });
                    }
                    intents.push(Self {
                        idempotency_key: format!("chat:msg:{}:managers", message.id),
                        target_user_id: None,
                        target_tenant_id: Some(room.tenant_id),
                        target_permission: Some("chat:manage"),
                        exclude_user_id: Some(sender.user),
                        kind: "chat_message",
                        title,
                        body,
                        data,
                    });
                }
                _ => {}
            }
        }
        intents
    }

    pub(crate) fn for_system_message(
        room: &Conversation,
        message: &Message,
        body: &str,
        meta: &PushMeta,
    ) -> Option<Self> {
        let parent_id = room.parent_user_id.filter(|id| !id.is_nil())?;
        let (title, safe_body) = safe_copy_for_kind(meta.kind, body);
        Some(Self {
            idempotency_key: format!("chat:sys:{}", message.id),
            target_user_id: Some(parent_id),
            target_tenant_id: None,
            target_permission: None,
            exclude_user_id: None,
            kind: meta.kind,
            title: truncate_chars(title, TITLE_LIMIT),
            body: safe_body,
            data: build_data(meta.kind, room, meta.enrollment_id, meta.transaction_id),
        })
    }

    pub(crate) fn for_lifecycle(
        room: &Conversation,
        message: &Message,
        actor_user_id: Uuid,
        actor_kind: &str,
        body: &str,
    ) -> Option<Self> {
        let (title, safe_body) = safe_copy_for_kind("schedule_request", body);
        let data = build_data("schedule_request", room, None, None);
        if actor_kind == "parent" {
            Some(Self {
                idempotency_key: format!("chat:lifecycle:{}", message.id),
                target_user_id: None,
                target_tenant_id: Some(room.tenant_id),
                target_permission: Some("chat:manage"),
                exclude_user_id: Some(actor_user_id),
                kind: "schedule_request",
                title: truncate_chars(title, TITLE_LIMIT),
                body: safe_body,
                data,
            })
        } else {
            let parent_id = room.parent_user_id.filter(|id| !id.is_nil())?;
            Some(Self {
                idempotency_key: format!("chat:lifecycle:{}", message.id),
                target_user_id: Some(parent_id),
                target_tenant_id: None,
                target_permission: None,
                exclude_user_id: Some(actor_user_id),
                kind: "schedule_request",
                title: truncate_chars(title, TITLE_LIMIT),
                body: safe_body,
                data,
            })
        }
    }
}

pub(crate) async fn enqueue(tx: &mut PgConnection, intent: PushIntent) -> Result<()> {
    sqlx::query(
        "INSERT INTO push_notification_outbox(
            id, idempotency_key, target_user_id, target_tenant_id, target_permission,
            exclude_user_id, kind, title, body, data
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT (idempotency_key) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(&intent.idempotency_key)
    .bind(intent.target_user_id)
    .bind(intent.target_tenant_id)
    .bind(intent.target_permission)
    .bind(intent.exclude_user_id)
    .bind(intent.kind)
    .bind(&intent.title)
    .bind(&intent.body)
    .bind(&intent.data)
    .execute(tx)
    .await?;
    Ok(())
}

pub(crate) fn backoff_seconds(attempt: i32) -> u64 {
    let exp = attempt.saturating_sub(1).clamp(0, 16) as u32;
    5_u64.saturating_mul(1_u64 << exp).min(MAX_BACKOFF_SECS)
}

fn validate_endpoint(raw: &str) -> std::result::Result<String, &'static str> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "invalid push endpoint URL")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("invalid push endpoint URL");
    }
    Ok(raw.trim().trim_end_matches('/').to_owned())
}

#[derive(Clone)]
pub struct PushConfig {
    pub enabled: bool,
    pub interval: Duration,
    pub max_attempts: i32,
    pub identity_url: Option<String>,
    pub internal_credential: String,
    pub fcm_base_url: String,
    pub fcm_project_id: Option<String>,
    pub fcm_access_token: Option<String>,
    pub fcm_service_account_json: Option<String>,
    pub fcm_oauth_token_url: String,
}

impl PushConfig {
    pub fn from_env() -> std::result::Result<Self, &'static str> {
        let get = |k: &str| env::var(k).ok().map(|s| s.trim().to_owned());
        let enabled = match get("PUSH_WORKER_ENABLED").as_deref() {
            None | Some("") | Some("true") => true,
            Some("false") => false,
            _ => return Err("invalid PUSH_WORKER_ENABLED"),
        };
        let interval_secs = match get("PUSH_WORKER_INTERVAL_SECONDS").as_deref() {
            None | Some("") => DEFAULT_INTERVAL_SECS,
            Some(v) => v
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=3600).contains(n))
                .ok_or("invalid PUSH_WORKER_INTERVAL_SECONDS")?,
        };
        let max_attempts = match get("PUSH_MAX_ATTEMPTS").as_deref() {
            None | Some("") => DEFAULT_MAX_ATTEMPTS,
            Some(v) => v
                .parse::<i32>()
                .ok()
                .filter(|n| (1..=20).contains(n))
                .ok_or("invalid PUSH_MAX_ATTEMPTS")?,
        };
        let identity_url = match get("IDENTITY_SERVICE_URL").filter(|s| !s.is_empty()) {
            Some(raw) => Some(validate_endpoint(&raw)?),
            None => None,
        };
        let fcm_base_url = validate_endpoint(
            get("FCM_BASE_URL")
                .filter(|s| !s.is_empty())
                .as_deref()
                .unwrap_or(DEFAULT_FCM_BASE_URL),
        )?;
        let fcm_oauth_token_url = validate_endpoint(
            get("FCM_OAUTH_TOKEN_URL")
                .filter(|s| !s.is_empty())
                .as_deref()
                .unwrap_or(DEFAULT_OAUTH_TOKEN_URL),
        )?;
        Ok(Self {
            enabled,
            interval: Duration::from_secs(interval_secs),
            max_attempts,
            identity_url,
            internal_credential: get("INTERNAL_SERVICE_CREDENTIAL").unwrap_or_default(),
            fcm_base_url,
            fcm_project_id: get("FCM_PROJECT_ID").filter(|s| !s.is_empty()),
            fcm_access_token: get("FCM_ACCESS_TOKEN").filter(|s| !s.is_empty()),
            fcm_service_account_json: get("FCM_SERVICE_ACCOUNT_JSON").filter(|s| !s.is_empty()),
            fcm_oauth_token_url,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct DeviceToken {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token: String,
    pub platform: String,
    pub provider: String,
}

#[derive(Clone, Debug)]
pub(crate) struct OutboxRow {
    pub id: Uuid,
    pub target_user_id: Option<Uuid>,
    pub target_tenant_id: Option<Uuid>,
    pub target_permission: Option<String>,
    pub exclude_user_id: Option<Uuid>,
    pub title: String,
    pub body: String,
    pub data: Value,
    pub attempt_count: i32,
    pub claimed_at: time::OffsetDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendResult {
    Delivered,
    InvalidToken,
    Retryable(&'static str),
}

enum AuthMode {
    Static(String),
    ServiceAccount {
        client_email: String,
        pkcs8_der: Vec<u8>,
        token_url: String,
        cached: Mutex<Option<(String, u64)>>,
    },
}

#[derive(Deserialize)]
struct ServiceAccountJson {
    client_email: String,
    private_key: String,
}

fn decode_pem_pkcs8(pem: &str) -> std::result::Result<Vec<u8>, &'static str> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| "invalid FCM service account key")
}

pub(crate) struct FcmV1Provider {
    http: reqwest::Client,
    base_url: String,
    project_id: String,
    auth: AuthMode,
}

impl FcmV1Provider {
    fn from_config(cfg: &PushConfig) -> std::result::Result<Option<Self>, &'static str> {
        let Some(project_id) = cfg.fcm_project_id.clone() else {
            return Ok(None);
        };
        let auth = if let Some(token) = cfg.fcm_access_token.clone() {
            AuthMode::Static(token)
        } else if let Some(raw_sa) = cfg.fcm_service_account_json.as_deref() {
            let sa: ServiceAccountJson =
                serde_json::from_str(raw_sa).map_err(|_| "invalid FCM_SERVICE_ACCOUNT_JSON")?;
            let pkcs8_der = decode_pem_pkcs8(&sa.private_key)?;
            // Validate key parses at startup so misconfiguration fails fast.
            RsaKeyPair::from_pkcs8(&pkcs8_der).map_err(|_| "invalid FCM service account key")?;
            AuthMode::ServiceAccount {
                client_email: sa.client_email,
                pkcs8_der,
                token_url: cfg.fcm_oauth_token_url.clone(),
                cached: Mutex::new(None),
            }
        } else {
            return Ok(None);
        };
        let http = reqwest::Client::builder()
            .timeout(FCM_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "HTTP client unavailable")?;
        Ok(Some(Self {
            http,
            base_url: cfg.fcm_base_url.clone(),
            project_id,
            auth,
        }))
    }

    async fn bearer_token(&self) -> Result<String> {
        match &self.auth {
            AuthMode::Static(token) => Ok(token.clone()),
            AuthMode::ServiceAccount {
                client_email,
                pkcs8_der,
                token_url,
                cached,
            } => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| crate::Error::Internal)?
                    .as_secs();
                {
                    let guard = cached.lock().await;
                    if let Some((token, exp)) = guard.as_ref()
                        && now + 300 < *exp
                    {
                        return Ok(token.clone());
                    }
                }
                let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
                let exp = now + 3600;
                let claims = URL_SAFE_NO_PAD.encode(
                    json!({
                        "iss": client_email,
                        "scope": "https://www.googleapis.com/auth/firebase.messaging",
                        "aud": token_url,
                        "iat": now,
                        "exp": exp,
                    })
                    .to_string(),
                );
                let signed = format!("{header}.{claims}");
                let key = RsaKeyPair::from_pkcs8(pkcs8_der).map_err(|_| crate::Error::Internal)?;
                let mut sig = vec![0_u8; key.public().modulus_len()];
                key.sign(
                    &RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    signed.as_bytes(),
                    &mut sig,
                )
                .map_err(|_| crate::Error::Internal)?;
                let assertion = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig));
                let res = self
                    .http
                    .post(token_url)
                    .form(&[
                        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                        ("assertion", assertion.as_str()),
                    ])
                    .send()
                    .await
                    .map_err(|_| crate::Error::Unavailable)?;
                if !res.status().is_success() {
                    return Err(crate::Error::Unavailable);
                }
                let json_body: Value = res.json().await.map_err(|_| crate::Error::Unavailable)?;
                let access = json_body
                    .get("access_token")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or(crate::Error::Unavailable)?
                    .to_owned();
                let ttl = json_body
                    .get("expires_in")
                    .and_then(Value::as_u64)
                    .unwrap_or(3600);
                *cached.lock().await = Some((access.clone(), now + ttl));
                Ok(access)
            }
        }
    }

    pub(crate) async fn send(&self, device: &DeviceToken, row: &OutboxRow) -> SendResult {
        let Ok(bearer) = self.bearer_token().await else {
            return SendResult::Retryable("fcm_auth_unavailable");
        };
        let mut string_data = serde_json::Map::new();
        if let Some(obj) = row.data.as_object() {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    string_data.insert(k.clone(), Value::String(s.to_owned()));
                }
            }
        }
        let payload = json!({
            "message": {
                "token": device.token,
                "notification": {
                    "title": row.title,
                    "body": row.body,
                },
                "data": Value::Object(string_data),
                "android": { "priority": "HIGH" },
                "apns": {
                    "payload": {
                        "aps": { "sound": "default" }
                    }
                }
            }
        });
        let url = format!(
            "{}/v1/projects/{}/messages:send",
            self.base_url, self.project_id
        );
        let response = match self
            .http
            .post(url)
            .bearer_auth(bearer)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(_) => return SendResult::Retryable("fcm_transport_error"),
        };
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return SendResult::Delivered;
        }
        if status == 404 {
            return SendResult::InvalidToken;
        }
        if status == 400 {
            let text = response.text().await.unwrap_or_default();
            if text.contains("UNREGISTERED")
                || text.contains("InvalidToken")
                || text.contains("INVALID_ARGUMENT")
            {
                return SendResult::InvalidToken;
            }
            return SendResult::Retryable("fcm_bad_request");
        }
        if status == 429 {
            return SendResult::Retryable("fcm_rate_limited");
        }
        SendResult::Retryable("fcm_upstream_error")
    }
}

pub(crate) async fn query_identity_tokens(
    http: &reqwest::Client,
    identity_url: &str,
    credential: &str,
    row: &OutboxRow,
) -> std::result::Result<Vec<DeviceToken>, &'static str> {
    let mut payload = json!({});
    if let Some(uid) = row.target_user_id {
        payload["user_ids"] = json!([uid]);
        if let Some(tid) = row.target_tenant_id {
            payload["tenant_id"] = json!(tid);
        }
    } else if let (Some(tid), Some(perm)) = (&row.target_tenant_id, &row.target_permission) {
        payload["tenant_id"] = json!(tid);
        payload["permission"] = json!(perm);
    } else {
        return Ok(Vec::new());
    }
    if let Some(ex) = row.exclude_user_id {
        payload["exclude_user_id"] = json!(ex);
    }
    let res = http
        .post(format!("{identity_url}/internal/devices/push-tokens/query"))
        .header("x-internal-service-credential", credential)
        .json(&payload)
        .send()
        .await
        .map_err(|_| "identity_query_error")?;
    if !res.status().is_success() {
        return Err("identity_query_status");
    }
    let body: Value = res.json().await.map_err(|_| "identity_query_decode")?;
    let tokens = body
        .get("data")
        .and_then(|d| d.get("tokens"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    serde_json::from_value(tokens).map_err(|_| "identity_query_decode")
}

pub(crate) async fn prune_identity_tokens(
    http: &reqwest::Client,
    identity_url: &str,
    credential: &str,
    token_ids: &[Uuid],
) {
    if token_ids.is_empty() {
        return;
    }
    let _ = http
        .post(format!("{identity_url}/internal/devices/push-tokens/prune"))
        .header("x-internal-service-credential", credential)
        .json(&json!({ "token_ids": token_ids, "reason": "unregistered" }))
        .send()
        .await;
}

pub struct PushWorker {
    db: PgPool,
    http: reqwest::Client,
    identity_url: String,
    credential: String,
    provider: FcmV1Provider,
    interval: Duration,
    max_attempts: i32,
}

impl PushWorker {
    pub fn build(db: PgPool, cfg: &PushConfig) -> std::result::Result<Option<Self>, &'static str> {
        if !cfg.enabled {
            return Ok(None);
        }
        let Some(provider) = FcmV1Provider::from_config(cfg)? else {
            eprintln!("chat-server: push worker running in no-op mode (FCM not configured)");
            return Ok(None);
        };
        let Some(identity_url) = cfg.identity_url.clone() else {
            eprintln!(
                "chat-server: push worker running in no-op mode (IDENTITY_SERVICE_URL unset)"
            );
            return Ok(None);
        };
        if cfg.internal_credential.is_empty() {
            eprintln!("chat-server: push worker running in no-op mode (internal credential unset)");
            return Ok(None);
        }
        let http = reqwest::Client::builder()
            .timeout(IDENTITY_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "HTTP client unavailable")?;
        Ok(Some(Self {
            db,
            http,
            identity_url,
            credential: cfg.internal_credential.clone(),
            provider,
            interval: cfg.interval,
            max_attempts: cfg.max_attempts,
        }))
    }

    pub fn spawn(self, mut shutdown: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            while !*shutdown.borrow() {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = ticker.tick() => {
                        let _ = self.run_once().await;
                    }
                }
            }
        })
    }

    async fn claim_batch(&self) -> sqlx::Result<Vec<OutboxRow>> {
        let rows = sqlx::query(
            "WITH due AS (
                SELECT id FROM push_notification_outbox
                WHERE (status='pending' AND next_attempt_at<=now())
                   OR (status='processing' AND claimed_at<=now()-interval '120 seconds')
                ORDER BY next_attempt_at, created_at, id
                LIMIT $1
                FOR UPDATE SKIP LOCKED
             )
             UPDATE push_notification_outbox o
             SET status='processing',
                 claimed_at=clock_timestamp(),
                 attempt_count=o.attempt_count+1,
                 updated_at=now()
             FROM due
             WHERE o.id=due.id
             RETURNING o.id, o.target_user_id, o.target_tenant_id, o.target_permission,
                       o.exclude_user_id, o.title, o.body, o.data, o.attempt_count, o.claimed_at",
        )
        .bind(BATCH_SIZE)
        .fetch_all(&self.db)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| OutboxRow {
                id: r.get("id"),
                target_user_id: r.get("target_user_id"),
                target_tenant_id: r.get("target_tenant_id"),
                target_permission: r.get("target_permission"),
                exclude_user_id: r.get("exclude_user_id"),
                title: r.get("title"),
                body: r.get("body"),
                data: r.get("data"),
                attempt_count: r.get("attempt_count"),
                claimed_at: r.get("claimed_at"),
            })
            .collect())
    }

    pub(crate) async fn run_once(&self) -> u64 {
        use futures_util::StreamExt;
        const DISPATCH_CONCURRENCY: usize = 8;

        let Ok(batch) = self.claim_batch().await else {
            return 0;
        };
        let results: Vec<()> = futures_util::stream::iter(batch)
            .map(|row| async move {
                let outcome = dispatch_single(
                    &self.http,
                    &self.identity_url,
                    &self.credential,
                    &self.provider,
                    &row,
                )
                .await;
                match outcome {
                    DispatchOutcome::Sent => {
                        let _ = sqlx::query(
                            "UPDATE push_notification_outbox
                             SET status='sent', sent_at=now(), claimed_at=NULL, last_error=NULL, updated_at=now()
                             WHERE id=$1 AND status='processing' AND claimed_at=$2",
                        )
                        .bind(row.id)
                        .bind(row.claimed_at)
                        .execute(&self.db)
                        .await;
                    }
                    DispatchOutcome::Skipped => {
                        let _ = sqlx::query(
                            "UPDATE push_notification_outbox
                             SET status='skipped', sent_at=now(), claimed_at=NULL, last_error=NULL, updated_at=now()
                             WHERE id=$1 AND status='processing' AND claimed_at=$2",
                        )
                        .bind(row.id)
                        .bind(row.claimed_at)
                        .execute(&self.db)
                        .await;
                    }
                    DispatchOutcome::Retry(err) => {
                        if row.attempt_count >= self.max_attempts {
                            let _ = sqlx::query(
                                "UPDATE push_notification_outbox
                                 SET status='failed', claimed_at=NULL, last_error=$2, updated_at=now()
                                 WHERE id=$1 AND status='processing' AND claimed_at=$3",
                            )
                            .bind(row.id)
                            .bind(err)
                            .bind(row.claimed_at)
                            .execute(&self.db)
                            .await;
                        } else {
                            let delay = backoff_seconds(row.attempt_count) as i64;
                            let _ = sqlx::query(
                                "UPDATE push_notification_outbox
                                 SET status='pending', claimed_at=NULL, last_error=$2,
                                     next_attempt_at=now()+make_interval(secs=>$3::double precision),
                                     updated_at=now()
                                 WHERE id=$1 AND status='processing' AND claimed_at=$4",
                            )
                            .bind(row.id)
                            .bind(err)
                            .bind(delay)
                            .bind(row.claimed_at)
                            .execute(&self.db)
                            .await;
                        }
                    }
                }
            })
            .buffer_unordered(DISPATCH_CONCURRENCY)
            .collect()
            .await;
        results.len() as u64
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DispatchOutcome {
    Sent,
    Skipped,
    Retry(&'static str),
}

pub(crate) async fn dispatch_single(
    http: &reqwest::Client,
    identity_url: &str,
    credential: &str,
    provider: &FcmV1Provider,
    row: &OutboxRow,
) -> DispatchOutcome {
    let tokens = match query_identity_tokens(http, identity_url, credential, row).await {
        Ok(tokens) => tokens,
        Err(err) => return DispatchOutcome::Retry(err),
    };
    if tokens.is_empty() {
        return DispatchOutcome::Skipped;
    }
    let mut delivered = 0_usize;
    let mut invalid_ids = Vec::new();
    let mut last_retry: Option<&'static str> = None;
    for device in &tokens {
        match provider.send(device, row).await {
            SendResult::Delivered => delivered += 1,
            SendResult::InvalidToken => invalid_ids.push(device.id),
            SendResult::Retryable(err) => last_retry = Some(err),
        }
    }
    prune_identity_tokens(http, identity_url, credential, &invalid_ids).await;
    if delivered > 0 || (last_retry.is_none() && !invalid_ids.is_empty()) {
        DispatchOutcome::Sent
    } else {
        DispatchOutcome::Retry(last_retry.unwrap_or("fcm_retry"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::{member, parent, room};
    use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
    use std::sync::Arc;

    #[test]
    fn sanitizes_urls_emails_va_numbers_and_truncates_utf8() {
        let raw = "Bayar VA 1234567890123456 atau cek https://pay.example.test/tok?secret=1 atau email user@example.com segera!";
        let safe = sanitize_lockscreen_text(raw, "fallback", BODY_LIMIT);
        assert!(!safe.contains("https://"));
        assert!(!safe.contains("1234567890123456"));
        assert!(!safe.contains("user@example.com"));
        assert!(safe.contains("Bayar VA"));

        let long = "é".repeat(2500);
        let truncated = sanitize_lockscreen_text(&long, "fallback", BODY_LIMIT);
        assert!(truncated.chars().count() <= BODY_LIMIT);
        assert!(truncated.ends_with('…'));

        assert_eq!(
            sanitize_lockscreen_text("https://secret.example.test/x", "Fallback aman", BODY_LIMIT),
            "Fallback aman"
        );
    }

    #[test]
    fn backoff_scales_exponentially_and_caps() {
        assert_eq!(backoff_seconds(1), 5);
        assert_eq!(backoff_seconds(2), 10);
        assert_eq!(backoff_seconds(3), 20);
        assert_eq!(backoff_seconds(12), MAX_BACKOFF_SECS);
    }

    #[test]
    fn routing_excludes_sender_and_targets_expected_scope() {
        let p = parent();
        let m = member();
        let r_sched = room("schedule_request", &p);
        let msg = Message {
            id: Uuid::new_v4(),
            conversation_id: r_sched.id,
            sender_user_id: Some(p.user),
            sender_kind: "parent".into(),
            body: "Halo admin".into(),
            client_message_id: "k1".into(),
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let to_staff = PushIntent::for_chat_message(&r_sched, &msg, p);
        assert_eq!(to_staff.len(), 1);
        assert_eq!(to_staff[0].target_permission, Some("chat:manage"));
        assert_eq!(to_staff[0].target_tenant_id, Some(r_sched.tenant_id));
        assert_eq!(to_staff[0].exclude_user_id, Some(p.user));

        let to_parent = PushIntent::for_chat_message(&r_sched, &msg, m);
        assert_eq!(to_parent.len(), 1);
        assert_eq!(to_parent[0].target_user_id, Some(p.user));
        assert_eq!(to_parent[0].exclude_user_id, Some(m.user));

        let r_report = room("report", &p);
        let rep_intents = PushIntent::for_chat_message(&r_report, &msg, p);
        assert_eq!(rep_intents[0].target_permission, Some("report:read"));
    }

    #[tokio::test]
    async fn dispatch_handles_delivered_mixed_unregistered_retryable_and_empty() {
        let pruned = Arc::new(Mutex::new(Vec::<Uuid>::new()));
        let mode = Arc::new(Mutex::new("mixed"));
        let tokens_store = Arc::new(Mutex::new(Vec::<DeviceToken>::new()));

        let d1 = Uuid::new_v4();
        let d2 = Uuid::new_v4();
        let u1 = Uuid::new_v4();

        let id_app = Router::new()
            .route(
                "/internal/devices/push-tokens/query",
                post(
                    |State(tokens_store): State<Arc<Mutex<Vec<DeviceToken>>>>| async move {
                        let list = tokens_store.lock().await.clone();
                        Json(json!({ "status": "success", "data": { "tokens": list } }))
                    },
                ),
            )
            .with_state(tokens_store.clone())
            .route(
                "/internal/devices/push-tokens/prune",
                post(
                    |State(pruned): State<Arc<Mutex<Vec<Uuid>>>>,
                     Json(body): Json<Value>| async move {
                        if let Some(ids) = body.get("token_ids").and_then(Value::as_array) {
                            let mut guard = pruned.lock().await;
                            for v in ids {
                                if let Some(id) = v.as_str().and_then(|s| Uuid::parse_str(s).ok()) {
                                    guard.push(id);
                                }
                            }
                        }
                        Json(json!({ "status": "success", "data": { "pruned_count": 1 } }))
                    },
                ),
            )
            .with_state(pruned.clone());

        let fcm_app = Router::new()
            .route(
                "/v1/projects/test-proj/messages:send",
                post(
                    |State(mode): State<Arc<Mutex<&'static str>>>,
                     Json(body): Json<Value>| async move {
                        let current = *mode.lock().await;
                        let tok = body["message"]["token"].as_str().unwrap_or_default();
                        match (current, tok) {
                            ("mixed", "tok-unregistered-123456") => (
                                StatusCode::NOT_FOUND,
                                Json(json!({ "error": { "status": "NOT_FOUND", "message": "UNREGISTERED" } })),
                            ),
                            ("retry", _) => (
                                StatusCode::TOO_MANY_REQUESTS,
                                Json(json!({ "error": { "status": "RESOURCE_EXHAUSTED" } })),
                            ),
                            _ => (StatusCode::OK, Json(json!({ "name": "projects/test-proj/messages/1" }))),
                        }
                    },
                ),
            )
            .with_state(mode.clone());

        let id_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let id_addr = id_listener.local_addr().unwrap();
        let id_srv = tokio::spawn(async move { axum::serve(id_listener, id_app).await.unwrap() });

        let fcm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fcm_addr = fcm_listener.local_addr().unwrap();
        let fcm_srv =
            tokio::spawn(async move { axum::serve(fcm_listener, fcm_app).await.unwrap() });

        let cfg = PushConfig {
            enabled: true,
            interval: Duration::from_secs(5),
            max_attempts: 8,
            identity_url: Some(format!("http://{id_addr}")),
            internal_credential: "test-cred".into(),
            fcm_base_url: format!("http://{fcm_addr}"),
            fcm_project_id: Some("test-proj".into()),
            fcm_access_token: Some("fake-oauth-token".into()),
            fcm_service_account_json: None,
            fcm_oauth_token_url: DEFAULT_OAUTH_TOKEN_URL.into(),
        };
        let provider = FcmV1Provider::from_config(&cfg).unwrap().unwrap();
        let http = reqwest::Client::new();
        let row = OutboxRow {
            id: Uuid::new_v4(),
            target_user_id: Some(u1),
            target_tenant_id: None,
            target_permission: None,
            exclude_user_id: None,
            title: "Pesan baru".into(),
            body: "Halo".into(),
            data: json!({"kind": "chat_message"}),
            attempt_count: 1,
            claimed_at: time::OffsetDateTime::UNIX_EPOCH,
        };

        // Empty tokens -> Skipped without calling FCM.
        assert_eq!(
            dispatch_single(
                &http,
                &format!("http://{id_addr}"),
                "test-cred",
                &provider,
                &row
            )
            .await,
            DispatchOutcome::Skipped
        );

        // Mixed 200 + 404 UNREGISTERED -> Sent and d2 pruned.
        *tokens_store.lock().await = vec![
            DeviceToken {
                id: d1,
                user_id: u1,
                token: "tok-valid-1234567890".into(),
                platform: "android".into(),
                provider: "fcm".into(),
            },
            DeviceToken {
                id: d2,
                user_id: u1,
                token: "tok-unregistered-123456".into(),
                platform: "ios".into(),
                provider: "fcm".into(),
            },
        ];
        assert_eq!(
            dispatch_single(
                &http,
                &format!("http://{id_addr}"),
                "test-cred",
                &provider,
                &row
            )
            .await,
            DispatchOutcome::Sent
        );
        assert_eq!(*pruned.lock().await, vec![d2]);

        // 429 -> Retry.
        *mode.lock().await = "retry";
        assert_eq!(
            dispatch_single(
                &http,
                &format!("http://{id_addr}"),
                "test-cred",
                &provider,
                &row
            )
            .await,
            DispatchOutcome::Retry("fcm_rate_limited")
        );

        id_srv.abort();
        fcm_srv.abort();
    }
}
