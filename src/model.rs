use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Actor {
    pub user: Uuid,
    pub tenant: Uuid,
    pub role: Uuid,
    pub member: Uuid,
    pub parent: bool,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub(crate) struct Conversation {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub kind: String,
    pub subject_id: Uuid,
    pub parent_user_id: Option<Uuid>,
    pub member_user_id: Option<Uuid>,
    pub context: Value,
    pub created_by_user_id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_message_at: Option<OffsetDateTime>,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_message: Option<Message>,
    #[sqlx(default)]
    pub unread_count: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub(crate) struct Message {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub sender_user_id: Option<Uuid>,
    pub sender_kind: String,
    pub body: String,
    pub client_message_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

pub(crate) struct NewConversation {
    pub tenant: Uuid,
    pub kind: String,
    pub subject: Uuid,
    pub parent: Option<Uuid>,
    pub member: Option<Uuid>,
    pub context: Value,
    pub creator: Uuid,
}

// Same kind allowlist and frozen visibility predicate as Go. Scope checks
// must also precede pagination in SQL.
pub(crate) fn visible(a: Actor, c: &Conversation, manage: bool, report: bool) -> bool {
    if a.user.is_nil() {
        return false;
    }
    if a.parent {
        return matches!(
            c.kind.as_str(),
            "schedule_request" | "report" | "notification"
        ) && c.parent_user_id == Some(a.user);
    }
    if a.tenant.is_nil() || a.tenant != c.tenant_id {
        return false;
    }
    match c.kind.as_str() {
        "staff" => c.member_user_id == Some(a.user) || manage,
        "schedule_request" => manage,
        "report" => report,
        _ => false,
    }
}
