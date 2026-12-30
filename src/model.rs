use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Actor {
    pub user: Uuid,
    pub tenant: Uuid,
    pub role: Uuid,
    pub member: Uuid,
    pub parent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RoomRouting {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub kind: String,
    pub parent_user_id: Option<Uuid>,
    pub member_user_id: Option<Uuid>,
}

impl From<&Conversation> for RoomRouting {
    fn from(c: &Conversation) -> Self {
        Self {
            id: c.id,
            tenant_id: c.tenant_id,
            kind: c.kind.clone(),
            parent_user_id: c.parent_user_id,
            member_user_id: c.member_user_id,
        }
    }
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
    visible_parts(
        a,
        c.tenant_id,
        &c.kind,
        c.parent_user_id,
        c.member_user_id,
        manage,
        report,
    )
}

pub(crate) fn visible_routing(a: Actor, r: &RoomRouting, manage: bool, report: bool) -> bool {
    visible_parts(
        a,
        r.tenant_id,
        &r.kind,
        r.parent_user_id,
        r.member_user_id,
        manage,
        report,
    )
}

fn visible_parts(
    a: Actor,
    tenant_id: Uuid,
    kind: &str,
    parent_user_id: Option<Uuid>,
    member_user_id: Option<Uuid>,
    manage: bool,
    report: bool,
) -> bool {
    if a.user.is_nil() {
        return false;
    }
    if a.parent {
        return matches!(kind, "schedule_request" | "report" | "notification")
            && parent_user_id == Some(a.user);
    }
    if a.tenant.is_nil() || a.tenant != tenant_id {
        return false;
    }
    match kind {
        "staff" => member_user_id == Some(a.user) || manage,
        "schedule_request" => manage,
        "report" => report,
        _ => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn parent() -> Actor {
        Actor {
            user: Uuid::new_v4(),
            tenant: Uuid::nil(),
            role: Uuid::nil(),
            member: Uuid::nil(),
            parent: true,
        }
    }

    pub(crate) fn member() -> Actor {
        Actor {
            tenant: Uuid::new_v4(),
            role: Uuid::new_v4(),
            member: Uuid::new_v4(),
            parent: false,
            ..parent()
        }
    }

    /// A room whose parent is `owner`.
    pub(crate) fn room(kind: &str, owner: &Actor) -> Conversation {
        Conversation {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            kind: kind.into(),
            subject_id: Uuid::new_v4(),
            parent_user_id: Some(owner.user),
            member_user_id: None,
            context: Value::Null,
            created_by_user_id: owner.user,
            created_at: OffsetDateTime::UNIX_EPOCH,
            last_message_at: None,
            last_message: None,
            unread_count: 0,
        }
    }

    #[test]
    fn visibility_enforces_actor_kind_tenant_and_permissions() {
        let p = parent();
        let other_p = parent();
        let mut r = room("schedule_request", &p);
        assert!(visible(p, &r, false, false));
        assert!(!visible(other_p, &r, false, false));

        let mut nil_actor = p;
        nil_actor.user = Uuid::nil();
        assert!(!visible(nil_actor, &r, true, true));

        let mut same_tenant = member();
        same_tenant.tenant = r.tenant_id;
        let mut other_tenant = member();
        other_tenant.tenant = Uuid::new_v4();
        assert!(visible(same_tenant, &r, true, false));
        assert!(!visible(same_tenant, &r, false, true));
        assert!(!visible(other_tenant, &r, true, true));

        r.kind = "report".into();
        assert!(visible(same_tenant, &r, false, true));
        assert!(!visible(same_tenant, &r, true, false));

        r.kind = "staff".into();
        r.member_user_id = Some(same_tenant.user);
        assert!(visible(same_tenant, &r, false, false));
        assert!(!visible(p, &r, true, true));

        let routing = RoomRouting::from(&r);
        assert!(visible_routing(same_tenant, &routing, false, false));
        assert!(!visible_routing(other_tenant, &routing, true, true));
    }
}
