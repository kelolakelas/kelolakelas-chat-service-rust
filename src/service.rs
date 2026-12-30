use crate::{
    Academic, Error, Identity, Result,
    hub::{Hub, Viewer},
    model::{Actor, Conversation, Message, NewConversation, visible},
    redis_bus::RedisBus,
    store,
};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct Service {
    db: PgPool,
    identity: Identity,
    academic: Academic,
    hub: Arc<Hub>,
    redis: Option<Arc<RedisBus>>,
}

impl Service {
    pub fn new(db: PgPool, identity: Identity, academic: Academic) -> Self {
        Self::new_with_redis(db, identity, academic, None)
    }

    pub fn new_with_redis(
        db: PgPool,
        identity: Identity,
        academic: Academic,
        redis: Option<Arc<RedisBus>>,
    ) -> Self {
        let hub = match &redis {
            Some(bus) => Hub::with_redis(bus.clone()),
            None => Hub::new(),
        };
        Self {
            db,
            identity,
            academic,
            hub,
            redis,
        }
    }

    pub(crate) fn redis(&self) -> Option<&Arc<RedisBus>> {
        self.redis.as_ref()
    }

    pub(crate) async fn redis_ready(&self) -> Option<bool> {
        match &self.redis {
            Some(bus) => Some(bus.ready().await),
            None => None,
        }
    }

    pub(crate) fn hub(&self) -> &Arc<Hub> {
        &self.hub
    }

    pub(crate) async fn database_ready(&self) -> bool {
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            sqlx::query("SELECT 1").execute(&self.db),
        )
        .await
        .is_ok_and(|result| result.is_ok())
    }

    /// End every WebSocket with a normal close, including late arrivals.
    pub fn close_sockets(&self) {
        self.hub.close();
    }

    /// Wait until every WebSocket has finished its close.
    pub async fn sockets_closed(&self) {
        self.hub.sockets_closed().await;
    }

    /// Rights held now, kept for a connection's life. A failed check grants
    /// nothing.
    pub(crate) async fn rights(&self, actor: Actor) -> Viewer {
        let active = self.active(actor).await.is_ok();
        let manage = active && self.permission(actor, "chat:manage").await == Ok(true);
        let report = active && self.permission(actor, "report:read").await == Ok(true);
        Viewer {
            actor,
            active,
            manage,
            report,
        }
    }

    // A replayed internal event is not published again.
    fn published(
        &self,
        (room, message, created): (Conversation, Message, bool),
    ) -> (Message, bool) {
        if created {
            self.hub.message(&room, &message);
        }
        (message, created)
    }

    async fn active(&self, a: Actor) -> Result<()> {
        if a.parent {
            return Ok(());
        }
        if a.user.is_nil()
            || a.tenant.is_nil()
            || a.member.is_nil()
            || !self.identity.active(a).await?
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    async fn permission(&self, a: Actor, permission: &str) -> Result<bool> {
        if a.parent || a.tenant.is_nil() || a.role.is_nil() || a.member.is_nil() {
            return Ok(false);
        }
        self.identity.permission(a, permission).await
    }

    pub(crate) async fn get(&self, a: Actor, id: Uuid) -> Result<Conversation> {
        let c = store::get(&self.db, id).await?;
        if a.parent {
            return if visible(a, &c, false, false) {
                Ok(c)
            } else {
                Err(Error::NotFound)
            };
        }
        // Avoid dependency calls for rows outside the caller's tenant or kind.
        if a.tenant != c.tenant_id
            || !matches!(c.kind.as_str(), "staff" | "report" | "schedule_request")
        {
            return Err(Error::NotFound);
        }
        self.active(a).await.map_err(|e| {
            if e == Error::Forbidden {
                Error::NotFound
            } else {
                e
            }
        })?;
        if visible(a, &c, false, false) {
            return Ok(c);
        }
        let allowed = self
            .permission(
                a,
                if c.kind == "report" {
                    "report:read"
                } else {
                    "chat:manage"
                },
            )
            .await?;
        if !allowed {
            return Err(Error::NotFound);
        }
        Ok(c)
    }

    pub(crate) async fn list(&self, a: Actor, page: i64, size: i64) -> Result<Vec<Conversation>> {
        self.active(a).await?;
        let manage = self.permission(a, "chat:manage").await?;
        let report = self.permission(a, "report:read").await?;
        let mut rows = store::list(&self.db, a, page, size, manage, report).await?;
        rows.retain(|c| visible(a, c, manage, report));
        Ok(rows)
    }

    pub(crate) async fn create(
        &self,
        a: Actor,
        kind: String,
        subject: Option<Uuid>,
    ) -> Result<(Conversation, bool)> {
        self.active(a).await?;
        if kind == "staff" {
            if a.parent || a.tenant.is_nil() || a.member.is_nil() {
                return Err(Error::Invalid);
            }
            return store::create(
                &self.db,
                NewConversation {
                    tenant: a.tenant,
                    kind,
                    subject: a.member,
                    parent: None,
                    member: Some(a.user),
                    context: json!({}),
                    creator: a.user,
                },
            )
            .await;
        }
        let subject = subject.ok_or(Error::Invalid)?;
        if kind == "report" && a.parent {
            return Err(Error::NotFound);
        }
        let source = self.academic.context(&kind, subject).await?;
        if source.id != subject || source.tenant_id.is_nil() || source.parent_id.is_nil() {
            return Err(Error::Unavailable);
        }
        if a.parent {
            if source.parent_id != a.user {
                return Err(Error::NotFound);
            }
        } else if a.tenant != source.tenant_id
            || !self
                .permission(
                    a,
                    if kind == "report" {
                        "report:read"
                    } else {
                        "chat:manage"
                    },
                )
                .await?
        {
            return Err(Error::NotFound);
        }
        let tenant_name = self.identity.name(source.tenant_id).await?;
        let context = json!({"class_name":source.class_name,"student_first_name":source.student_first_name,"report_title":source.title,"tenant_name":tenant_name});
        let (c, created) = store::create(
            &self.db,
            NewConversation {
                tenant: source.tenant_id,
                kind,
                subject,
                parent: Some(source.parent_id),
                member: None,
                context,
                creator: a.user,
            },
        )
        .await?;
        if c.parent_user_id != Some(source.parent_id) {
            return Err(Error::NotFound);
        }
        Ok((c, created))
    }

    pub(crate) async fn send(&self, a: Actor, id: Uuid, body: &str, key: &str) -> Result<Message> {
        let body = validate_message(body, key)?;
        let c = self.get(a, id).await?;
        if c.kind == "notification" {
            return Err(Error::Forbidden);
        }
        let message = store::send(&self.db, &c, a, body, key).await?;
        // As in Go, resending a client_message_id publishes the stored row again.
        self.hub.message(&c, &message);
        Ok(message)
    }

    pub(crate) async fn messages(
        &self,
        a: Actor,
        id: Uuid,
        before: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<Message>> {
        self.get(a, id).await?;
        store::messages(&self.db, id, before, limit).await
    }

    pub(crate) async fn notify_internal(
        &self,
        tenant: Uuid,
        parent: Uuid,
        body: &str,
        key: &str,
        meta: crate::push::PushMeta,
    ) -> Result<(Message, bool)> {
        let body = body.trim();
        if tenant.is_nil()
            || parent.is_nil()
            || !(1..=2000).contains(&body.chars().count())
            || key.trim().is_empty()
        {
            return Err(Error::Invalid);
        }
        store::system_message(
            &self.db,
            NewConversation {
                tenant,
                kind: "notification".into(),
                subject: parent,
                parent: Some(parent),
                member: None,
                context: json!({}),
                creator: parent,
            },
            body,
            key,
            None,
            &meta,
        )
        .await
        .map(|stored| self.published(stored))
    }

    pub(crate) async fn payment_link(
        &self,
        input: crate::internal::PaymentLinkInput,
    ) -> Result<(Message, bool)> {
        input.validate(time::OffsetDateTime::now_utc())?;
        let source = self
            .academic
            .context("schedule_request", input.request_id)
            .await?;
        if source.id != input.request_id
            || source.tenant_id != input.tenant_id
            || source.parent_id != input.parent_user_id
        {
            return Err(Error::NotFound);
        }
        let name = self.identity.name(input.tenant_id).await?;
        let room = NewConversation {
            tenant: input.tenant_id,
            kind: "schedule_request".into(),
            subject: input.request_id,
            parent: Some(input.parent_user_id),
            member: None,
            creator: input.parent_user_id,
            context: json!({"class_name":source.class_name,"student_first_name":source.student_first_name,"report_title":source.title,"tenant_name":name}),
        };
        // Billing eligibility belongs to the caller; the Chat write checks the
        // request's scope and the supplied deadline at its own SQL boundary.
        store::system_message(
            &self.db,
            room,
            &format!(
                "Link pembayaran kelas privat: {}",
                input.checkout_session_url
            ),
            &format!(
                "private-payment:{}:{}",
                input.request_id, input.transaction_id
            ),
            Some(input.invoice_expires_at),
            &crate::push::PushMeta::payment_link(),
        )
        .await
        .map(|stored| self.published(stored))
    }

    pub(crate) async fn private_lifecycle(
        &self,
        input: crate::internal::LifecycleInput,
    ) -> Result<(Message, bool)> {
        input.validate()?;
        let proof = self.academic.lifecycle(input.event_id).await?;
        proof.validate(&input)?;
        let name = self.identity.name(input.tenant_id).await?;
        let room = NewConversation {
            tenant: input.tenant_id,
            kind: "schedule_request".into(),
            subject: input.request_id,
            parent: Some(input.parent_id),
            member: None,
            creator: input.parent_id,
            context: json!({"class_name":proof.class_name,"student_first_name":proof.student_first_name,"tenant_name":name}),
        };
        store::lifecycle_message(&self.db, room, &proof, async {
            let fresh = self.academic.lifecycle(input.event_id).await?;
            fresh.validate_refresh(&input, &proof)?;
            Ok(fresh)
        })
        .await
        .map(|stored| self.published(stored))
    }

    pub(crate) async fn read(&self, a: Actor, id: Uuid) -> Result<()> {
        let room = self.get(a, id).await?;
        store::read(&self.db, id, a.user).await?;
        self.hub.read(&room, a.user);
        Ok(())
    }
}

// Unicode White_Space matches Go strings.TrimSpace, including non-ASCII
// whitespace; the idempotency key itself is deliberately not trimmed.
fn validate_message<'a>(body: &'a str, key: &str) -> Result<&'a str> {
    let body = body.trim();
    if !(1..=2000).contains(&body.chars().count())
        || key.trim().is_empty()
        || key.starts_with("private-event:")
    {
        return Err(Error::Invalid);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_unicode_and_reserved_keys() {
        assert_eq!(validate_message(" \u{2003}hai\t", "key"), Ok("hai"));
        assert!(validate_message(&"é".repeat(2000), "key").is_ok());
        assert_eq!(
            validate_message(&"é".repeat(2001), "key"),
            Err(Error::Invalid)
        );
        assert_eq!(validate_message("", "key"), Err(Error::Invalid));
        assert_eq!(validate_message("hai", "  "), Err(Error::Invalid));
        assert_eq!(
            validate_message("hai", "private-event:x"),
            Err(Error::Invalid)
        );
    }
}
