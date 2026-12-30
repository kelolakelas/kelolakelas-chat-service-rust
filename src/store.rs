use crate::{
    Error, Result,
    model::{Actor, Conversation, Message, NewConversation},
};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct ListRow {
    #[sqlx(flatten)]
    room: Conversation,
    message_id: Option<Uuid>,
    sender_user_id: Option<Uuid>,
    sender_kind: Option<String>,
    body: Option<String>,
    client_message_id: Option<String>,
    message_created_at: Option<OffsetDateTime>,
}

impl ListRow {
    fn into_room(mut self) -> Result<Conversation> {
        if let Some(id) = self.message_id {
            self.room.last_message = Some(Message {
                id,
                conversation_id: self.room.id,
                sender_user_id: self.sender_user_id,
                sender_kind: self.sender_kind.ok_or(Error::Internal)?,
                body: self.body.ok_or(Error::Internal)?,
                client_message_id: self.client_message_id.ok_or(Error::Internal)?,
                created_at: self.message_created_at.ok_or(Error::Internal)?,
            });
        }
        Ok(self.room)
    }
}

pub(crate) async fn get(db: &PgPool, id: Uuid) -> Result<Conversation> {
    sqlx::query_as("SELECT id,tenant_id,kind,subject_id,parent_user_id,member_user_id,context,created_by_user_id,created_at,last_message_at FROM conversations WHERE id=$1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(Error::NotFound)
}

pub(crate) async fn create(db: &PgPool, input: NewConversation) -> Result<(Conversation, bool)> {
    let row = sqlx::query_as("INSERT INTO conversations (id,tenant_id,kind,subject_id,parent_user_id,member_user_id,context,created_by_user_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (tenant_id,kind,subject_id) DO NOTHING RETURNING id,tenant_id,kind,subject_id,parent_user_id,member_user_id,context,created_by_user_id,created_at,last_message_at")
        .bind(Uuid::new_v4()).bind(input.tenant).bind(&input.kind).bind(input.subject)
        .bind(input.parent).bind(input.member).bind(input.context).bind(input.creator)
        .fetch_optional(db).await?;
    if let Some(row) = row {
        return Ok((row, true));
    }
    let row = sqlx::query_as("SELECT id,tenant_id,kind,subject_id,parent_user_id,member_user_id,context,created_by_user_id,created_at,last_message_at FROM conversations WHERE tenant_id=$1 AND kind=$2 AND subject_id=$3")
    .bind(input.tenant)
    .bind(input.kind)
    .bind(input.subject)
    .fetch_optional(db)
    .await?
    .ok_or(Error::NotFound)?;
    Ok((row, false))
}

// The conflict update locks an existing room without changing its frozen
// participants or context, and serializes concurrent first sends. Dropping
// the transaction on any validation or peer error rolls back a new room too.
async fn lock_room(tx: &mut sqlx::PgConnection, input: &NewConversation) -> Result<Conversation> {
    let c: Conversation = sqlx::query_as("INSERT INTO conversations(id,tenant_id,kind,subject_id,parent_user_id,member_user_id,context,created_by_user_id) VALUES($1,$2,$3,$4,$5,NULL,$6,$7) ON CONFLICT(tenant_id,kind,subject_id) DO UPDATE SET parent_user_id=conversations.parent_user_id RETURNING id,tenant_id,kind,subject_id,parent_user_id,member_user_id,context,created_by_user_id,created_at,last_message_at")
        .bind(Uuid::new_v4()).bind(input.tenant).bind(&input.kind).bind(input.subject).bind(input.parent).bind(&input.context).bind(input.creator)
        .fetch_one(&mut *tx).await?;
    if c.tenant_id != input.tenant
        || c.kind != input.kind
        || c.subject_id != input.subject
        || c.parent_user_id != input.parent
        || c.member_user_id.is_some()
    {
        return Err(if input.kind == "notification" {
            Error::Invalid
        } else {
            Error::NotFound
        });
    }
    Ok(c)
}

async fn check_deadline(tx: &mut sqlx::PgConnection, deadline: OffsetDateTime) -> Result<()> {
    // now() is frozen at transaction start and therefore unsafe after a lock wait.
    let active: bool = sqlx::query_scalar("SELECT $1::timestamptz > clock_timestamp()")
        .bind(deadline)
        .fetch_one(tx)
        .await?;
    if !active {
        return Err(Error::PaymentLinkInactive);
    }
    Ok(())
}

async fn advance_last_message(tx: &mut sqlx::PgConnection, message: &Message) -> Result<()> {
    sqlx::query("UPDATE conversations SET last_message_at=GREATEST(COALESCE(last_message_at,$2),$2) WHERE id=$1")
        .bind(message.conversation_id).bind(message.created_at).execute(tx).await?;
    Ok(())
}

pub(crate) async fn system_message(
    db: &PgPool,
    input: NewConversation,
    body: &str,
    key: &str,
    deadline: Option<OffsetDateTime>,
    meta: &crate::push::PushMeta,
) -> Result<(Conversation, Message, bool)> {
    let mut tx = db.begin().await?;
    let room = lock_room(&mut tx, &input).await?;
    if let Some(deadline) = deadline {
        check_deadline(&mut tx, deadline).await?;
    }
    let inserted: Option<Message> = sqlx::query_as("INSERT INTO messages(id,conversation_id,sender_user_id,sender_kind,body,client_message_id) SELECT $1,$2,NULL,'system',$3,$4 WHERE $5::timestamptz IS NULL OR $5::timestamptz>clock_timestamp() ON CONFLICT DO NOTHING RETURNING id,conversation_id,sender_user_id,sender_kind,body,client_message_id,created_at")
        .bind(Uuid::new_v4()).bind(room.id).bind(body).bind(key).bind(deadline).fetch_optional(&mut *tx).await?;
    let created = inserted.is_some();
    let message = match inserted {
        Some(message) => {
            advance_last_message(&mut tx, &message).await?;
            if let Some(intent) =
                crate::push::PushIntent::for_system_message(&room, &message, body, meta)
            {
                crate::push::enqueue(&mut tx, intent).await?;
            }
            message
        }
        None => {
            // An empty RETURNING can be either expiry or a duplicate key.
            if let Some(deadline) = deadline {
                check_deadline(&mut tx, deadline).await?;
            }
            sqlx::query_as("SELECT id,conversation_id,sender_user_id,sender_kind,body,client_message_id,created_at FROM messages WHERE conversation_id=$1 AND sender_kind='system' AND client_message_id=$2")
                .bind(room.id).bind(key).fetch_one(&mut *tx).await?
        }
    };
    tx.commit().await?;
    Ok((room, message, created))
}

pub(crate) async fn lifecycle_message<F>(
    db: &PgPool,
    input: NewConversation,
    proof: &crate::internal::LifecycleProof,
    refresh: F,
) -> Result<(Conversation, Message, bool)>
where
    F: std::future::Future<Output = Result<crate::internal::LifecycleProof>>,
{
    let mut tx = db.begin().await?;
    let room = lock_room(&mut tx, &input).await?;
    let existing: Option<Message> = sqlx::query_as("SELECT id,conversation_id,sender_user_id,sender_kind,body,client_message_id,created_at FROM messages WHERE source_event_id=$1")
        .bind(proof.id).fetch_optional(&mut *tx).await?;
    if let Some(message) = existing {
        if message.conversation_id != room.id
            || message.sender_user_id != Some(proof.actor_user_id)
            || message.sender_kind != proof.actor_kind
        {
            return Err(Error::NotFound);
        }
        tx.commit().await?;
        return Ok((room, message, false));
    }
    // Resolve the projection again under the room lock: settlement or expiry
    // can change the body while the transaction waits. The service verifies
    // immutable event identity on this second read.
    let fresh = refresh.await?;
    if let Some(deadline) = fresh.invoice_expires_at {
        check_deadline(&mut tx, deadline).await?;
    }
    let message: Message = sqlx::query_as("INSERT INTO messages(id,conversation_id,sender_user_id,sender_kind,body,client_message_id,source_event_id) SELECT $1,$2,$3,$4,$5,$6,$7 WHERE $8::timestamptz IS NULL OR $8::timestamptz>clock_timestamp() ON CONFLICT DO NOTHING RETURNING id,conversation_id,sender_user_id,sender_kind,body,client_message_id,created_at")
        .bind(Uuid::new_v4()).bind(room.id).bind(proof.actor_user_id).bind(&proof.actor_kind).bind(&fresh.body).bind(format!("private-event:{}", proof.id)).bind(proof.id).bind(fresh.invoice_expires_at)
        .fetch_optional(&mut *tx).await?.ok_or(Error::PaymentLinkInactive)?;
    advance_last_message(&mut tx, &message).await?;
    if let Some(intent) = crate::push::PushIntent::for_lifecycle(
        &room,
        &message,
        proof.actor_user_id,
        &proof.actor_kind,
        &fresh.body,
    ) {
        crate::push::enqueue(&mut tx, intent).await?;
    }
    tx.commit().await?;
    Ok((room, message, true))
}

pub(crate) async fn list(
    db: &PgPool,
    a: Actor,
    page: i64,
    size: i64,
    manage: bool,
    report: bool,
) -> Result<Vec<Conversation>> {
    // Scope in SQL before LIMIT/OFFSET. Lateral join and unread count share
    // a statement snapshot, including NULL system senders.
    let rows: Vec<ListRow> = sqlx::query_as(r#"SELECT c.id,c.tenant_id,c.kind,c.subject_id,c.parent_user_id,c.member_user_id,c.context,c.created_by_user_id,c.created_at,c.last_message_at,
        m.id AS message_id,m.sender_user_id,m.sender_kind,m.body,m.client_message_id,m.created_at AS message_created_at,
        (SELECT count(*) FROM messages unread LEFT JOIN conversation_reads r ON r.conversation_id=c.id AND r.user_id=$1
         WHERE unread.conversation_id=c.id AND unread.sender_user_id IS DISTINCT FROM $1::uuid AND (r.last_read_at IS NULL OR unread.created_at>r.last_read_at)) AS unread_count
        FROM conversations c LEFT JOIN LATERAL (SELECT id,sender_user_id,sender_kind,body,client_message_id,created_at FROM messages WHERE conversation_id=c.id ORDER BY created_at DESC,id DESC LIMIT 1) m ON true
        WHERE ($2::boolean AND c.parent_user_id=$1 AND c.kind IN ('schedule_request','report','notification'))
        OR (NOT $2::boolean AND c.tenant_id=$3 AND ((c.kind='staff' AND (c.member_user_id=$1 OR $4::boolean)) OR (c.kind='schedule_request' AND $4::boolean) OR (c.kind='report' AND $5::boolean)))
        ORDER BY c.last_message_at DESC NULLS LAST,c.created_at DESC,c.id DESC LIMIT $6 OFFSET $7"#)
        .bind(a.user).bind(a.parent).bind(a.tenant).bind(manage).bind(report).bind(size).bind((page-1)*size)
        .fetch_all(db).await?;
    rows.into_iter().map(ListRow::into_room).collect()
}

pub(crate) async fn send(
    db: &PgPool,
    room: &Conversation,
    a: Actor,
    body: &str,
    key: &str,
) -> Result<Message> {
    let id = room.id;
    let mut tx = db.begin().await?;
    // Go's unique key is shared across runtimes. A conflicting insert waits
    // for the winning transaction; the following SELECT gets a new snapshot.
    let inserted: Option<Message> = sqlx::query_as("INSERT INTO messages(id,conversation_id,sender_user_id,sender_kind,body,client_message_id) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (conversation_id,sender_user_id,client_message_id) DO NOTHING RETURNING id,conversation_id,sender_user_id,sender_kind,body,client_message_id,created_at")
        .bind(Uuid::new_v4()).bind(id).bind(a.user).bind(if a.parent {"parent"} else {"member"}).bind(body).bind(key)
        .fetch_optional(&mut *tx).await?;
    let message = if let Some(row) = inserted {
        sqlx::query("UPDATE conversations SET last_message_at=GREATEST(COALESCE(last_message_at,$2),$2) WHERE id=$1")
            .bind(id).bind(row.created_at).execute(&mut *tx).await?;
        for intent in crate::push::PushIntent::for_chat_message(room, &row, a) {
            crate::push::enqueue(&mut tx, intent).await?;
        }
        row
    } else {
        sqlx::query_as("SELECT id,conversation_id,sender_user_id,sender_kind,body,client_message_id,created_at FROM messages WHERE conversation_id=$1 AND sender_user_id=$2 AND client_message_id=$3")
            .bind(id).bind(a.user).bind(key).fetch_one(&mut *tx).await?
    };
    tx.commit().await?;
    Ok(message)
}

pub(crate) async fn messages(
    db: &PgPool,
    id: Uuid,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<Message>> {
    let cursor: Option<OffsetDateTime> = if let Some(before) = before {
        Some(
            sqlx::query_scalar(
                "SELECT created_at FROM messages WHERE id=$1 AND conversation_id=$2",
            )
            .bind(before)
            .bind(id)
            .fetch_optional(db)
            .await?
            .ok_or(Error::Invalid)?,
        )
    } else {
        None
    };
    Ok(sqlx::query_as("SELECT id,conversation_id,sender_user_id,sender_kind,body,client_message_id,created_at FROM messages WHERE conversation_id=$1 AND ($2::timestamptz IS NULL OR (created_at,id)<($2::timestamptz,$3::uuid)) ORDER BY created_at DESC,id DESC LIMIT $4")
        .bind(id).bind(cursor).bind(before.unwrap_or(Uuid::nil())).bind(limit).fetch_all(db).await?)
}

pub(crate) async fn read(db: &PgPool, id: Uuid, user: Uuid) -> Result<()> {
    sqlx::query("INSERT INTO conversation_reads(conversation_id,user_id,last_read_at) VALUES ($1,$2,now()) ON CONFLICT (conversation_id,user_id) DO UPDATE SET last_read_at=GREATEST(conversation_reads.last_read_at,excluded.last_read_at)")
        .bind(id).bind(user).execute(db).await?;
    Ok(())
}
