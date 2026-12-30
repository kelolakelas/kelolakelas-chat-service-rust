//! Single-use WebSocket tickets. Uses Redis (atomic Lua GET+DEL) when
//! configured for multi-instance deployments, or process memory for local/test.
use crate::{model::Actor, redis_bus::RedisBus};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use time::{Duration, OffsetDateTime};

const TTL: Duration = Duration::seconds(60);
const TTL_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TicketError {
    Random,
    Unavailable,
}

#[derive(Serialize, Deserialize)]
struct StoredTicket {
    actor: Actor,
    token_exp: Option<f64>,
    expires_at_unix_ns: i128,
}

impl StoredTicket {
    fn live(&self, now: OffsetDateTime) -> bool {
        now.unix_timestamp_nanos() < self.expires_at_unix_ns
            && self.token_exp.is_none_or(|exp| seconds(now) < exp)
    }
}

struct Entry {
    actor: Actor,
    token_exp: Option<f64>,
    expires_at: OffsetDateTime,
}

impl Entry {
    fn live(&self, now: OffsetDateTime) -> bool {
        now < self.expires_at && self.token_exp.is_none_or(|exp| seconds(now) < exp)
    }
}

pub(crate) fn seconds(at: OffsetDateTime) -> f64 {
    at.unix_timestamp_nanos() as f64 / 1e9
}

fn hash_bytes(ticket: &str) -> Vec<u8> {
    digest(&SHA256, ticket.as_bytes()).as_ref().to_vec()
}

pub(crate) fn hash_hex(ticket: &str) -> String {
    let bytes = digest(&SHA256, ticket.as_bytes());
    let mut out = String::with_capacity(64);
    for b in bytes.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

enum Backend {
    Memory(Mutex<HashMap<Vec<u8>, Entry>>),
    Redis(Arc<RedisBus>),
}

/// Keyed by the SHA-256 of the ticket. The plaintext is returned once and is
/// never stored or logged.
pub(crate) struct Tickets(Backend);

impl Default for Tickets {
    fn default() -> Self {
        Self(Backend::Memory(Mutex::default()))
    }
}

impl Tickets {
    pub fn with_redis(bus: Arc<RedisBus>) -> Self {
        Self(Backend::Redis(bus))
    }

    pub async fn issue(
        &self,
        actor: Actor,
        token_exp: Option<f64>,
        now: OffsetDateTime,
    ) -> Result<(String, OffsetDateTime), TicketError> {
        let mut raw = [0; 32];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| TicketError::Random)?;
        let ticket = URL_SAFE_NO_PAD.encode(raw);
        let expires_at = now + TTL;
        match &self.0 {
            Backend::Memory(map) => {
                let mut items = map.lock().expect("ticket lock");
                items.retain(|_, entry| entry.live(now));
                items.insert(
                    hash_bytes(&ticket),
                    Entry {
                        actor,
                        token_exp,
                        expires_at,
                    },
                );
            }
            Backend::Redis(bus) => {
                let payload = serde_json::to_string(&StoredTicket {
                    actor,
                    token_exp,
                    expires_at_unix_ns: expires_at.unix_timestamp_nanos(),
                })
                .map_err(|_| TicketError::Unavailable)?;
                bus.set_ticket(&hash_hex(&ticket), &payload, TTL_MS)
                    .await
                    .map_err(|_| TicketError::Unavailable)?;
            }
        }
        Ok((ticket, expires_at))
    }

    /// Atomic removal makes exactly one concurrent caller win across replicas.
    pub async fn consume(
        &self,
        ticket: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(Actor, Option<f64>)>, TicketError> {
        match &self.0 {
            Backend::Memory(map) => {
                let entry = map.lock().expect("ticket lock").remove(&hash_bytes(ticket));
                Ok(entry.and_then(|e| e.live(now).then_some((e.actor, e.token_exp))))
            }
            Backend::Redis(bus) => {
                let raw = bus
                    .take_ticket(&hash_hex(ticket))
                    .await
                    .map_err(|_| TicketError::Unavailable)?;
                let Some(raw) = raw else {
                    return Ok(None);
                };
                let Ok(entry) = serde_json::from_str::<StoredTicket>(&raw) else {
                    return Ok(None);
                };
                Ok(entry.live(now).then_some((entry.actor, entry.token_exp)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::parent;

    #[tokio::test]
    async fn ticket_is_hashed_single_use_and_bound_to_its_actor() {
        let (store, actor, now) = (Tickets::default(), parent(), OffsetDateTime::now_utc());
        let (ticket, expires) = store.issue(actor, None, now).await.unwrap();
        assert_eq!((ticket.len(), expires - now), (43, TTL));
        assert_eq!(URL_SAFE_NO_PAD.decode(&ticket).unwrap().len(), 32);
        if let Backend::Memory(ref map) = store.0 {
            assert!(map.lock().unwrap().keys().all(|k| k != ticket.as_bytes()));
        }
        assert!(store.consume("unknown", now).await.unwrap().is_none());
        assert_eq!(
            store.consume(&ticket, now).await.unwrap().unwrap().0.user,
            actor.user
        );
        assert!(store.consume(&ticket, now).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn ticket_and_token_expiry_are_exclusive_and_purged() {
        let (store, now) = (Tickets::default(), OffsetDateTime::now_utc());
        let issue = |exp| {
            let store = &store;
            async move { store.issue(parent(), exp, now).await.unwrap().0 }
        };
        let last = now + TTL - Duration::milliseconds(1);
        assert!(
            store
                .consume(&issue(None).await, last)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .consume(&issue(None).await, now + TTL)
                .await
                .unwrap()
                .is_none()
        );
        let bound = Some(seconds(now) + 5.0);
        assert!(
            store
                .consume(&issue(bound).await, now + Duration::seconds(4))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .consume(&issue(bound).await, now + Duration::seconds(6))
                .await
                .unwrap()
                .is_none()
        );
        let _ = issue(None).await;
        store.issue(parent(), None, now + TTL).await.unwrap();
        if let Backend::Memory(ref map) = store.0 {
            assert_eq!(map.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn exactly_one_concurrent_use_wins() {
        let (store, now) = (Arc::new(Tickets::default()), OffsetDateTime::now_utc());
        for _ in 0..50 {
            let ticket = store.issue(parent(), None, now).await.unwrap().0;
            let barrier = Arc::new(tokio::sync::Barrier::new(8));
            let mut tasks = Vec::with_capacity(8);
            for _ in 0..8 {
                let store = store.clone();
                let ticket = ticket.clone();
                let barrier = barrier.clone();
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    store.consume(&ticket, now).await.unwrap().is_some()
                }));
            }
            let mut wins = 0;
            for task in tasks {
                if task.await.unwrap() {
                    wins += 1;
                }
            }
            assert_eq!(wins, 1);
        }
    }
}
