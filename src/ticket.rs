//! Single-use WebSocket tickets, held in process memory only.
use crate::model::Actor;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use std::{collections::HashMap, sync::Mutex};
use time::{Duration, OffsetDateTime};

const TTL: Duration = Duration::seconds(60);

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

/// Keyed by the SHA-256 of the ticket. The plaintext is returned once and is
/// never stored or logged.
#[derive(Default)]
pub(crate) struct Tickets(Mutex<HashMap<Vec<u8>, Entry>>);

fn key(ticket: &str) -> Vec<u8> {
    digest(&SHA256, ticket.as_bytes()).as_ref().to_vec()
}

impl Tickets {
    /// None means the system random source failed; never issue a weak ticket.
    pub fn issue(
        &self,
        actor: Actor,
        token_exp: Option<f64>,
        now: OffsetDateTime,
    ) -> Option<(String, OffsetDateTime)> {
        let mut raw = [0; 32];
        SystemRandom::new().fill(&mut raw).ok()?;
        let ticket = URL_SAFE_NO_PAD.encode(raw);
        let expires_at = now + TTL;
        let mut items = self.0.lock().expect("ticket lock");
        items.retain(|_, entry| entry.live(now));
        items.insert(
            key(&ticket),
            Entry {
                actor,
                token_exp,
                expires_at,
            },
        );
        Some((ticket, expires_at))
    }

    /// Removal under the lock is what makes exactly one concurrent caller win.
    pub fn consume(&self, ticket: &str, now: OffsetDateTime) -> Option<(Actor, Option<f64>)> {
        let entry = self.0.lock().expect("ticket lock").remove(&key(ticket))?;
        entry.live(now).then_some((entry.actor, entry.token_exp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::parent;

    #[test]
    fn ticket_is_hashed_single_use_and_bound_to_its_actor() {
        let (store, actor, now) = (Tickets::default(), parent(), OffsetDateTime::now_utc());
        let (ticket, expires) = store.issue(actor, None, now).unwrap();
        assert_eq!((ticket.len(), expires - now), (43, TTL));
        assert_eq!(URL_SAFE_NO_PAD.decode(&ticket).unwrap().len(), 32);
        assert!(
            store
                .0
                .lock()
                .unwrap()
                .keys()
                .all(|k| k != ticket.as_bytes())
        );
        assert!(store.consume("unknown", now).is_none());
        assert_eq!(store.consume(&ticket, now).unwrap().0.user, actor.user);
        assert!(store.consume(&ticket, now).is_none());
    }

    #[test]
    fn ticket_and_token_expiry_are_exclusive_and_purged() {
        let (store, now) = (Tickets::default(), OffsetDateTime::now_utc());
        let issue = |exp| store.issue(parent(), exp, now).unwrap().0;
        let last = now + TTL - Duration::milliseconds(1);
        assert!(store.consume(&issue(None), last).is_some());
        assert!(store.consume(&issue(None), now + TTL).is_none());
        let bound = Some(seconds(now) + 5.0);
        assert!(
            store
                .consume(&issue(bound), now + Duration::seconds(4))
                .is_some()
        );
        assert!(
            store
                .consume(&issue(bound), now + Duration::seconds(6))
                .is_none()
        );
        issue(None);
        store.issue(parent(), None, now + TTL).unwrap();
        assert_eq!(store.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn exactly_one_concurrent_use_wins() {
        let (store, now) = (Tickets::default(), OffsetDateTime::now_utc());
        for _ in 0..50 {
            let ticket = store.issue(parent(), None, now).unwrap().0;
            let barrier = std::sync::Barrier::new(8);
            let wins = std::thread::scope(|scope| {
                let uses: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            store.consume(&ticket, now).is_some()
                        })
                    })
                    .collect();
                uses.into_iter()
                    .map(|handle| handle.join().expect("consumer thread"))
                    .filter(|won| *won)
                    .count()
            });
            assert_eq!(wins, 1);
        }
    }
}
