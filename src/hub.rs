//! WebSocket fan-out hub. Delivers locally in-process and optionally relays
//! events across replicas via Redis Pub/Sub. Broadcasts never wait for a reader.
use crate::{
    model::{Actor, Conversation, Message, RoomRouting, visible_routing},
    redis_bus::RedisBus,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use time::OffsetDateTime;
use tokio::sync::{
    mpsc::{self, Receiver, Sender},
    watch,
};
use uuid::Uuid;

const MAX_CONNECTIONS_PER_USER: usize = 5;
const SEND_BUFFER: usize = 16;
const PUBLISH_BUFFER: usize = 1024;
const DROP_LOG_INTERVAL: u64 = 100;

/// A subscriber with the rights it held when it connected. They are a ceiling:
/// later grants do not widen them, and access is rechecked for every frame.
#[derive(Clone, Copy)]
pub(crate) struct Viewer {
    pub actor: Actor,
    pub active: bool,
    pub manage: bool,
    pub report: bool,
}

#[derive(Clone)]
pub(crate) struct Event {
    pub room: Uuid,
    pub payload: Arc<str>,
}

#[derive(Serialize)]
#[serde(tag = "type")]
enum Payload<'a> {
    #[serde(rename = "message.created")]
    Message {
        conversation_id: Uuid,
        message: &'a Message,
    },
    #[serde(rename = "conversation.read")]
    Read {
        conversation_id: Uuid,
        user_id: Uuid,
        #[serde(with = "time::serde::rfc3339")]
        read_at: OffsetDateTime,
    },
}

#[derive(Serialize, Deserialize)]
struct BusEnvelope {
    origin: Uuid,
    room: RoomRouting,
    payload: String,
}

#[derive(Default)]
struct State {
    connections: HashMap<u64, (Viewer, Sender<Event>)>,
    next: u64,
    closed: bool,
}

pub(crate) struct Hub {
    state: Mutex<State>,
    sockets: watch::Sender<usize>,
    bus: Option<Arc<RedisBus>>,
    publisher: Option<Sender<String>>,
    dropped_publishes: AtomicU64,
    shutdown: watch::Sender<bool>,
}

/// One registered connection. `events` ends after the queued events when the
/// hub evicts it or closes; dropping it frees the user's slot.
pub(crate) struct Subscription {
    hub: Arc<Hub>,
    id: u64,
    pub events: Receiver<Event>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut state = self.hub.state.lock().expect("hub lock");
        state.connections.remove(&self.id);
    }
}

/// Keeps shutdown waiting while a socket may still owe its close frame.
pub(crate) struct SocketGuard(Arc<Hub>);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.0.sockets.send_modify(|n| *n -= 1);
    }
}

impl Hub {
    pub fn new() -> Arc<Self> {
        let (shutdown, _) = watch::channel(false);
        Arc::new(Self {
            state: Mutex::default(),
            sockets: watch::Sender::new(0),
            bus: None,
            publisher: None,
            dropped_publishes: AtomicU64::new(0),
            shutdown,
        })
    }

    pub fn with_redis(bus: Arc<RedisBus>) -> Arc<Self> {
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (publish_tx, mut publish_rx) = mpsc::channel::<String>(PUBLISH_BUFFER);
        let hub = Arc::new(Self {
            state: Mutex::default(),
            sockets: watch::Sender::new(0),
            bus: Some(bus.clone()),
            publisher: Some(publish_tx),
            dropped_publishes: AtomicU64::new(0),
            shutdown,
        });
        let publish_bus = bus.clone();
        let mut publish_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = publish_shutdown.changed() => break,
                    wire = publish_rx.recv() => {
                        let Some(wire) = wire else { break };
                        let _ = publish_bus.publish(&wire).await;
                    }
                }
            }
        });
        let weak = Arc::downgrade(&hub);
        let local_node = bus.node_id();
        bus.spawn_subscriber(
            move |raw| {
                let Some(hub) = weak.upgrade() else {
                    return;
                };
                let Ok(envelope) = serde_json::from_str::<BusEnvelope>(&raw) else {
                    return;
                };
                if envelope.origin == local_node {
                    return;
                }
                hub.deliver_local(&envelope.room, Arc::from(envelope.payload));
            },
            shutdown_rx,
        );
        hub
    }

    pub fn track(self: &Arc<Self>) -> SocketGuard {
        self.sockets.send_modify(|n| *n += 1);
        SocketGuard(self.clone())
    }

    /// None when the user already holds the maximum number of connections.
    /// After `close` a late subscriber ends at once, like the existing ones.
    pub fn register(self: &Arc<Self>, viewer: Viewer) -> Option<Subscription> {
        let mut state = self.state.lock().expect("hub lock");
        let held = state
            .connections
            .values()
            .filter(|(v, _)| v.actor.user == viewer.actor.user)
            .count();
        if held >= MAX_CONNECTIONS_PER_USER {
            return None;
        }
        let (sender, events) = mpsc::channel(SEND_BUFFER);
        let id = state.next;
        state.next += 1;
        if !state.closed {
            state.connections.insert(id, (viewer, sender));
        }
        Some(Subscription {
            hub: self.clone(),
            id,
            events,
        })
    }

    fn deliver_local(&self, room: &RoomRouting, payload: Arc<str>) {
        let event = Event {
            room: room.id,
            payload,
        };
        // Dropping the sender of a full connection evicts that slow reader.
        self.state
            .lock()
            .expect("hub lock")
            .connections
            .retain(|_, (v, sender)| {
                !v.active
                    || !visible_routing(v.actor, room, v.manage, v.report)
                    || sender.try_send(event.clone()).is_ok()
            });
    }

    fn broadcast(&self, room: &Conversation, payload: &Payload) {
        let Ok(text) = serde_json::to_string(payload) else {
            return;
        };
        let routing = RoomRouting::from(room);
        self.deliver_local(&routing, Arc::from(text.as_str()));
        if let (Some(bus), Some(publisher)) = (&self.bus, &self.publisher) {
            let envelope = BusEnvelope {
                origin: bus.node_id(),
                room: routing,
                payload: text,
            };
            if let Ok(wire) = serde_json::to_string(&envelope)
                && publisher.try_send(wire).is_err()
            {
                let dropped = self.dropped_publishes.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped == 1 || dropped.is_multiple_of(DROP_LOG_INTERVAL) {
                    eprintln!("chat-server: dropped {dropped} Redis pub/sub publish event(s)");
                }
            }
        }
    }

    pub fn message(&self, room: &Conversation, message: &Message) {
        self.broadcast(
            room,
            &Payload::Message {
                conversation_id: room.id,
                message,
            },
        );
    }

    pub fn read(&self, room: &Conversation, user_id: Uuid) {
        self.broadcast(
            room,
            &Payload::Read {
                conversation_id: room.id,
                user_id,
                read_at: OffsetDateTime::now_utc(),
            },
        );
    }

    pub fn close(&self) {
        let _ = self.shutdown.send(true);
        let mut state = self.state.lock().expect("hub lock");
        state.closed = true;
        state.connections.clear();
    }

    pub async fn sockets_closed(&self) {
        // The sender lives in self, so waiting can only end by reaching zero.
        let _ = self.sockets.subscribe().wait_for(|n| *n == 0).await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::tests::{member, parent, room};
    use serde_json::Value;

    pub(crate) fn viewer(actor: Actor) -> Viewer {
        Viewer {
            actor,
            active: true,
            manage: false,
            report: false,
        }
    }

    pub(crate) fn message(room: &Conversation, body: &str) -> Message {
        Message {
            id: Uuid::new_v4(),
            conversation_id: room.id,
            sender_user_id: None,
            sender_kind: "system".into(),
            body: body.into(),
            client_message_id: "key".into(),
            created_at: OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
        }
    }

    #[test]
    fn frames_keep_the_published_key_order() {
        let (hub, actor) = (Hub::new(), parent());
        let mut sub = hub.register(viewer(actor)).unwrap();
        let room = room("notification", &actor);
        let m = message(&room, "hai");
        hub.message(&room, &m);
        let id = room.id;
        assert_eq!(
            &*sub.events.try_recv().unwrap().payload,
            format!(
                r#"{{"type":"message.created","conversation_id":"{id}","message":{{"id":"{}","conversation_id":"{id}","sender_user_id":null,"sender_kind":"system","body":"hai","client_message_id":"key","created_at":"2023-11-14T22:13:20Z"}}}}"#,
                m.id
            )
        );
        hub.read(&room, actor.user);
        let event = sub.events.try_recv().unwrap();
        let prefix = format!(
            r#"{{"type":"conversation.read","conversation_id":"{id}","user_id":"{}","read_at":""#,
            actor.user
        );
        assert!(event.payload.starts_with(&prefix));
        assert!(serde_json::from_str::<Value>(&event.payload).is_ok());
        assert_eq!(event.room, id);
    }

    #[test]
    fn only_connections_that_may_see_the_room_receive_it() {
        let hub = Hub::new();
        let (owner, staff) = (parent(), member());
        let foreign = Actor {
            tenant: Uuid::new_v4(),
            user: Uuid::new_v4(),
            ..staff
        };
        let manage = |actor| Viewer {
            manage: true,
            ..viewer(actor)
        };
        let report = Viewer {
            report: true,
            ..viewer(staff)
        };
        let inactive = Viewer {
            active: false,
            ..manage(staff)
        };
        let mut subs: Vec<_> = [
            viewer(owner),
            viewer(parent()),
            manage(staff),
            report,
            viewer(staff),
            inactive,
            manage(foreign),
        ]
        .into_iter()
        .map(|v| hub.register(v).unwrap())
        .collect();
        // Rows: kind -> which of the subscriptions above receive the event.
        for (kind, expected) in [
            (
                "schedule_request",
                [true, false, true, false, false, false, false],
            ),
            ("report", [true, false, false, true, false, false, false]),
            (
                "notification",
                [true, false, false, false, false, false, false],
            ),
            ("staff", [false, false, true, false, false, false, false]),
            ("unknown", [false; 7]),
        ] {
            let mut room = room(kind, &owner);
            room.tenant_id = staff.tenant;
            hub.message(&room, &message(&room, "x"));
            let got: Vec<_> = subs
                .iter_mut()
                .map(|s| s.events.try_recv().is_ok())
                .collect();
            assert_eq!(got, expected, "{kind}");
        }
    }

    #[tokio::test]
    async fn a_full_buffer_evicts_only_the_slow_reader() {
        let hub = Hub::new();
        let actor = parent();
        let mut slow = hub.register(viewer(actor)).unwrap();
        let mut fast = hub.register(viewer(actor)).unwrap();
        let room = room("report", &actor);
        for _ in 0..=SEND_BUFFER {
            hub.read(&room, actor.user);
            fast.events.try_recv().unwrap();
        }
        for _ in 0..SEND_BUFFER {
            assert!(slow.events.recv().await.is_some());
        }
        assert!(slow.events.recv().await.is_none());
        hub.read(&room, actor.user);
        assert!(fast.events.recv().await.is_some());
    }

    #[tokio::test]
    async fn slots_are_limited_per_user_and_reusable() {
        let (hub, actor) = (Hub::new(), parent());
        let mut held: Vec<_> = (0..MAX_CONNECTIONS_PER_USER)
            .map(|_| hub.register(viewer(actor)).unwrap())
            .collect();
        assert!(hub.register(viewer(actor)).is_none());
        assert!(hub.register(viewer(parent())).is_some());
        held.pop();
        held.push(hub.register(viewer(actor)).unwrap());
        assert!(hub.register(viewer(actor)).is_none());
        let guard = hub.track();
        hub.close();
        for sub in &mut held {
            assert!(sub.events.recv().await.is_none());
        }
        drop(held);
        let mut late = hub.register(viewer(actor)).unwrap();
        assert!(late.events.recv().await.is_none());
        let wait = std::time::Duration::from_millis(20);
        assert!(
            tokio::time::timeout(wait, hub.sockets_closed())
                .await
                .is_err()
        );
        drop(guard);
        hub.sockets_closed().await;
    }
}
