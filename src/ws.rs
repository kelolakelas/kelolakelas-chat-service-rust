//! Server side of RFC 6455 as the Go service uses it: events go out, and
//! client frames are only checked and discarded. Limits, close codes and the
//! handling of malformed frames follow the pinned gorilla/websocket version.
use crate::{
    Service,
    hub::{Event, Subscription},
    model::Actor,
    ticket::seconds,
};
use axum::{
    body::Body,
    extract::Request,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{
    Engine, alphabet,
    engine::{GeneralPurpose, GeneralPurposeConfig, general_purpose::STANDARD},
};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::{collections::HashMap, time::Duration};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, WriteHalf},
    sync::{Mutex, mpsc::Receiver},
    time::{Instant, MissedTickBehavior, interval_at, sleep, timeout, timeout_at},
};
use uuid::Uuid;

const PING_INTERVAL: Duration = Duration::from_secs(30);
const PONG_WAIT: Duration = Duration::from_secs(60);
const ACCESS_RECHECK_TTL: Duration = Duration::from_secs(5);
const LIFETIME: Duration = Duration::from_secs(30 * 60);
const WRITE_WAIT: Duration = Duration::from_secs(10);
const CLOSE_WAIT: Duration = Duration::from_secs(5);
const REPLY_WAIT: Duration = Duration::from_secs(1);
const FRAME_LIMIT: usize = 4096;
const CONTROL_LIMIT: usize = 125;

const CONTINUATION: u8 = 0;
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

const NORMAL: u16 = 1000;
const PROTOCOL_ERROR: u16 = 1002;
const POLICY: u16 = 1008;
const TOO_BIG: u16 = 1009;

fn refuse(status: StatusCode) -> Response {
    let text = format!("{}\n", status.canonical_reason().unwrap_or_default());
    let mut response = (
        status,
        [
            (header::SEC_WEBSOCKET_VERSION, "13"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        text,
    )
        .into_response();
    if status == StatusCode::UPGRADE_REQUIRED {
        response.headers_mut().insert(
            header::UPGRADE,
            header::HeaderValue::from_static("websocket"),
        );
    }
    response
}

fn has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case(token))
}

/// The Sec-WebSocket-Accept value, or the status that refuses the handshake.
fn accept(headers: &HeaderMap) -> Result<String, StatusCode> {
    if !has_token(headers, header::CONNECTION, "upgrade") {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !has_token(headers, header::UPGRADE, "websocket") {
        return Err(StatusCode::UPGRADE_REQUIRED);
    }
    if !has_token(headers, header::SEC_WEBSOCKET_VERSION, "13") {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Go's decoder tolerates non-zero trailing bits in the last symbol.
    let lenient = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    let key = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .map(|v| v.as_bytes())
        .filter(|v| lenient.decode(v).is_ok_and(|raw| raw.len() == 16))
        .ok_or(StatusCode::BAD_REQUEST)?;
    let mut hash = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    hash.update(key);
    hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    Ok(STANDARD.encode(hash.finish()))
}

/// Upgrade a request whose ticket has already been consumed. Any Origin is
/// accepted: the ticket authenticates the socket, and no cookie does.
pub(crate) fn upgrade(
    service: Service,
    actor: Actor,
    token_exp: Option<f64>,
    mut request: Request,
) -> Response {
    let accept = match accept(request.headers()) {
        Ok(accept) => accept,
        Err(status) => return refuse(status),
    };
    let Some(pending) = request.extensions_mut().remove::<OnUpgrade>() else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let guard = service.hub().track();
    tokio::spawn(async move {
        let _guard = guard;
        if let Ok(io) = pending.await {
            serve(TokioIo::new(io), service, actor, token_exp).await;
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept)
        .body(Body::empty())
        .expect("valid handshake response")
}

async fn serve<I>(io: I, service: Service, actor: Actor, token_exp: Option<f64>)
where
    I: AsyncRead + AsyncWrite,
{
    let viewer = service.rights(actor).await;
    let Some(subscription) = service.hub().register(viewer) else {
        let (_read, write) = tokio::io::split(io);
        let sink = Sink::new(write);
        close(&sink, POLICY, "connection limit").await;
        return finish(sink).await;
    };
    let lifetime = token_exp.map_or(LIFETIME, |exp| {
        let left = exp - seconds(OffsetDateTime::now_utc());
        Duration::from_secs_f64(left.clamp(0.0, LIFETIME.as_secs_f64()))
    });
    let service = &service;
    pump(io, subscription, lifetime, |room| async move {
        service.get(actor, room).await.is_ok()
    })
    .await;
}

/// The write half. An interrupted write or a close frame ends its use, so no
/// frame can follow a partial one or a close.
struct Sink<W> {
    io: W,
    usable: bool,
}

impl<W: AsyncWrite + Unpin> Sink<W> {
    fn new(io: W) -> Mutex<Self> {
        Mutex::new(Self { io, usable: true })
    }
}

#[derive(PartialEq)]
enum Sent {
    Done,
    /// Another frame was still being written at the deadline.
    Busy,
    Failed,
}

fn encode(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x80 | opcode);
    if payload.len() <= CONTROL_LIMIT {
        frame.push(payload.len() as u8);
    } else if let Ok(length) = u16::try_from(payload.len()) {
        frame.push(126);
        frame.extend(length.to_be_bytes());
    } else {
        frame.push(127);
        frame.extend((payload.len() as u64).to_be_bytes());
    }
    frame.extend(payload);
    frame
}

async fn send<W>(sink: &Mutex<Sink<W>>, opcode: u8, payload: &[u8], limit: Duration) -> Sent
where
    W: AsyncWrite + Unpin,
{
    let deadline = Instant::now() + limit;
    let Ok(mut sink) = timeout_at(deadline, sink.lock()).await else {
        return Sent::Busy;
    };
    if !sink.usable {
        return Sent::Failed;
    }
    sink.usable = false;
    let frame = encode(opcode, payload);
    if !matches!(
        timeout_at(deadline, sink.io.write_all(&frame)).await,
        Ok(Ok(()))
    ) {
        return Sent::Failed;
    }
    sink.usable = opcode != CLOSE;
    Sent::Done
}

fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = code.to_be_bytes().to_vec();
    payload.extend(reason.bytes().take(CONTROL_LIMIT - 2));
    payload
}

async fn close<W: AsyncWrite + Unpin>(sink: &Mutex<Sink<W>>, code: u16, reason: &str) {
    send(sink, CLOSE, &close_payload(code, reason), CLOSE_WAIT).await;
}

async fn finish<I: AsyncWrite>(sink: Mutex<Sink<WriteHalf<I>>>) {
    let _ = timeout(REPLY_WAIT, sink.into_inner().io.shutdown()).await;
}

/// Relay events until the client leaves, the lifetime ends, access is revoked
/// or the hub ends the subscription. Reading continues while a write is
/// blocked, so a dead client is noticed and its pings are answered.
async fn pump<I, F>(
    io: I,
    mut subscription: Subscription,
    lifetime: Duration,
    allowed: impl Fn(Uuid) -> F,
) where
    I: AsyncRead + AsyncWrite,
    F: Future<Output = bool>,
{
    let (read, write) = tokio::io::split(io);
    let sink = Sink::new(write);
    tokio::select! {
        reply = receive(BufReader::new(read), &sink) => {
            if let Some(payload) = reply {
                send(&sink, CLOSE, &payload, REPLY_WAIT).await;
            }
        }
        () = relay(&mut subscription.events, &sink, lifetime, allowed) => {}
    }
    // Free the slot first: a client that sees the end may reconnect at once.
    drop(subscription);
    finish(sink).await;
}

async fn relay<W, F>(
    events: &mut Receiver<Event>,
    sink: &Mutex<Sink<W>>,
    lifetime: Duration,
    allowed: impl Fn(Uuid) -> F,
) where
    W: AsyncWrite + Unpin,
    F: Future<Output = bool>,
{
    let mut ping = interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
    ping.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let end = sleep(lifetime);
    let mut verified: HashMap<Uuid, Instant> = HashMap::new();
    tokio::pin!(end);
    loop {
        let sent = tokio::select! {
            event = events.recv() => {
                let Some(event) = event else {
                    return close(sink, NORMAL, "shutdown").await;
                };
                // Cache positive room checks briefly so bursts do not serialize
                // DB/gRPC rechecks per frame. Negative checks close immediately.
                let now = Instant::now();
                let fresh = verified
                    .get(&event.room)
                    .is_some_and(|at| now.duration_since(*at) < ACCESS_RECHECK_TTL);
                if !fresh {
                    if !allowed(event.room).await {
                        return close(sink, POLICY, "access requires revalidation").await;
                    }
                    verified.insert(event.room, Instant::now());
                }
                send(sink, TEXT, event.payload.as_bytes(), WRITE_WAIT).await
            }
            _ = ping.tick() => send(sink, PING, &[], WRITE_WAIT).await,
            () = &mut end => return close(sink, NORMAL, "lifetime").await,
        };
        if sent != Sent::Done {
            return;
        }
    }
}

async fn exact<const N: usize, R: AsyncRead + Unpin>(
    read: &mut R,
    deadline: Instant,
) -> Option<[u8; N]> {
    let mut raw = [0; N];
    fill(read, &mut raw, deadline).await?;
    Some(raw)
}

async fn fill<R: AsyncRead + Unpin>(read: &mut R, raw: &mut [u8], deadline: Instant) -> Option<()> {
    timeout_at(deadline, read.read_exact(raw))
        .await
        .ok()?
        .ok()
        .map(|_| ())
}

/// Read and discard client frames. Returns the close payload to send, or None
/// when the connection ends without one (read error or missed pong).
async fn receive<R, W>(mut read: R, sink: &Mutex<Sink<W>>) -> Option<Vec<u8>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut deadline = Instant::now() + PONG_WAIT;
    let mut complete = true;
    let mut length = 0;
    loop {
        let [first, second] = exact(&mut read, deadline).await?;
        let (fin, opcode) = (first & 0x80 != 0, first & 0x0f);
        let mut size = u64::from(second & 0x7f);
        let mut errors = Vec::new();
        for (bit, name) in [(0x40, "RSV1 set"), (0x20, "RSV2 set"), (0x10, "RSV3 set")] {
            if first & bit != 0 {
                errors.push(name.to_owned());
            }
        }
        match opcode {
            CLOSE | PING | PONG => {
                if size > CONTROL_LIMIT as u64 {
                    errors.push("len > 125 for control".into());
                }
                if !fin {
                    errors.push("FIN not set on control".into());
                }
            }
            TEXT | BINARY => {
                if !complete {
                    errors.push("data before FIN".into());
                }
                complete = fin;
            }
            CONTINUATION => {
                if complete {
                    errors.push("continuation after FIN".into());
                }
                complete = fin;
            }
            _ => errors.push(format!("bad opcode {opcode}")),
        }
        if second & 0x80 == 0 {
            errors.push("bad MASK".into());
        }
        if !errors.is_empty() {
            return Some(close_payload(PROTOCOL_ERROR, &errors.join(", ")));
        }
        if size == 126 {
            size = u16::from_be_bytes(exact(&mut read, deadline).await?).into();
        } else if size == 127 {
            size = u64::from_be_bytes(exact(&mut read, deadline).await?);
        }
        let mask: [u8; 4] = exact(&mut read, deadline).await?;

        if matches!(opcode, TEXT | BINARY | CONTINUATION) {
            // Go never reads the message, so gorilla restarts its count after
            // the first frame of each message instead of after the last one.
            length = size.saturating_add(length);
            if length > i64::MAX as u64 {
                return None;
            }
            if length > FRAME_LIMIT as u64 {
                return Some(close_payload(TOO_BIG, ""));
            }
            if opcode != CONTINUATION {
                length = 0;
            }
            fill(&mut read, &mut [0; FRAME_LIMIT][..size as usize], deadline).await?;
            continue;
        }

        let mut payload = vec![0; size as usize];
        fill(&mut read, &mut payload, deadline).await?;
        for (byte, key) in payload.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= key;
        }
        match opcode {
            PONG => deadline = Instant::now() + PONG_WAIT,
            PING => {
                if send(sink, PONG, &payload, REPLY_WAIT).await == Sent::Failed {
                    return None;
                }
            }
            _ => return Some(close_reply(&payload)),
        }
    }
}

fn close_reply(payload: &[u8]) -> Vec<u8> {
    let [high, low, reason @ ..] = payload else {
        return Vec::new();
    };
    let code = u16::from_be_bytes([*high, *low]);
    if !matches!(code, 1000..=1003 | 1007..=1013 | 3000..=4999) {
        close_payload(PROTOCOL_ERROR, &format!("bad close code {code}"))
    } else if std::str::from_utf8(reason).is_err() {
        close_payload(PROTOCOL_ERROR, "invalid utf8 payload in close frame")
    } else {
        close_payload(code, "")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        hub::{
            Hub,
            tests::{message, viewer},
        },
        model::{
            Conversation,
            tests::{parent, room},
        },
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::{io::DuplexStream, task::JoinHandle};

    /// A client frame, always masked. `size` overrides the declared length.
    pub(crate) fn client(first: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = encode(0, payload);
        frame[0] = first;
        frame[1] |= 0x80;
        let at = frame.len() - payload.len();
        frame.splice(at..at, [1, 2, 3, 4]);
        for (byte, key) in frame[at + 4..].iter_mut().zip([1, 2, 3, 4].iter().cycle()) {
            *byte ^= key;
        }
        frame
    }

    /// The next server frame, or None at a bare end of stream.
    pub(crate) async fn server<R: AsyncRead + Unpin>(io: &mut R) -> Option<(u8, Vec<u8>)> {
        let mut head = [0; 2];
        io.read_exact(&mut head).await.ok()?;
        assert_eq!((head[0] & 0xf0, head[1] & 0x80), (0x80, 0));
        let size = match head[1] {
            126 => io.read_u16().await.unwrap().into(),
            127 => io.read_u64().await.unwrap() as usize,
            n => n.into(),
        };
        let mut payload = vec![0; size];
        io.read_exact(&mut payload).await.ok()?;
        Some((head[0] & 0x0f, payload))
    }

    fn closed(code: u16, reason: &str) -> Option<(u8, Vec<u8>)> {
        Some((CLOSE, close_payload(code, reason)))
    }

    struct Fixture {
        hub: Arc<Hub>,
        room: Conversation,
        allowed: Arc<AtomicBool>,
        client: DuplexStream,
        pump: JoinHandle<()>,
    }

    fn start(buffer: usize, lifetime: Duration) -> Fixture {
        let (hub, actor) = (Hub::new(), parent());
        let subscription = hub.register(viewer(actor)).unwrap();
        let allowed = Arc::new(AtomicBool::new(true));
        let check = allowed.clone();
        let (client, io) = tokio::io::duplex(buffer);
        let pump = tokio::spawn(async move {
            pump(io, subscription, lifetime, |_| {
                std::future::ready(check.load(Ordering::SeqCst))
            })
            .await;
        });
        Fixture {
            hub,
            room: room("report", &actor),
            allowed,
            client,
            pump,
        }
    }

    impl Fixture {
        fn publish(&self, body: &str) {
            self.hub.message(&self.room, &message(&self.room, body));
        }
        async fn text(&mut self) -> String {
            let (opcode, payload) = server(&mut self.client).await.unwrap();
            assert_eq!(opcode, TEXT);
            String::from_utf8(payload).unwrap()
        }
        async fn ends_with(mut self, frame: Option<(u8, Vec<u8>)>) {
            if frame.is_some() {
                assert_eq!(server(&mut self.client).await, frame);
            }
            assert_eq!(server(&mut self.client).await, None);
            self.pump.await.unwrap();
        }
    }

    #[test]
    fn handshake_requires_each_header() {
        let headers = |skip: &str, key: &str| {
            let mut map = HeaderMap::new();
            for (name, value) in [
                ("connection", "keep-alive, Upgrade"),
                ("upgrade", "WebSocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", key),
            ] {
                if name != skip {
                    map.insert(name, value.parse().unwrap());
                }
            }
            accept(&map)
        };
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        // The example from RFC 6455 section 1.3.
        assert_eq!(
            headers("", key).as_deref(),
            Ok("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );
        assert_eq!(headers("upgrade", key), Err(StatusCode::UPGRADE_REQUIRED));
        for (skip, key) in [
            ("connection", key),
            ("sec-websocket-version", key),
            ("sec-websocket-key", key),
            ("", "c2hvcnQ="),
            ("", "not base64"),
        ] {
            assert_eq!(headers(skip, key), Err(StatusCode::BAD_REQUEST));
        }
    }

    #[test]
    fn frame_lengths_use_the_shortest_form() {
        for (size, head) in [
            (125, vec![0x81, 125]),
            (126, vec![0x81, 126, 0, 126]),
            (65535, vec![0x81, 126, 255, 255]),
            (65536, vec![0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0]),
        ] {
            let frame = encode(TEXT, &vec![b'x'; size]);
            assert!(frame.starts_with(&head));
            assert_eq!(frame.len(), head.len() + size);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn access_revoked_after_cache_ttl_stops_queued_frame() {
        let mut f = start(1 << 16, LIFETIME);
        f.publish("before");
        assert!(f.text().await.contains("before"));
        // Within ACCESS_RECHECK_TTL, cached positive verification skips recheck.
        f.allowed.store(false, Ordering::SeqCst);
        f.publish("within-ttl");
        assert!(f.text().await.contains("within-ttl"));
        // Once the TTL elapses, the next frame triggers revalidation and closes.
        tokio::time::advance(ACCESS_RECHECK_TTL).await;
        f.publish("after-ttl");
        f.ends_with(closed(POLICY, "access requires revalidation"))
            .await;
    }

    #[tokio::test]
    async fn access_revoked_before_first_frame_stops_it() {
        let f = start(1 << 16, LIFETIME);
        f.allowed.store(false, Ordering::SeqCst);
        f.publish("blocked");
        f.ends_with(closed(POLICY, "access requires revalidation"))
            .await;
    }

    #[tokio::test]
    async fn hub_close_delivers_queued_events_first() {
        let mut f = start(1 << 16, LIFETIME);
        f.publish("last");
        f.hub.close();
        assert!(f.text().await.contains("last"));
        f.ends_with(closed(NORMAL, "shutdown")).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_that_resumes_gets_its_queue_then_shutdown() {
        let mut f = start(64, LIFETIME);
        let body = "x".repeat(500);
        f.publish(&body);
        sleep(Duration::from_millis(1)).await; // the first frame is now blocked
        for _ in 0..17 {
            f.publish(&body);
        }
        sleep(Duration::from_secs(9)).await;
        for _ in 0..17 {
            f.text().await;
        }
        f.ends_with(closed(NORMAL, "shutdown")).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_blocked_write_ends_without_a_close_frame() {
        let mut f = start(64, LIFETIME);
        f.publish(&"x".repeat(500));
        sleep(WRITE_WAIT + Duration::from_secs(1)).await;
        f.pump.await.unwrap();
        let mut rest = Vec::new();
        f.client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest.len(), 64);
    }

    #[tokio::test(start_paused = true)]
    async fn silence_ends_at_the_pong_wait_and_client_text_does_not_extend_it() {
        let started = Instant::now();
        let mut f = start(1 << 16, LIFETIME);
        assert_eq!(server(&mut f.client).await, Some((PING, vec![])));
        assert_eq!(started.elapsed().as_secs(), 30);
        f.client.write_all(&client(0x81, b"hello")).await.unwrap();
        // The second ping and the read deadline fall on the same instant.
        while let Some((opcode, _)) = server(&mut f.client).await {
            assert_eq!(opcode, PING);
        }
        f.pump.await.unwrap();
        assert_eq!(started.elapsed().as_secs(), 60);
    }

    #[tokio::test(start_paused = true)]
    async fn pongs_keep_the_connection_until_its_lifetime() {
        let started = Instant::now();
        let mut f = start(1 << 16, Duration::from_secs(200));
        for _ in 0..6 {
            assert_eq!(server(&mut f.client).await, Some((PING, vec![])));
            f.client.write_all(&client(0x8a, b"")).await.unwrap();
        }
        assert_eq!(server(&mut f.client).await, closed(NORMAL, "lifetime"));
        assert_eq!(started.elapsed().as_secs(), 200);
        f.ends_with(None).await;
    }

    #[tokio::test]
    async fn frame_limit_applies_per_frame() {
        let mut f = start(1 << 17, LIFETIME);
        let full = vec![b'x'; FRAME_LIMIT];
        for frame in [
            client(0x81, &full),
            client(0x82, &full),
            client(0x01, &full), // first fragment, then its last one
            client(0x80, b"tail"),
            client(0x89, b"ping"),
        ] {
            f.client.write_all(&frame).await.unwrap();
        }
        assert_eq!(
            server(&mut f.client).await,
            Some((PONG, b"ping".to_vec())),
            "every frame up to the limit is accepted"
        );
        // Only the header is sent: the refusal must not wait for the payload.
        let oversize = client(0x81, &vec![b'x'; FRAME_LIMIT + 1]);
        f.client.write_all(&oversize[..8]).await.unwrap();
        f.ends_with(closed(TOO_BIG, "")).await;
    }

    #[tokio::test]
    async fn an_oversize_continuation_is_refused() {
        let mut f = start(1 << 16, LIFETIME);
        f.client.write_all(&client(0x01, b"a")).await.unwrap();
        let tail = client(0x80, &vec![b'x'; FRAME_LIMIT + 1]);
        f.client.write_all(&tail).await.unwrap();
        f.ends_with(closed(TOO_BIG, "")).await;
    }

    #[tokio::test]
    async fn malformed_frames_and_close_codes_are_answered() {
        let mut unmasked = client(0x81, b"");
        unmasked[1] = 0;
        let mut huge = vec![0x81, 0xff];
        huge.extend(u64::MAX.to_be_bytes());
        huge.extend([0; 4]);
        for (frame, expected) in [
            (unmasked, closed(PROTOCOL_ERROR, "bad MASK")),
            (client(0xc1, b""), closed(PROTOCOL_ERROR, "RSV1 set")),
            (client(0x83, b""), closed(PROTOCOL_ERROR, "bad opcode 3")),
            (
                client(0x80, b""),
                closed(PROTOCOL_ERROR, "continuation after FIN"),
            ),
            (
                client(0x09, &[0; 126]),
                closed(
                    PROTOCOL_ERROR,
                    "len > 125 for control, FIN not set on control",
                ),
            ),
            (huge, None),
            (client(0x88, b""), Some((CLOSE, vec![]))),
            (
                client(0x88, &close_payload(1000, "bye")),
                closed(NORMAL, ""),
            ),
            (
                client(0x88, &close_payload(1005, "")),
                closed(PROTOCOL_ERROR, "bad close code 1005"),
            ),
            (
                client(0x88, &[3, 232, 0xff]),
                closed(PROTOCOL_ERROR, "invalid utf8 payload in close frame"),
            ),
        ] {
            let mut f = start(1 << 16, LIFETIME);
            f.client.write_all(&frame).await.unwrap();
            f.ends_with(expected).await;
        }
    }
}
