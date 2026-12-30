//! Go `net/http` connection deadline semantics for the real listener.
//!
//! hyper's HTTP/1 server offers one timer knob, `header_read_timeout`, which
//! starts while the server is still waiting for a request and covers the whole
//! wait. Go's `http.Server` instead sets socket deadlines at these transitions
//! (`net/http/server.go`):
//!
//! - `IdleTimeout` while a keep-alive connection waits for the first byte of
//!   the next request (`Peek(4)` under the idle deadline);
//! - `ReadHeaderTimeout` once those bytes arrive, until the head is parsed;
//! - `ReadTimeout` from the start of a request, covering head and body
//!   (`wholeReqDeadline` replaces the read deadline once the head is parsed);
//! - `WriteTimeout` from the start of a request until the response is written
//!   (`SetWriteDeadline` in `readRequest`, cleared after the reply).
//!
//! Using hyper's timer for ReadHeaderTimeout would cut an idle keep-alive
//! connection at 5 s instead of IdleTimeout (120 s default), so all four
//! deadlines are driven here: a `Clock` per connection holds the phase and the
//! two socket deadlines, the `track` middleware advances the clock at the
//! request boundaries, and the accepted `TcpStream` is wrapped in `Limited` so
//! the deadlines are real socket errors on the hyper IO path rather than
//! checks made by the handler.
//!
//! The phases match Go's `conn.serve` loop:
//!
//! - `Idle` (connection start and after each response): the read deadline is
//!   `idle`; the first byte read moves to `Head` under `read_header`;
//! - `Head`: waiting for the rest of the request head;
//! - `Active` (head parsed, router layer entered): the read deadline is
//!   `read` and the write deadline is `write`, both from the request start;
//! - `Disarmed` (a 101 response): the socket belongs to the upgraded protocol,
//!   which Go serves without these deadlines (a hijacked connection has its
//!   deadlines cleared).
//!
//! Upgraded connections (WebSocket) are therefore not affected: the 101
//! response disarms the clock before hyper hands the IO to the upgrade future,
//! which mirrors Go's hijack.

use axum::{
    body::HttpBody,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::Response,
};
use hyper::rt::{Read, ReadBufCursor, Write};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// The four Go `http.Server` timeouts, all positive whole seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Time allowed to receive a complete request head, from its first byte.
    pub read_header: Duration,
    /// Time allowed to receive the whole request (head + body) from its start.
    pub read: Duration,
    /// Time allowed from the request start until the response is written.
    pub write: Duration,
    /// Time an idle keep-alive connection may wait for the next request.
    pub idle: Duration,
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "HTTP connection deadline exceeded")
}

/// One socket deadline and the wakers of polls blocked on it.
#[derive(Default)]
struct Deadline {
    at: Option<Instant>,
    wakers: Vec<Waker>,
}

impl Deadline {
    fn arm(&mut self, at: Option<Instant>) {
        self.at = at;
        for waker in self.wakers.drain(..) {
            waker.wake();
        }
    }

    fn clear(&mut self) {
        self.arm(None);
    }

    /// True once the deadline has passed, without registering a wakeup. Used
    /// for writes: Go's socket deadline only fails an actual write syscall, so
    /// a blocked handler does not observe WriteTimeout until it replies.
    fn passed(&self) -> bool {
        self.at.is_some_and(|at| Instant::now() >= at)
    }

    /// True once the deadline has passed. While a deadline is pending the
    /// polling task is woken on expiry so the blocked poll re-checks.
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        match self.at {
            Some(at) if Instant::now() >= at => true,
            Some(at) => {
                let remaining = at.saturating_duration_since(Instant::now());
                self.register(cx, remaining);
                false
            }
            None => false,
        }
    }

    fn register(&mut self, cx: &mut Context<'_>, remaining: Duration) {
        let waker = cx.waker();
        if self.wakers.iter().any(|w| w.will_wake(waker)) {
            return;
        }
        self.wakers.push(waker.clone());
        // Wake the blocked poll once at the deadline even if the socket stays
        // unreadable mid-body.
        let waker = waker.clone();
        tokio::spawn(async move {
            tokio::time::sleep(remaining).await;
            waker.wake();
        });
    }
}

/// Where the connection is in Go's `conn.serve` loop.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    /// Between requests: waiting for the first byte of a request under the
    /// idle deadline. A fresh connection starts here too.
    #[default]
    Idle,
    /// The first bytes arrived; the rest of the head is bounded by
    /// ReadHeaderTimeout.
    Head,
    /// A head was parsed: the request runs under ReadTimeout and WriteTimeout.
    Active,
    /// The connection was upgraded (101): no HTTP deadline applies any more.
    Disarmed,
}

#[derive(Default)]
struct Slot {
    read: Deadline,
    write: Deadline,
    phase: Phase,
    /// When the current request's head started (Go's `t0` in `readRequest`).
    started: Option<Instant>,
    /// A socket read hit the read deadline: the request body was cut short.
    read_timed_out: bool,
}

/// Shared deadline state of one HTTP connection. The IO wrapper polls it
/// before every socket operation; the `track` layer and the first byte of each
/// head drive the transitions Go's `conn.serve` uses.
#[derive(Clone)]
pub struct Clock {
    limits: Limits,
    state: Arc<Mutex<Slot>>,
}

impl Clock {
    /// A fresh connection starts in Go's `readRequest` wait: ReadHeaderTimeout
    /// runs from accept, not the idle timeout.
    pub fn new(limits: Limits) -> Self {
        let clock = Self {
            limits,
            state: Arc::new(Mutex::new(Slot::default())),
        };
        let mut state = clock.lock();
        let now = Instant::now();
        state.phase = Phase::Head;
        state.started = Some(now);
        state.read.arm(now.checked_add(limits.read_header));
        drop(state);
        clock
    }

    fn lock(&self) -> MutexGuard<'_, Slot> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Go's `readRequest` once a head is parsed: `wholeReqDeadline`
    /// (request start + ReadTimeout) for reads, and request start +
    /// WriteTimeout for the response.
    ///
    /// A request without a body never reads from the socket again, and Go
    /// clears the read deadline before calling the handler
    /// (`startBackgroundRead`), so the read limit is only armed while a body
    /// still has to arrive.
    fn begin_request(&self, has_body: bool) {
        let mut state = self.lock();
        let start = state.started.unwrap_or_else(Instant::now);
        state.phase = Phase::Active;
        if has_body {
            state.read.arm(start.checked_add(self.limits.read));
        } else {
            state.read.clear();
        }
        state.write.arm(start.checked_add(self.limits.write));
    }

    /// The request body reached its end: Go's `startBackgroundRead` clears the
    /// read deadline so a long-running handler is not cut by ReadTimeout.
    pub fn clear_read(&self) {
        self.lock().read.clear();
    }

    /// The handler returned its response: back to waiting for the next head
    /// under the idle deadline. The write deadline stays armed because hyper
    /// still has to flush the response that was just returned.
    fn end_request(&self) {
        let mut state = self.lock();
        state.phase = Phase::Idle;
        state.started = None;
        state.read.arm(Instant::now().checked_add(self.limits.idle));
    }

    /// A 101 response hands the socket to the upgraded protocol: Go clears the
    /// socket deadlines in `Hijack`, so none of the four limits apply anymore.
    fn disarm(&self) {
        let mut state = self.lock();
        state.phase = Phase::Disarmed;
        state.started = None;
        state.read.clear();
        state.write.clear();
    }

    /// Go's `Peek(4)`: the first byte of the next request ends the idle wait
    /// and starts the ReadHeaderTimeout budget.
    fn head_started(&self) {
        let mut state = self.lock();
        if state.phase == Phase::Idle {
            let now = Instant::now();
            state.phase = Phase::Head;
            state.started = Some(now);
            state.read.arm(now.checked_add(self.limits.read_header));
        }
    }

    /// True when a socket read was refused because the read deadline had
    /// passed. Go then answers with `Connection: close`, because the request
    /// body was closed before its end.
    fn read_timed_out(&self) -> bool {
        self.lock().read_timed_out
    }

    fn check_read(&self, cx: &mut Context<'_>) -> bool {
        let mut state = self.lock();
        if state.read.expired(cx) {
            state.read_timed_out = true;
            true
        } else {
            false
        }
    }

    fn check_write(&self) -> bool {
        self.lock().write.passed()
    }
}

/// The router's outer layer: arms Read/Write for the request once its head was
/// parsed, and returns to the idle deadline when the handler's response is
/// ready, or disarms after a 101 upgrade.
pub async fn track(State(clock): State<Clock>, mut req: Request, next: Next) -> Response {
    let has_body = !req.body().is_end_stream();
    req.extensions_mut().insert(clock.clone());
    clock.begin_request(has_body);
    let mut response = next.run(req).await;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        clock.disarm();
    } else {
        if clock.read_timed_out() {
            // Go closes the connection when the request body could not be read
            // to its end (the body read timed out; chat answers 400).
            response.headers_mut().insert(
                header::CONNECTION,
                header::HeaderValue::from_static("close"),
            );
        }
        clock.end_request();
    }
    response
}

/// A `TcpStream` whose read and write fail with `TimedOut` once the clock's
/// deadline has passed. Used as the IO of a hyper HTTP/1 connection.
pub struct Limited {
    inner: TcpStream,
    clock: Clock,
}

impl Limited {
    pub fn new(inner: TcpStream, clock: Clock) -> Self {
        Self { inner, clock }
    }
}

impl AsyncRead for Limited {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.clock.check_read(cx) {
            return Poll::Ready(Err(timed_out()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.clock.head_started();
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for Limited {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.clock.check_write() {
            return Poll::Ready(Err(timed_out()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.clock.check_write() {
            return Poll::Ready(Err(timed_out()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.clock.check_write() {
            return Poll::Ready(Err(timed_out()));
        }
        Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// hyper's `Read`/`Write` over the same deadline-governed stream.
impl Read for Limited {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        if this.clock.check_read(cx) {
            return Poll::Ready(Err(timed_out()));
        }
        // SAFETY: the cursor's tail is uninitialized memory owned by the
        // caller; the `ReadBuf` contract only exposes bytes the socket wrote.
        let dst = unsafe { buf.as_mut() };
        let mut read_buf = ReadBuf::uninit(dst);
        match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled().len();
                if filled > 0 {
                    this.clock.head_started();
                    // SAFETY: `poll_read` initialized the first `filled` bytes.
                    unsafe { buf.advance(filled) }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Write for Limited {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        AsyncWrite::poll_write(self, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        AsyncWrite::poll_shutdown(self, cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        AsyncWrite::poll_write_vectored(self, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        AsyncWrite::is_write_vectored(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_arm_passed_and_clear() {
        let mut d = Deadline::default();
        assert!(!d.passed());
        d.arm(Some(Instant::now() - Duration::from_millis(1)));
        assert!(d.passed());
        d.clear();
        assert!(!d.passed());
        d.arm(Some(Instant::now() + Duration::from_secs(10)));
        assert!(!d.passed());
    }
}
