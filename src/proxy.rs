// Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of Rook.
//
// Rook is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Rook is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with Rook.  If not, see <https://www.gnu.org/licenses/>.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{
        CONNECTION, CONTENT_LENGTH, COOKIE, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
        SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
    },
};
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use hyper_util::{
    client::legacy::{Client, Error as ClientError, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use ipnet::IpNet;
use sha1::{Digest, Sha1};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{Notify, broadcast, mpsc},
    task::JoinHandle,
    time::timeout,
};
use tracing::{debug, info, warn};

use crate::{
    acme::ChallengeStore,
    body::{
        BoxError, IdleBody,
        activity::{ActivityGuard, ConnectionActivity, UploadTracker, UpstreamWaitGuard},
    },
    config::{Config, RouteConfig},
    limit::{
        ClientUpstreamLimiter, ClientUpstreamPermit, ConnectionLimiter, ConnectionPermit,
        RateLimiter, UpstreamLimiter, UpstreamPermit,
    },
    path::{normalize_path, route_matches, upstream_uri},
};

type RequestBody = Pin<Box<dyn Body<Data = Bytes, Error = BoxError> + Send + 'static>>;
pub type ResponseBody = BoxBody<Bytes, BoxError>;
type ProxyClient = Client<GuardedConnector, RequestBody>;
type ProxyResult = Result<Response<ResponseBody>, ProxyError>;

/// One request-body frame on its way from the pump task to hyper's
/// upstream send.
type BodyFrame = Result<Frame<Bytes>, BoxError>;

/// Bodies at or under this size are buffered before they go upstream,
/// so they keep their original Content-Length (ruling, 2026-12-06);
/// anything larger or unhinted is pumped with chunked framing.
const BUFFERED_BODY_LIMIT: u64 = 64 * 1024;

/// Maps a downstream body read failure to the proxy's error family,
/// the same classification the pump records: a tripped size cap is
/// the client's 413, an idle stall its timeout, anything else a
/// client-side failure.
fn classify_body_error(error: &BoxError) -> ProxyError {
    if error.is::<http_body_util::LengthLimitError>() {
        ProxyError::BodyTooLarge
    } else if error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
    {
        ProxyError::Timeout
    } else {
        ProxyError::BadGateway
    }
}

/// How long an HTTP/1.x client gets to finish its upload after the
/// upstream answered early, before the response goes out anyway and the
/// connection closes. Generous for a loopback or LAN upload, small
/// enough that a rejected long-distance upload is barely delayed.
const EARLY_RESPONSE_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Why the downstream request body ended, as seen by the pump. Recorded
/// so an upstream that died first cannot rewrite the cause: a body that
/// tripped the size cap is the client's 413 however the upstream
/// connection behaved afterwards.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PumpedBodyEnd {
    /// `Limited` tripped the per-site size cap.
    LengthLimit,
    /// The body idle timeout fired inside the wrapper.
    IdleTimeout,
    /// Any other body error (client vanished, h2 stream reset, …).
    Failed,
}

/// The pump's terminal record, shared with the request path.
#[derive(Default)]
struct BodyPumpState {
    end: Mutex<Option<PumpedBodyEnd>>,
}

impl BodyPumpState {
    fn record(&self, error: &BoxError) -> PumpedBodyEnd {
        let end = if error.is::<http_body_util::LengthLimitError>() {
            PumpedBodyEnd::LengthLimit
        } else if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
        {
            PumpedBodyEnd::IdleTimeout
        } else {
            PumpedBodyEnd::Failed
        };
        *self.end.lock().expect("body pump state poisoned") = Some(end);
        end
    }

    fn end(&self) -> Option<PumpedBodyEnd> {
        *self.end.lock().expect("body pump state poisoned")
    }
}

/// The upstream-facing half of the pump: yields the frames the pump
/// forwards. The size hint is deliberately NOT preserved (2026-12-06,
/// staging): an exact hint would make hyper frame the request with
/// Content-Length, and an early answer then leaves hyper with an
/// incomplete known-length request it cannot end legally — its h1
/// client aborted the body write (BodyWriteAborted) and errored the
/// response body channel even though the answer's bytes were already
/// in its read buffer. With no hint and no Content-Length header the
/// request goes out chunked, and when the answer arrives the pump
/// closes the frame channel: a legal early terminator that completes
/// the request in hyper's eyes, so the response body decodes to the
/// end.
struct PumpedBody {
    frames: mpsc::Receiver<BodyFrame>,
}

impl Body for PumpedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        // The pump closes the channel when the upstream answers:
        // poll_recv then yields None, ending the chunked stream with
        // a legal early terminator. The client uploads until the
        // answer, which is the point of an early answer.
        self.frames.poll_recv(context)
    }

    /// Never self-reports ended and never reports an exact length:
    /// ending is done by `poll_frame` returning None once the pump
    /// closes the channel.
    fn is_end_stream(&self) -> bool {
        false
    }
}

/// Shared control for the pump: fired the moment the upstream
/// exchange resolves, so the pump closes the frame channel and the
/// upstream request ends with a legal early terminator.
#[derive(Default)]
struct PumpControl {
    notify: Notify,
}

impl PumpControl {
    fn answer(&self) {
        // notify_one stores a permit, so the pump sees the answer
        // even if it has not polled yet.
        self.notify.notify_one();
    }
}

/// Pumps the downstream request body toward the upstream, keeping the
/// two sides' fates apart (found behind a CDN, 2026-12-06): when the
/// upstream answers early and closes without draining the body, hyper's
/// connection task tears its body channel down, and that error used to
/// propagate into the downstream stream — h2 clients got RST_STREAM
/// INTERNAL_ERROR instead of a status, h1 clients a TCP reset. With the
/// pump, Rook owns the downstream body: an upstream that stops reading
/// just flips the pump into draining (the h2 flow-control window keeps
/// moving, the client finishes its upload), the service returns the
/// upstream's response or a clean 502, and the downstream stream ends
/// after the status, not instead of it.
async fn pump_request_body(
    mut body: RequestBody,
    frames: mpsc::Sender<BodyFrame>,
    state: Arc<BodyPumpState>,
    control: Arc<PumpControl>,
) {
    let mut frames = Some(frames);
    loop {
        tokio::select! {
            frame = body.frame() => {
                match frame {
                    Some(Ok(frame)) => {
                        if let Some(sender) = &frames
                            && sender.send(Ok(frame)).await.is_err()
                        {
                            // The upstream is done with the body — an
                            // early response, or the connection died.
                            // Keep reading so the client can finish
                            // (or trip its own cap), but forward
                            // nothing more.
                            frames = None;
                        }
                        // No sender: drain only, so the client can
                        // finish its upload.
                    }
                    Some(Err(error)) => {
                        let end = state.record(&error);
                        if let Some(sender) = frames.take() {
                            // Hyper still listens: hand the error over
                            // so the exchange fails with its real
                            // cause.
                            let _ = sender.send(Err(error)).await;
                        }
                        debug!(?end, "request body ended with an error");
                        return;
                    }
                    None => return,
                }
            }
            _ = control.notify.notified() => {
                // The upstream answered (the only sender of this
                // notification): close the frame channel so hyper
                // ends the chunked request with a legal early
                // terminator. Keep draining the client's body under
                // the size cap and idle timeout.
                if frames.take().is_some() {
                    // Debug, not info: this fires on every early
                    // answer, which is routine under abuse-shaped
                    // traffic. The wrapper's swallowed-write line
                    // stays at info as the noteworthy signal.
                    debug!("upstream answered before the request body finished; ending the upstream body and draining the rest");
                }
            }
        }
    }
}

/// Aborts the pump task when the request path drops it: no handle
/// left dangling once the exchange is settled.
struct PumpGuard(Option<JoinHandle<()>>);

impl PumpGuard {
    fn abort(mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

impl Drop for PumpGuard {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

/// An HTTP connector that refuses to dial the metrics listener.
///
/// Thomas's guard: loopback isn't private on a reverse proxy — a route
/// whose upstream resolves to the metrics listener's address would
/// publish `/metrics` through the proxy even though the listener only
/// binds loopback. IP-literal upstreams are rejected at config load
/// (`config::reject_metrics_upstream`); this is the connect-time half
/// for names that resolve to the listener later, and for the WebSocket
/// dial path, which checks the same `blocked` address after
/// `TcpStream::connect`. `None` disables the check (metrics off).
#[derive(Clone)]
pub struct GuardedConnector {
    inner: HttpConnector,
    blocked: Option<SocketAddr>,
    metrics: crate::metrics::Metrics,
    /// The live config view — the SAME pointer the request path reads
    /// (#14/#17): upstream TLS policy and routing change as one.
    view: Arc<arc_swap::ArcSwap<ConfigView>>,
}

impl GuardedConnector {
    /// Is this resolved address the metrics listener?
    fn is_blocked(blocked: Option<SocketAddr>, peer: SocketAddr) -> bool {
        blocked.is_some_and(|blocked| {
            blocked.port() == peer.port() && blocked.ip() == peer.ip().to_canonical()
        })
    }

    fn refused() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "upstream resolved to the metrics listener; refusing to proxy to it",
        )
    }
}

/// IO wrapper for upstream connections, so an early answer survives
/// its own reset (staging, 2026-12-06): an upstream that answers a
/// request whose body is still streaming and closes without draining
/// it sends a RST that poisons hyper's client connection — the next
/// write fails and hyper discards the response it has not read yet
/// (the head resolved, the chunked body was lost). The read side
/// watches the response stream; once a final (non-1xx) status line is
/// seen, a failed write is reported as success into the void — the
/// socket is dead, the request no longer matters, and hyper's
/// connection task lives long enough to read the response to
/// completion (the same semantics as Go's transport closing the
/// request body when the response arrives). Successful writes pass
/// through untouched; read errors pass through, so a reset landing
/// mid-response-body still ends the downstream response as an error;
/// and interim 1xx heads never arm the wrapper, so a 100-continue
/// exchange keeps writing.
///
/// This wrapper deliberately does not implement vectored writes:
/// hyper's flattening puts each exchange's head at the start of one
/// write buffer, which the re-arm heuristic relies on. Adding
/// `poll_write_vectored` would break that coupling.
///
/// Arming is per request: when a pooled connection starts writing a
/// new request head, the wrapper re-arms for that exchange, so a
/// write failure on a later pooled request is never swallowed. Head
/// detection is a heuristic on the write buffer's own start, checked
/// on any write; both failure directions were considered and each
/// fails safe (review, 2026-12-06): a false reset — an upload chunk
/// that opens with a full request line — only loses this protection
/// for that exchange, and a missed reset lets swallowing carry into a
/// pooled request whose connection is already dead, so the read fails
/// and the request errors or retries rather than reaching a live
/// upstream half-sent.
pub struct EarlyAnswerIo<T> {
    inner: T,
    scanner: HeadScanner,
    /// The socket has failed a write after arming: all later writes
    /// report success without touching it again.
    writes_dead: bool,
}

impl<T> EarlyAnswerIo<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            scanner: HeadScanner::new(),
            writes_dead: false,
        }
    }
}

/// A new request head resets an armed wrapper for the next exchange
/// (per-request arming, ruling 2026-12-06).
fn reset_for_request_head(armed: bool, writes_dead: bool, buffer: &[u8]) -> bool {
    (armed || writes_dead) && looks_like_request_head(buffer)
}

/// Does this write buffer start with an HTTP/1 request line? Pooled
/// connections write a new request's head as the first bytes of the
/// exchange, so this marks the next request (and the wrapper's
/// re-arm point) on a reused connection. The method is any RFC 9110
/// token; the target may be origin-, absolute-, authority- or
/// asterisk-form.
fn looks_like_request_head(buffer: &[u8]) -> bool {
    let line = match buffer.iter().position(|byte| *byte == b'\n') {
        Some(end) => &buffer[..end],
        None => return false,
    };
    let mut parts = line.splitn(3, |byte| *byte == b' ');
    let method = parts.next().unwrap_or(b"");
    let target = parts.next().unwrap_or(b"");
    let version = parts.next().unwrap_or(b"");
    is_request_token(method) && is_request_target(target) && version.starts_with(b"HTTP/1.")
}

/// RFC 9110 `token`: one or more `tchar` characters.
fn is_request_token(bytes: &[u8]) -> bool {
    fn is_tchar(byte: u8) -> bool {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    }
    !bytes.is_empty() && bytes.iter().all(|byte| is_tchar(*byte))
}

/// Any of the four RFC 9112 request-target forms: origin (`/path`),
/// absolute (`scheme://…`), authority (`host:port`), asterisk (`*`).
fn is_request_target(bytes: &[u8]) -> bool {
    if bytes.is_empty()
        || bytes
            .iter()
            .any(|byte| matches!(byte, b' ' | b'\r' | b'\n'))
    {
        return false;
    }
    bytes == b"*" || bytes[0] == b'/' || bytes.contains(&b':')
}

/// Upstream-response head detection for `EarlyAnswerIo`. Accumulates
/// the start of the connection's read stream and looks for HTTP status
/// lines, skipping interim 1xx heads, until a final status line is
/// seen. Gives up past a bound so an unusual stream never costs
/// unbounded memory.
enum HeadScanner {
    Scanning(Vec<u8>),
    Armed,
    Done,
}

/// Bound on the head-scanner's accumulation.
const HEAD_SCAN_CAP: usize = 16 * 1024;

impl HeadScanner {
    fn new() -> Self {
        Self::Scanning(Vec::new())
    }

    fn armed(&self) -> bool {
        matches!(self, Self::Armed)
    }

    fn feed(&mut self, bytes: &[u8]) {
        let buffer = match self {
            Self::Scanning(buffer) => buffer,
            _ => return,
        };
        buffer.extend_from_slice(bytes);
        match evaluate_head_scan(buffer) {
            // Arming alone is not noteworthy: it happens on every
            // upstream response. What matters (and is logged, once,
            // in `poll_write`) is a write failure being swallowed.
            ScanVerdict::Armed => *self = Self::Armed,
            ScanVerdict::Done => *self = Self::Done,
            ScanVerdict::NeedMore => {}
        }
    }
}

enum ScanVerdict {
    Armed,
    Done,
    NeedMore,
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Scans accumulated response bytes for a final status line,
/// skipping interim 1xx heads. `NeedMore` means the bytes so far
/// contain a candidate head that is not complete yet.
fn evaluate_head_scan(buffer: &[u8]) -> ScanVerdict {
    let mut offset = 0;
    while let Some(relative) = find_subsequence(&buffer[offset..], b"HTTP/1.") {
        let start = offset + relative;
        let line_end = match buffer[start..].iter().position(|byte| *byte == b'\n') {
            Some(position) => start + position,
            None => return ScanVerdict::NeedMore,
        };
        let line = &buffer[start..=line_end];
        let code = parse_status_code(line);
        match code {
            Some(code) if (100..200).contains(&code) => {
                // Interim head: skip to the end of its header block
                // and look for the final head after it.
                match find_subsequence(&buffer[start..], b"\r\n\r\n") {
                    Some(blank) => {
                        offset = start + blank + 4;
                        continue;
                    }
                    None => return ScanVerdict::NeedMore,
                }
            }
            Some(_) => return ScanVerdict::Armed,
            None => {
                // Not a status line after all (a body can contain
                // these bytes); keep looking from the next byte.
                offset = start + 1;
            }
        }
    }
    if buffer.len() >= HEAD_SCAN_CAP {
        ScanVerdict::Done
    } else {
        ScanVerdict::NeedMore
    }
}

/// Parses `HTTP/1.x CODE ...` from a status line. Returns None unless
/// the line is exactly the status-line shape.
fn parse_status_code(line: &[u8]) -> Option<u16> {
    // "HTTP/1." = 7 bytes, then the version digit, a space, three
    // status digits.
    if line.len() < 12 {
        return None;
    }
    let prefix = &line[..9];
    if !prefix.starts_with(b"HTTP/1.") || !prefix[7].is_ascii_digit() || prefix[8] != b' ' {
        return None;
    }
    let digits = &line[9..12];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        (digits[0] - b'0') as u16 * 100
            + (digits[1] - b'0') as u16 * 10
            + (digits[2] - b'0') as u16,
    )
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for EarlyAnswerIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.remaining();
        let poll = Pin::new(&mut self.inner).poll_read(context, buffer);
        // Copy reads into the scan buffer only while scanning; once
        // the head is found (or missed) the connection must not pay
        // for it on every read for the rest of its life.
        if matches!(self.scanner, HeadScanner::Scanning(_))
            && let Poll::Ready(Ok(())) = &poll
        {
            let filled = before - buffer.remaining();
            if filled > 0 {
                let start = buffer.filled().len() - filled;
                let new_bytes = buffer.filled()[start..].to_vec();
                self.scanner.feed(&new_bytes);
            }
        }
        poll
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for EarlyAnswerIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // A new request head on a pooled connection: re-arm for that
        // exchange so its write failures are never swallowed.
        if reset_for_request_head(self.scanner.armed(), self.writes_dead, buffer) {
            self.scanner = HeadScanner::new();
            self.writes_dead = false;
        }
        if self.writes_dead {
            return Poll::Ready(Ok(buffer.len()));
        }
        let poll = Pin::new(&mut self.inner).poll_write(context, buffer);
        if let Poll::Ready(Err(error)) = &poll
            && self.scanner.armed()
            && swallowable_write_error(error)
        {
            // The response has started, so the request no longer
            // matters. Report success so hyper's connection task
            // never sees the dead socket.
            self.writes_dead = true;
            info!(
                "upstream answered early and closed without draining the request; swallowing the failed write so the response completes"
            );
            return Poll::Ready(Ok(buffer.len()));
        }
        poll
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.writes_dead || self.scanner.armed() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.writes_dead || self.scanner.armed() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// Write-side socket errors that mean the peer is gone: the response
/// is already on the wire, so reporting success costs nothing.
fn swallowable_write_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        error.kind(),
        BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected
    )
}

impl hyper_util::client::legacy::connect::Connection for EarlyAnswerIo<UpstreamStream> {
    fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
        hyper_util::client::legacy::connect::Connected::new()
    }
}

/// A TLS failure against an https upstream (#17): distinct from a plain
/// connect failure so the proxy answers 502 Bad Gateway — the upstream
/// presented an unusable identity — rather than 503 Unavailable.
#[derive(Debug)]
pub struct UpstreamTlsError(std::io::Error);

impl std::fmt::Display for UpstreamTlsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "upstream TLS failed: {}", self.0)
    }
}

impl std::error::Error for UpstreamTlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// An upstream connection: plain TCP, or TLS over it (#17).
pub enum UpstreamStream {
    Plain(TcpStream),
    // Boxed: the TLS state dwarfs the plain variant and connections are
    // not churned hot enough to feel one indirection.
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl UpstreamStream {
    fn peer_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        match self {
            Self::Plain(stream) => stream.peer_addr(),
            Self::Tls(stream) => stream.get_ref().0.peer_addr(),
        }
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(context, buffer),
            Self::Tls(stream) => Pin::new(stream).poll_read(context, buffer),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(context, buffer),
            Self::Tls(stream) => Pin::new(stream).poll_write(context, buffer),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(context),
            Self::Tls(stream) => Pin::new(stream).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(context),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(context),
        }
    }
}

/// TLS-wrap a WebSocket upstream connection when the route's upstream
/// is https (#17's policy applies to tunnels exactly as to pooled
/// HTTP connections): the same per-upstream trust, the same server-name
/// override semantics — an override chooses WHAT is checked, never
/// WHETHER — and no cleartext fallback on failure. Plain http bases
/// pass through unchanged, the same explicit-config choice as #17.
async fn ws_upstream_tls(
    stream: TcpStream,
    base: &Uri,
    view: &ConfigView,
) -> Result<UpstreamStream, ProxyError> {
    if base.scheme_str() != Some("https") {
        return Ok(UpstreamStream::Plain(stream));
    }
    let Some(policy) = view.upstream_tls_policy(base) else {
        return Err(ProxyError::BadGateway);
    };
    let name = match &policy.server_name {
        Some(name) => name.clone(),
        None => {
            let host = base.host().unwrap_or_default();
            host.strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .unwrap_or(host)
                .to_owned()
        }
    };
    let Ok(server_name) = rustls::pki_types::ServerName::try_from(name) else {
        return Err(ProxyError::BadGateway);
    };
    let connector = tokio_rustls::TlsConnector::from(policy.client_config);
    match connector.connect(server_name, stream).await {
        Ok(stream) => Ok(UpstreamStream::Tls(Box::new(stream))),
        Err(_) => Err(ProxyError::BadGateway),
    }
}

impl tower_service::Service<Uri> for GuardedConnector {
    type Response = TokioIo<EarlyAnswerIo<UpstreamStream>>;
    type Error = BoxError;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let blocked = self.blocked;
        let metrics = self.metrics.clone();
        // TLS policy from the live view (#17): a pooled connection keeps
        // the policy it was built under (pooling is per-authority); a
        // NEW connection after a reload uses the new policy.
        let tls = match uri.scheme_str() {
            Some("https") => Some(self.view.load_full()),
            Some("http") => None,
            _ => {
                return Box::pin(async move {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unsupported upstream scheme in {uri}"),
                    )
                    .into())
                });
            }
        };
        let connect = self.inner.call(uri.clone());
        Box::pin(async move {
            let stream = connect.await?.into_inner();
            // A fresh upstream TCP connection: pooled reuse never
            // reaches the connector, so this counter is the churn
            // meter (connections opened per request, vs the request
            // counter, should sit far below 1 at steady state).
            metrics.upstream_connection_opened();
            let peer = stream.peer_addr()?;
            if Self::is_blocked(blocked, peer) {
                return Err(Self::refused().into());
            }
            let stream = match tls {
                Some(view) => {
                    let Some(policy) = view.upstream_tls_policy(&uri) else {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("no TLS policy for https upstream {uri}"),
                        )
                        .into());
                    };
                    // server_name overrides WHAT is checked, never
                    // WHETHER (Ben, #17 review): verification runs for
                    // every https upstream.
                    let name = match &policy.server_name {
                        Some(name) => name.clone(),
                        None => {
                            // Uri::host keeps IPv6 brackets ("[::1]");
                            // ServerName wants the bare literal.
                            let host = uri.host().unwrap_or_default();
                            host.strip_prefix('[')
                                .and_then(|host| host.strip_suffix(']'))
                                .unwrap_or(host)
                                .to_owned()
                        }
                    };
                    let server_name = rustls::pki_types::ServerName::try_from(name.clone())
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                format!("upstream {uri} has no usable TLS name ({name:?})"),
                            )
                        })?;
                    let connector = tokio_rustls::TlsConnector::from(policy.client_config);
                    // A failed handshake is a connect error -> 502.
                    // There is no plaintext fallback.
                    let stream = connector
                        .connect(server_name, stream)
                        .await
                        .map_err(UpstreamTlsError)?;
                    UpstreamStream::Tls(Box::new(stream))
                }
                None => UpstreamStream::Plain(stream),
            };
            let peer = stream.peer_addr()?;
            if Self::is_blocked(blocked, peer) {
                return Err(Self::refused().into());
            }
            Ok(TokioIo::new(EarlyAnswerIo::new(stream)))
        })
    }
}

#[derive(Clone)]
pub struct ConnectionLease(pub Arc<ConnectionPermit>);

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum RequestScheme {
    Http,
    Https,
}

#[derive(Clone)]
pub struct TlsServerName(pub String);

/// Set when the TLS handshake for this connection completed with a
/// site's client-auth server configuration (a client certificate was
/// requested and verified) and carries the server name it was verified
/// for. Requests for a site that requires client certificates must
/// carry this extension for the site's host: it is the only proof the
/// certificate was verified, because TLS does not re-run the check per
/// request.
#[derive(Clone)]
pub struct ClientCertVerified(pub String);

/// Marks a response as proxied to this upstream, for the access log.
#[derive(Clone, Debug)]
pub struct ProxiedUpstream(pub String);

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
/// Upstream response headers stripped because they disclose what runs
/// behind the proxy — a scanner reads the backend's name and version
/// straight off our TLS endpoint. A separate concept from `HOP_BY_HOP`:
/// those must not be forwarded because of framing semantics, these
/// forward fine and are removed for disclosure, which is why the list
/// is named its own thing. A site can opt back in per header with
/// `preserve_upstream_headers` (an app that legitimately surfaces its
/// own `Server`).
pub const DISCLOSURE_HEADERS: &[&str] = &["server", "x-powered-by"];
const FORWARDED: &[&str] = &[
    "forwarded",
    "x-original-url",
    "x-rewrite-url",
    "x-real-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-host",
    "front-end-https",
];
const WEBSOCKET_MAGIC: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The immutable world a request runs against: the validated config plus
/// what is derived from it (the host→site map). A config reload swaps
/// this as ONE ArcSwap pointer (#14), so a request never observes half a
/// config — its deny rules, routing, limits and logging behaviour all
/// come from one snapshot.
pub struct ConfigView {
    pub config: Arc<Config>,
    sites: HashMap<String, Arc<Site>>,
    /// TLS client config per upstream authority (normalized:
    /// scheme://host:port) for https:// upstreams (#17). Built with the
    /// view, so a ca_file change applies on reload with routing, as one
    /// snapshot — and a missing/unparseable ca_file fails the whole
    /// reload, never a half-applied one.
    upstream_tls: HashMap<String, UpstreamTlsPolicy>,
    /// Upstream health state (#15); carried across reloads for
    /// unchanged authorities (same rule as strike trackers, #14).
    health: crate::health::HealthTable,
}

/// One upstream authority's TLS policy (#17): the client config (roots
/// scoped to this upstream) and the optional verification-name override.
#[derive(Clone)]
pub struct UpstreamTlsPolicy {
    pub client_config: Arc<rustls::ClientConfig>,
    pub server_name: Option<String>,
}

pub struct AppState {
    /// Shared with the upstream connector (#17): the connector reads
    /// the TLS policy from the SAME pointer the request path routes
    /// through, so a reload never mixes a new route table with an old
    /// trust store.
    view: Arc<arc_swap::ArcSwap<ConfigView>>,
    pub metrics: crate::metrics::Metrics,
    client: ProxyClient,
    pub connections: ConnectionLimiter,
    pub acme_challenges: ChallengeStore,
    rates: RateLimiter,
    /// Server-wide strikes: malformed requests, unknown hosts, failed
    /// handshakes (pre-site offences).
    strikes_global: crate::strike::StrikeTracker,
    upstreams: UpstreamLimiter,
    client_upstreams: ClientUpstreamLimiter,
    shutdown: broadcast::Sender<()>,
    active_tunnels: AtomicUsize,
    /// Live H2 WebSocket streams server-wide (#16): the H2 lease is
    /// per stream, not per connection, so capacity is counted here
    /// and per connection (WsConnBudget).
    ws_streams: AtomicUsize,
    tunnel_notify: Notify,
    /// The structured access log; None when disabled. Entries are
    /// best-effort — a full channel or a disk error drops them, never
    /// fails the request.
    access_log: Option<crate::access::AccessLogger>,
}

struct Site {
    /// Configured hosts, kept for reload identity: a site carrying over
    /// a reload is the one whose host list is unchanged (#14).
    hosts: Arc<[String]>,
    /// The site's strike rules as configured, kept so a reload can tell
    /// "same rules, carry the live tracker" from "rules changed, rebuild".
    strikes_config: crate::config::StrikeRulesConfig,
    routes: Vec<Route>,
    /// Static file root; the site serves files instead of proxying when
    /// set (config guarantees root and routes are mutually exclusive).
    root: Option<std::path::PathBuf>,
    redirect_https: bool,
    /// The site's hosts require a client certificate (config also
    /// guarantees a `client_ca_file` and `https_listen` then).
    require_client_certificate: bool,
    /// The site's strike rules; `None` when the site leaves them
    /// disabled.
    strikes: Option<crate::strike::StrikeTracker>,
    /// Normalized trap paths (a set, so the hot path is one lookup).
    trap_paths: std::collections::HashSet<String>,
    /// Disclosure headers this site chose to keep (config-validated).
    preserve_upstream: Arc<[http::HeaderName]>,
    /// Request deny rules (config-validated): method + path matcher
    /// with exceptions, answered 403 before routing or upstream.
    deny: Arc<[crate::config::DenyRuleConfig]>,
}

/// Caddy path-matcher semantics for deny rules: ASCII-case-insensitive
/// throughout; no `*` is an exact match; one `*` (anywhere) is a
/// prefix+suffix match (`/a/b/*` covers `/a/b/c`; `/a/*/refund` covers
/// `/a/9/refund`).
fn deny_path_matches(pattern: &str, path: &str) -> bool {
    // Case-insensitive throughout: Caddy's path matcher folds case,
    // and these rules port Caddy blocks (the 2026-12-05 rCommerce
    // acceptance probed upper-case variants).
    match pattern.split_once('*') {
        // The length guard stops the prefix and suffix overlapping
        // (`ab*ab` must not match `ab`).
        // Compare as bytes: a `&str` slice panics when the cut lands
        // inside a multi-byte character (non-ASCII request path), which
        // a remote client controls. Byte slices have no such rule and
        // `eq_ignore_ascii_case` folds ASCII case byte-wise (config
        // validation keeps patterns ASCII-compatible).
        Some((prefix, suffix)) => {
            let pb = path.as_bytes();
            pb.len() >= prefix.len() + suffix.len()
                && pb[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
                && pb[pb.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
        }
        None => path.eq_ignore_ascii_case(pattern),
    }
}

#[cfg(test)]
mod deny_matcher_tests {
    #[test]
    fn deny_path_matcher_semantics() {
        use super::deny_path_matches;
        assert!(deny_path_matches("/a/b", "/a/b"));
        assert!(!deny_path_matches("/a/b", "/a/b/c"));
        assert!(deny_path_matches("/a/b/*", "/a/b/c"));
        assert!(deny_path_matches("/a/*/refund", "/a/9/refund"));
        assert!(!deny_path_matches("/a/*/refund", "/a/9/cancel"));
        // The overlap guard: prefix and suffix must not share bytes.
        assert!(!deny_path_matches("ab*ab", "ab"));
        assert!(deny_path_matches("ab*ab", "abxab"));
        // Case folds (Caddy parity, Ben #41 F1).
        assert!(deny_path_matches("/a/b", "/A/B"));
        assert!(deny_path_matches("/a/b/*", "/A/B/c"));
        assert!(deny_path_matches("/a/*/refund", "/A/9/REFUND"));
        // Non-ASCII paths straddling the cut must not panic (F2).
        assert!(deny_path_matches("/a/*", "/a/é/ü"));
        assert!(!deny_path_matches("/a/b/*", "/a/é"));
        assert!(deny_path_matches("/a/*/é", "/a/x/é"));
        // Folding is ASCII-only: É does not fold to é.
        assert!(!deny_path_matches("/a/*/é", "/a/x/É"));
    }
}

struct Route {
    id: usize,
    config: RouteConfig,
    next_upstream: AtomicUsize,
}

struct UpstreamPermits {
    _global: UpstreamPermit,
    _client: ClientUpstreamPermit,
}

struct ProxyHttp {
    request: Request<RequestBody>,
    downstream_version: http::Version,
    downstream_http1: bool,
    permits: UpstreamPermits,
    activity: Option<ActivityGuard>,
    upload_tracker: UploadTracker,
    upstream_wait: Option<UpstreamWaitGuard>,
    preserve_upstream: Arc<[http::HeaderName]>,
    /// The upstream selected for this request, recorded on the response
    /// for the access log.
    upstream: Uri,
    /// The config snapshot this request runs under (#14).
    view: Arc<ConfigView>,
}

struct WebSocketUpgrade {
    request: Request<RequestBody>,
    downstream: hyper::upgrade::OnUpgrade,
    base: Uri,
    key: String,
    lease: Option<ConnectionLease>,
    permits: UpstreamPermits,
    activity: Option<ActivityGuard>,
    upload_tracker: UploadTracker,
    upstream_wait: Option<UpstreamWaitGuard>,
    preserve_upstream: Arc<[http::HeaderName]>,
    /// The config snapshot this request runs under (#14).
    view: Arc<ConfigView>,
}

struct RequestPreparation {
    uri: Uri,
    host: String,
    client_ip: IpAddr,
    websocket: bool,
    max_body: u64,
    idle: Duration,
    upload_activity: Option<ActivityGuard>,
}

/// The request's logged pieces bundled together (clippy's
/// too-many-arguments lint counts free args, not semantics).
struct AccessRequestInfo<'a> {
    method: &'a http::Method,
    host: &'a str,
    path: &'a str,
}

impl ConfigView {
    /// Build the request-facing world for `config`. On reload (`previous`
    /// is the live view) a site whose host list AND strike rules are
    /// unchanged keeps its live strike tracker — a routine reload must
    /// not unban banned clients (#14); a site whose strike rules changed
    /// is rebuilt fresh, which resets its strike state (logged by the
    /// reload orchestrator).
    pub(crate) fn build_for_reload(
        config: Arc<Config>,
        metrics: &crate::metrics::Metrics,
        previous: &ConfigView,
    ) -> Result<Self, crate::certificates::CertificateError> {
        Self::build(config, metrics, Some(previous))
    }

    fn build(
        config: Arc<Config>,
        metrics: &crate::metrics::Metrics,
        previous: Option<&ConfigView>,
    ) -> Result<Self, crate::certificates::CertificateError> {
        // The exempt set is the operator allowlist plus the trusted
        // proxies and Cloudflare ranges: a proxy in front of a site must
        // never ban itself and take the site down.
        let strike_exempt: Vec<ipnet::IpNet> = config
            .server
            .strike_allowlist
            .iter()
            .chain(config.server.trusted_proxies.iter())
            .chain(config.server.cloudflare_ranges.iter())
            .cloned()
            .collect();
        let mut sites = HashMap::new();
        let mut route_id = 0;
        for site_config in &config.sites {
            let mut routes: Vec<_> = site_config
                .routes
                .iter()
                .cloned()
                .map(|route| {
                    let id = route_id;
                    route_id += 1;
                    Route {
                        id,
                        config: route,
                        next_upstream: AtomicUsize::new(0),
                    }
                })
                .collect();
            routes.sort_by_key(|route| std::cmp::Reverse(route.config.prefix.len()));
            let carried = previous.and_then(|view| {
                let host = site_config.hosts.first()?;
                let old = view.sites.get(host)?;
                (old.hosts.as_ref() == site_config.hosts.as_slice()
                    && old.strikes_config == site_config.strikes)
                    .then(|| old.strikes.clone())
                    .flatten()
            });
            let strikes = match carried {
                carried @ Some(_) => carried,
                None => site_config.strikes.enabled.then(|| {
                    // The scope label is the site's first configured
                    // host: operator-supplied, bounded by the
                    // configuration, and never request-derived. Metrics
                    // and log lines share it.
                    let scope = site_config.hosts.first().cloned().unwrap_or_default();
                    let tracker = crate::strike::StrikeTracker::new(
                        crate::strike::StrikeRules::from(&site_config.strikes),
                        config.server.max_tracked_clients,
                        std::time::Duration::from_secs(300),
                        strike_exempt.clone(),
                        scope.clone(),
                    );
                    metrics.register_strikes(scope, tracker.clone());
                    tracker
                }),
            };
            let site = Arc::new(Site {
                hosts: site_config.hosts.clone().into(),
                strikes_config: site_config.strikes.clone(),
                routes,
                root: site_config.root.clone(),
                redirect_https: config.server.https_listen.is_some(),
                require_client_certificate: site_config.require_client_certificate,
                strikes,
                trap_paths: site_config.strikes.trap_paths.iter().cloned().collect(),
                preserve_upstream: site_config
                    .preserve_upstream_headers
                    .iter()
                    // Config validation restricts entries to known header
                    // names, so this parse cannot fail.
                    .map(|name| http::HeaderName::from_bytes(name.as_bytes()).unwrap())
                    .collect(),
                deny: site_config.deny.clone().into(),
            });
            for host in &site_config.hosts {
                sites.insert(host.clone(), Arc::clone(&site));
            }
        }
        // One TLS client config per https upstream authority; config
        // validation already guarantees the authority→policy mapping is
        // unambiguous across routes.
        let mut upstream_tls = HashMap::new();
        for site_config in &config.sites {
            for route in &site_config.routes {
                for uri in &route.upstreams {
                    if uri.scheme_str() != Some("https") {
                        continue;
                    }
                    let Some(key) = crate::config::upstream_authority_key(uri) else {
                        continue;
                    };
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        upstream_tls.entry(key)
                    {
                        entry.insert(UpstreamTlsPolicy {
                            client_config:
                                crate::certificates::CertificateStore::upstream_client_config(
                                    &route.upstream_tls,
                                )?,
                            server_name: route.upstream_tls.server_name.clone(),
                        });
                    }
                }
            }
        }
        let health = crate::health::HealthTable::build(
            &config,
            previous.map(|view: &ConfigView| &view.health),
        );
        // The scrape set follows the live view: removed upstreams stop
        // rendering, carried entries keep their counters.
        metrics.set_health_entries(health.entries().clone());
        Ok(Self {
            config,
            sites,
            upstream_tls,
            health,
        })
    }
}

impl ConfigView {
    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    pub(crate) fn health(&self) -> &crate::health::HealthTable {
        &self.health
    }

    /// The TLS policy for an upstream authority, if the upstream is
    /// configured https.
    pub(crate) fn upstream_tls_policy(&self, uri: &http::Uri) -> Option<UpstreamTlsPolicy> {
        let key = crate::config::upstream_authority_key(uri)?;
        self.upstream_tls.get(&key).cloned()
    }
}

impl AppState {
    pub fn new(
        config: Config,
        access_log: Option<crate::access::AccessLogger>,
        access_log_dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<Arc<Self>, crate::certificates::CertificateError> {
        let metrics = crate::metrics::Metrics::with_access_log_dropped(access_log_dropped);
        let view = Arc::new(arc_swap::ArcSwap::from_pointee(
            // Startup is where an unloadable ca_file fails: the daemon
            // refuses to start, exactly as --check does.
            ConfigView::build(Arc::new(config.clone()), &metrics, None)?,
        ));
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(config.server.upstream_connect_timeout));
        // https:// upstreams dial plain TCP here and TLS on top (#17);
        // hyper-util refuses non-http schemes unless told otherwise.
        connector.enforce_http(false);
        // Nagle off: proxied requests are written whole and the response
        // is wanted immediately; with it on, FreeBSD's delayed ACK adds
        // ~100ms of wall-clock per hop with the CPU idle (measured on the
        // n2 window 2026-11-14: same cell, 10.3k rps vs 7.2k).
        connector.set_nodelay(true);
        let blocked = config.metrics.enabled.then_some(config.metrics.listen);
        let connector = GuardedConnector {
            inner: connector,
            blocked,
            metrics: metrics.clone(),
            view: Arc::clone(&view),
        };
        let client = Client::builder(TokioExecutor::new())
            .http1_max_buf_size(config.server.max_header_bytes)
            .http1_max_headers(100)
            .pool_max_idle_per_host(config.server.upstream_pool_idle)
            // The timer is what makes the timeout real: without it the
            // pool's idle reaper never runs and expired connections are
            // only cleared on the next checkout (measured on the n2
            // window 2026-11-14: 8,350 sockets parked for minutes after
            // load stopped, reaped instantly by one probe request).
            .pool_idle_timeout(config.server.upstream_pool_idle_timeout)
            .pool_timer(TokioTimer::new())
            .build(connector);

        // The exempt set is the operator allowlist plus the trusted
        // proxies and Cloudflare ranges: a proxy in front of a site must
        // never ban itself and take the site down.
        let strike_exempt: Vec<ipnet::IpNet> = config
            .server
            .strike_allowlist
            .iter()
            .chain(config.server.trusted_proxies.iter())
            .chain(config.server.cloudflare_ranges.iter())
            .cloned()
            .collect();

        let (shutdown, _) = broadcast::channel(16);
        let upstream_count = config
            .sites
            .iter()
            .flat_map(|site| &site.routes)
            .map(|route| route.upstreams.len())
            .sum();
        let strikes_global = crate::strike::StrikeTracker::new(
            crate::strike::StrikeRules::from(&config.server.strikes),
            config.server.max_tracked_clients,
            std::time::Duration::from_secs(300),
            strike_exempt,
            "global".to_owned(),
        );
        metrics.register_strikes("global".to_owned(), strikes_global.clone());
        Ok(Arc::new(Self {
            strikes_global,
            connections: ConnectionLimiter::new(
                config.server.max_connections,
                config.server.max_connections_per_ip,
                config.server.max_tracked_clients,
            ),
            acme_challenges: ChallengeStore::default(),
            rates: RateLimiter::new(config.server.max_tracked_clients),
            upstreams: UpstreamLimiter::new(
                config.server.max_connections_per_upstream,
                upstream_count,
            ),
            client_upstreams: ClientUpstreamLimiter::new(
                config.server.max_upstream_per_ip,
                upstream_count * config.server.max_tracked_clients,
            ),
            shutdown,
            active_tunnels: AtomicUsize::new(0),
            ws_streams: AtomicUsize::new(0),
            tunnel_notify: Notify::new(),
            view,
            client,
            metrics,
            access_log,
        }))
    }

    /// The live config snapshot. Per REQUEST (not per connection), so a
    /// reload that adds a deny rule blocks the denied client's next
    /// request even on an open keep-alive connection (#14); wait-free.
    /// The shared view handle (#15 probes read the same pointer the
    /// request path routes through).
    pub fn view_handle(&self) -> Arc<arc_swap::ArcSwap<ConfigView>> {
        Arc::clone(&self.view)
    }

    pub fn view(&self) -> arc_swap::Guard<Arc<ConfigView>> {
        self.view.load()
    }

    /// An owned config snapshot for startup paths that read listen
    /// addresses and timeouts once.
    pub fn config_snapshot(&self) -> Arc<Config> {
        self.view.load_full().config.clone()
    }

    /// Swap the live config view (#14). The reload orchestrator builds
    /// the new view fully before calling this; the swap itself is one
    /// pointer store, so requests never observe a half-built world.
    pub(crate) fn swap_view(&self, view: ConfigView) {
        self.view.store(Arc::new(view));
    }

    /// Open WebSocket tunnels, for the metrics endpoint.
    pub fn active_tunnels(&self) -> usize {
        self.active_tunnels.load(Ordering::Relaxed)
    }

    /// The server-wide strike tracker (failed handshakes strike from the
    /// accept path in `server`).
    pub fn strikes_global(&self) -> crate::strike::StrikeTracker {
        self.strikes_global.clone()
    }

    pub async fn handle(
        self: Arc<Self>,
        peer: SocketAddr,
        request: Request<Incoming>,
    ) -> Result<Response<ResponseBody>, Infallible> {
        self.metrics.request();
        // Access-log facts captured BEFORE the request moves into
        // handling: method, host and the query-free path. Logged at every
        // return — banned and malformed requests are exactly what the
        // audit needs.
        let access_started = std::time::Instant::now();
        let access_method = request.method().clone();
        // HTTP/2 has no Host header — its :authority is surfaced through
        // the URI authority. The userinfo strip happens in log_access.
        let access_host = request
            .headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .or_else(|| request.uri().authority().map(|a| a.as_str().to_string()))
            .unwrap_or_default();
        let access_path = request
            .uri()
            .path_and_query()
            .map(|pq| pq.path().to_string())
            .unwrap_or_default();
        // A globally banned client is dropped before any work. Request-
        // level bans key on the verified client IP — the same value rate
        // limiting trusts — so a Cloudflare-fronted site bans the
        // visitor, not the edge (the edge itself is exempt).
        // One snapshot for the whole request (#14): deny, routing,
        // limits and logging all read the same config, and a reload
        // mid-request never mixes two configs into one answer.
        let view = self.view.load_full();
        let client_ip = match verified_client_ip(
            peer.ip().to_canonical(),
            request.headers(),
            &view.config.server.trusted_proxies,
            &view.config.server.cloudflare_ranges,
        ) {
            Ok(ip) => ip,
            Err(error) => {
                // A malformed forwarding header is a malformed request.
                self.strikes_global
                    .strike(peer.ip(), crate::strike::StrikeReason::MalformedRequest);
                let response = error.into_response();
                self.metrics.response(response.status().as_u16());
                self.log_access(
                    &view,
                    peer,
                    peer.ip(),
                    AccessRequestInfo {
                        method: &access_method,
                        host: &access_host,
                        path: &access_path,
                    },
                    access_started,
                    &response,
                    request
                        .extensions()
                        .get::<RequestScheme>()
                        .is_some_and(|scheme| *scheme == RequestScheme::Https),
                );
                return Ok(response);
            }
        };
        if self.strikes_global.is_banned(client_ip) {
            let response = text_response(StatusCode::FORBIDDEN, "banned".to_string());
            self.metrics.response(response.status().as_u16());
            self.log_access(
                &view,
                peer,
                client_ip,
                AccessRequestInfo {
                    method: &access_method,
                    host: &access_host,
                    path: &access_path,
                },
                access_started,
                &response,
                request
                    .extensions()
                    .get::<RequestScheme>()
                    .is_some_and(|scheme| *scheme == RequestScheme::Https),
            );
            return Ok(response);
        }
        let secure = request
            .extensions()
            .get::<RequestScheme>()
            .is_some_and(|scheme| *scheme == RequestScheme::Https);
        let connection_activity = request.extensions().get::<ConnectionActivity>().cloned();
        let activity = connection_activity
            .as_ref()
            .map(|activity| activity.begin());
        let upload_activity = connection_activity
            .as_ref()
            .map(|activity| activity.begin());
        let upstream_wait = connection_activity
            .as_ref()
            .map(|activity| activity.begin_upstream_wait());
        let config = Arc::clone(&view.config);
        let strikes = self.strikes_global.clone();
        let mut response = match Arc::clone(&self)
            .handle_inner(
                peer,
                client_ip,
                request,
                activity,
                upload_activity,
                upstream_wait,
                Arc::clone(&view),
            )
            .await
        {
            Ok(response) => response,
            Err(error) => {
                // The pre-site offences strike the server-wide tracker.
                match error {
                    ProxyError::BadRequest => {
                        strikes.strike(client_ip, crate::strike::StrikeReason::MalformedRequest);
                    }
                    ProxyError::UnknownHost => {
                        strikes.strike(client_ip, crate::strike::StrikeReason::UnknownHost);
                    }
                    ProxyError::BadGateway
                    | ProxyError::UpstreamUnavailable
                    | ProxyError::Timeout => {
                        self.metrics.upstream_failed();
                    }
                    _ => {}
                }
                error.into_response()
            }
        };
        self.metrics.response(response.status().as_u16());
        if secure {
            apply_hsts(&mut response, &config);
        }
        self.log_access(
            &view,
            peer,
            client_ip,
            AccessRequestInfo {
                method: &access_method,
                host: &access_host,
                path: &access_path,
            },
            access_started,
            &response,
            secure,
        );
        Ok(response)
    }

    /// Emit the access-log entry for a completed response. Best effort:
    /// a full channel or disk error drops it and counts it — the request
    /// itself never notices.
    #[allow(clippy::too_many_arguments)]
    fn log_access(
        &self,
        view: &ConfigView,
        peer: SocketAddr,
        client_ip: IpAddr,
        info: AccessRequestInfo<'_>,
        started: std::time::Instant,
        response: &Response<ResponseBody>,
        tls: bool,
    ) {
        if let Some(logger) = &self.access_log {
            let bytes = response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            // Secrets never reach the log: matrix params are stripped,
            // configured prefixes redacted (reset/verify/download links
            // carry tokens IN the path), and an authority's userinfo is
            // dropped. Lengths are capped so attacker-sized host/path
            // values can't inflate the queue's memory.
            let host = crate::access::truncate_value(
                info.host
                    .rsplit('@')
                    .next()
                    .unwrap_or(info.host)
                    .to_string(),
                crate::access::MAX_HOST_LEN,
            );
            let path = crate::access::truncate_value(
                crate::access::sanitize_path(
                    &crate::access::strip_matrix_params(info.path),
                    &view.config.access_log.redact_prefixes,
                    view.config.access_log.redact_case_insensitive,
                ),
                crate::access::MAX_PATH_LEN,
            );
            logger.log(crate::access::AccessEntry {
                timestamp: std::time::SystemTime::now(),
                client_ip,
                peer: peer.ip(),
                method: info.method.clone(),
                host,
                path,
                status: response.status(),
                bytes,
                duration: started.elapsed(),
                upstream: response
                    .extensions()
                    .get::<ProxiedUpstream>()
                    .map(|u| u.0.clone()),
                tls,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_inner(
        self: Arc<Self>,
        _peer: SocketAddr,
        client_ip: IpAddr,
        mut request: Request<Incoming>,
        activity: Option<ActivityGuard>,
        upload_activity: Option<ActivityGuard>,
        upstream_wait: Option<UpstreamWaitGuard>,
        view: Arc<ConfigView>,
    ) -> ProxyResult {
        // RFC 8441 extended CONNECT (#16): the ONLY CONNECT rook
        // serves is a WebSocket bootstrap. Anything else — no
        // :protocol, a different value, any case — is refused before
        // routing and before any upstream dial: rook is not a generic
        // CONNECT proxy. Hop headers on the request are refused too
        // (h2 forbids them at the protocol layer; their presence is a
        // smuggling attempt).
        let h2_ws = if request.method() == Method::CONNECT {
            // RFC 8441 lives on H2 over TLS (ALPN): the :protocol
            // extension exists only there, and cleartext h2c attempts
            // get no WebSocket service either.
            let websocket = request
                .extensions()
                .get::<RequestScheme>()
                .is_some_and(|scheme| *scheme == RequestScheme::Https)
                && request
                    .extensions()
                    .get::<hyper::ext::Protocol>()
                    .is_some_and(|protocol| protocol.as_str() == "websocket");
            if !websocket
                || request.headers().contains_key(UPGRADE)
                || request.headers().contains_key(CONNECTION)
            {
                self.metrics
                    .websocket_upgrade(crate::metrics::WsTransport::H2, false);
                return Err(ProxyError::BadRequest);
            }
            true
        } else {
            false
        };
        let mut content_lengths = request.headers().get_all(CONTENT_LENGTH).iter();
        let first_length = content_lengths.next();
        if first_length.is_some()
            && (request.headers().contains_key("transfer-encoding")
                || content_lengths.next().is_some()
                || first_length
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok())
                    .is_none())
        {
            return Err(ProxyError::BadRequest);
        }
        if request
            .headers()
            .keys()
            .any(|name| name.as_str().contains('_'))
        {
            return Err(ProxyError::BadRequest);
        }
        let host = request_host(&request)?;
        if request
            .extensions()
            .get::<TlsServerName>()
            .is_some_and(|server_name| {
                server_name
                    .0
                    .strip_suffix('.')
                    .unwrap_or(&server_name.0)
                    .to_ascii_lowercase()
                    != host.name
            })
        {
            return Err(ProxyError::MisdirectedRequest);
        }
        let site = view
            .sites
            .get(&host.name)
            .or_else(|| {
                crate::config::wildcard_key(&host.name).and_then(|key| view.sites.get(&key))
            })
            .ok_or(ProxyError::UnknownHost)?;

        if let Some(tracker) = &site.strikes
            && tracker.is_banned(client_ip)
        {
            return Err(ProxyError::Banned);
        }
        let path = normalize_path(request.uri().path()).map_err(|_| ProxyError::BadRequest)?;
        if let Some(tracker) = &site.strikes
            && site.trap_paths.contains(&path)
        {
            tracker.strike(client_ip, crate::strike::StrikeReason::TrapPath);
            return Err(ProxyError::NotFound);
        }
        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/")
            && !token.is_empty()
            && !token.contains('/')
            && let Some(authorization) = self.acme_challenges.get(&host.name, token)
        {
            return Ok(text_response(StatusCode::OK, authorization));
        }
        // Configured deny rules: refused before any route, static file
        // or upstream contact (incident-derived defense-in-depth blocks
        // live in config, not code). They run after the ACME-challenge
        // check above so a careless deny rule can never break renewal.
        let method = request.method().as_str();
        for rule in site.deny.iter() {
            if !rule.methods.iter().any(|m| m == method) {
                continue;
            }
            let denied = rule.paths.iter().any(|p| deny_path_matches(p, &path));
            let excepted = rule
                .except_paths
                .iter()
                .any(|p| deny_path_matches(p, &path));
            if denied && !excepted {
                return Ok(text_response(StatusCode::FORBIDDEN, String::new()));
            }
        }
        // A site that requires client certificates may only be served
        // when this connection's handshake verified one for this host.
        // That fails for a connection without a server name (the
        // default config never requests a certificate, so even a client
        // that presents one unrequested has no proof), for a connection
        // whose server name is another host, and for plain HTTP — none
        // of them may reach the redirect, static-root, proxy or
        // WebSocket paths. The ACME HTTP-01 challenge check above stays
        // reachable without one, or renewal would break.
        if site.require_client_certificate
            && !request
                .extensions()
                .get::<ClientCertVerified>()
                .is_some_and(|verified| {
                    verified
                        .0
                        .strip_suffix('.')
                        .unwrap_or(&verified.0)
                        .to_ascii_lowercase()
                        == host.name
                })
        {
            return Err(ProxyError::MisdirectedRequest);
        }
        if site.redirect_https
            && !request
                .extensions()
                .get::<RequestScheme>()
                .is_some_and(|scheme| *scheme == RequestScheme::Https)
        {
            let port = view
                .config
                .server
                .https_listen
                .map(|address| address.port())
                .unwrap_or(443);
            return Ok(https_redirect(
                &host.name,
                &path,
                request.uri().query(),
                port,
            ));
        }
        if let Some(root) = &site.root {
            return Ok(crate::static_files::serve(
                root,
                request.method(),
                &path,
                request.headers(),
            )
            .await);
        }
        let route = site.route(&path).ok_or(ProxyError::NotFound)?;
        let rate = route
            .config
            .requests_per_second
            .unwrap_or(view.config.server.requests_per_second);
        let burst = route
            .config
            .request_burst
            .unwrap_or(view.config.server.request_burst);
        if !self.rates.check(client_ip, route.id, rate, burst) {
            return Err(ProxyError::RateLimited);
        }

        let upgrade = websocket_upgrade(&request)?;
        if (upgrade || h2_ws) && !route.config.websocket {
            self.metrics.websocket_upgrade(
                if h2_ws {
                    crate::metrics::WsTransport::H2
                } else {
                    crate::metrics::WsTransport::H1
                },
                false,
            );
            return Err(ProxyError::BadRequest);
        }
        let websocket_key = if upgrade {
            validate_websocket(&request, &route.config).inspect_err(|_| {
                self.metrics
                    .websocket_upgrade(crate::metrics::WsTransport::H1, false);
            })?;
            request_key(request.headers())
        } else {
            None
        };
        if h2_ws {
            validate_websocket_h2(&request, &route.config).inspect_err(|_| {
                self.metrics
                    .websocket_upgrade(crate::metrics::WsTransport::H2, false);
            })?;
        }
        if request
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > view.config.server.max_request_body_bytes)
        {
            return Err(ProxyError::BodyTooLarge);
        }

        let (base, permits) = self.select_upstream(route, client_ip, &view.health)?;
        let uri = upstream_uri(&base, &path, request.uri().query())
            .map_err(|_| ProxyError::BadRequest)?;
        if h2_ws {
            // The H2 path builds its own upstream handshake (h1
            // Upgrade, RFC 8441 §6) and must take the raw request —
            // body included — before prepare_request wraps either.
            let conn_budget = request
                .extensions()
                .get::<WsConnBudget>()
                .cloned()
                .ok_or(ProxyError::BadRequest)?;
            return self
                .proxy_websocket_h2(WebSocketH2 {
                    request,
                    uri,
                    base,
                    permits,
                    activity,
                    upstream_wait,
                    conn_budget,
                    view: Arc::clone(&view),
                })
                .await;
        }
        let downstream_upgrade = upgrade.then(|| hyper::upgrade::on(&mut request));
        let connection_lease = upgrade
            .then(|| request.extensions().get::<ConnectionLease>().cloned())
            .flatten();
        // The downstream protocol, before prepare_request rewrites the
        // version for the upstream: HTTP/1.x has no stream reset, so an
        // early upstream answer ends a large upload differently than h2.
        let downstream_version = request.version();
        let downstream_http1 = matches!(
            downstream_version,
            http::Version::HTTP_10 | http::Version::HTTP_11
        );
        let (request, upload_tracker) = prepare_request(
            request,
            RequestPreparation {
                uri,
                host: host.authority,
                client_ip,
                websocket: upgrade,
                max_body: view.config.server.max_request_body_bytes,
                idle: view.config.server.idle_timeout,
                upload_activity,
            },
        )?;

        // End the borrow of `self` (site, route) before the branches
        // below move the `Arc<Self>` receiver.
        let preserve_upstream = site.preserve_upstream.clone();
        if upgrade {
            self.proxy_websocket(WebSocketUpgrade {
                request,
                downstream: downstream_upgrade.expect("checked above"),
                base,
                key: websocket_key.expect("validated above"),
                lease: connection_lease,
                permits,
                activity,
                upload_tracker: upload_tracker.clone(),
                upstream_wait,
                preserve_upstream,
                view: Arc::clone(&view),
            })
            .await
        } else {
            self.proxy_http(ProxyHttp {
                request,
                downstream_version,
                downstream_http1,
                permits,
                upstream: base.clone(),
                activity,
                upload_tracker,
                upstream_wait,
                preserve_upstream,
                view,
            })
            .await
        }
    }

    fn select_upstream(
        &self,
        route: &Route,
        client_ip: IpAddr,
        health: &crate::health::HealthTable,
    ) -> Result<(Uri, UpstreamPermits), ProxyError> {
        // Two passes (#15): first skipping upstreams marked down; if
        // every candidate is down, FAIL OPEN and try anyway — a probe
        // blind spot must never blackhole a site, and the attempt still
        // runs full TLS verification (health state never relaxes it).
        for respect_marks in [true, false] {
            let mut any_skipped = false;
            for _ in 0..route.config.upstreams.len() {
                let index = route.next_upstream_index();
                if respect_marks && health.is_down(&route.config.upstreams[index]) {
                    any_skipped = true;
                    continue;
                }
                if let Some(global) = self.upstreams.acquire(route.id, index)
                    && let Some(client) = self.client_upstreams.acquire(client_ip, route.id, index)
                {
                    return Ok((
                        route.config.upstreams[index].clone(),
                        UpstreamPermits {
                            _global: global,
                            _client: client,
                        },
                    ));
                }
            }
            if !any_skipped {
                // Nothing was skipped for health: a second pass would
                // repeat the same acquire attempts. The limiter, not
                // health, is the constraint.
                break;
            }
        }
        Err(ProxyError::UpstreamUnavailable)
    }

    async fn proxy_http(&self, input: ProxyHttp) -> ProxyResult {
        let ProxyHttp {
            request,
            downstream_version,
            downstream_http1,
            permits,
            activity,
            upload_tracker,
            upstream_wait,
            preserve_upstream,
            upstream,
            view,
        } = input;
        let config = &view.config;
        let _upstream_wait = upstream_wait;
        let started = std::time::Instant::now();
        // Retry seed, captured before the request is consumed: a pooled
        // connection that turns out to be dead (peer closed the idle
        // socket between hyper's liveness check and the request write)
        // may cost ONE retry, but only for a request replaying can never
        // hurt with: a safe method and no body (Thomas/Harry, 2026-11-14).
        // A replayed write is worse than a 502, so POST/PUT/PATCH/DELETE
        // and any request with a body never get a second attempt.
        let retry_seed = if retryable_seed(request.method(), request.body().size_hint().exact()) {
            Some((
                request.method().clone(),
                request.uri().clone(),
                request.headers().clone(),
            ))
        } else {
            None
        };
        // A small body that arrives fully buffered keeps its original
        // Content-Length byte for byte (ruling, 2026-12-06): only
        // streamed uploads take the pump's chunked re-framing, so a
        // webhook or small JSON POST reaches the upstream exactly as
        // before, and an oversized body still trips the upstream's
        // limit before anything is read. The body is collected up
        // front, bounded by its exact hint; once buffered it completes
        // the upstream request at once, so an early answer cannot
        // abort a half-written known-length body either.
        let (request, pump) = if request.body().is_end_stream() {
            (request, None)
        } else if let Some(length) = request
            .body()
            .size_hint()
            .exact()
            .filter(|length| *length <= BUFFERED_BODY_LIMIT)
        {
            let (parts, body) = request.into_parts();
            let collected = match body.collect().await {
                Ok(collected) => collected,
                Err(error) => {
                    return Err(classify_body_error(&error));
                }
            };
            let bytes = collected.to_bytes();
            debug_assert_eq!(bytes.len() as u64, length);
            let body: RequestBody = Box::pin(Full::new(bytes).map_err(|never| match never {}));
            (Request::from_parts(parts, body), None)
        } else {
            let (mut parts, body) = request.into_parts();
            // The pumped body carries no exact hint, so hyper frames
            // the upstream request chunked — but a forwarded
            // Content-Length header overrides that and makes hyper
            // count outstanding bytes; ending early then aborts the
            // write (hyper's BodyWriteAborted) and the response dies
            // with it. Strip it: the request goes out chunked, which
            // may legally end at the early answer.
            parts.headers.remove(CONTENT_LENGTH);
            // Say the chunked framing explicitly: for GET/HEAD/CONNECT
            // hyper otherwise picks a zero-length encoder for a body
            // with no exact size hint and silently drops it
            // (`proto/h1/role.rs`). An explicit Transfer-Encoding wins
            // over the method table whatever the method, so a streamed
            // GET keeps its body.
            parts.headers.insert(
                http::header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
            // Bounded: backpressure paces the downstream read at the
            // upstream's write rate, as the direct hand-off did.
            let (frames, receiver) = mpsc::channel(8);
            let state = Arc::new(BodyPumpState::default());
            let control = Arc::new(PumpControl::default());
            let task = PumpGuard(Some(tokio::spawn(pump_request_body(
                body,
                frames,
                state.clone(),
                control.clone(),
            ))));
            let body: RequestBody = Box::pin(PumpedBody { frames: receiver });
            (
                Request::from_parts(parts, body),
                Some((task, state, control)),
            )
        };
        let response = with_upload_timeout(
            &upload_tracker,
            config.server.request_timeout,
            config.server.idle_timeout,
            self.client.request(request),
        )
        .await;
        // The upstream has answered (or the exchange failed): the
        // pumped body's channel closes now, a legal early terminator
        // for the chunked framing, so hyper's connection sees a
        // complete request and reads the response to the end. Fired
        // before the result is inspected.
        if let Some((_, _, control)) = pump.as_ref() {
            control.answer();
        }
        // The response is settled one way or the other. How the pump
        // ends depends on the downstream protocol (found behind a
        // staging 2026-12-06):
        // - h2: abort the body now; the response goes out while the
        //   upload is still streaming and the h2 crate ends the stream
        //   with RST_STREAM(NO_ERROR) per RFC 9113 §8.1 — the client
        //   stops uploading early, which is the point of the early
        //   answer.
        // - h1: there is no stream reset. Writing the response while
        //   bytes are still arriving ends in a close with unread data
        //   — a TCP reset that can race the response off the wire. Give
        //   the client a grace to finish its upload (loopback uploads
        //   land well inside it; a long-distance relay burns the grace
        //   and still gets its status before the close). A body that
        //   drains in time also leaves the connection reusable.
        let pump_end = match pump {
            Some((mut guard, state, _control)) => {
                // Only an end recorded while the upstream was still in
                // play may rewrite the upstream's answer. Anything the
                // drain sees after the settle — a client stalling into
                // its idle timeout once the race is lost, say — is
                // noise: the 502 was already earned.
                let end = state.end();
                if downstream_http1 {
                    // The pump drains through the grace; a size cap
                    // tripped during it is still the client's own
                    // answer (deliberate), so read the state once more
                    // afterwards.
                    let task = guard.0.as_mut().expect("pump guard empty");
                    let _ = timeout(EARLY_RESPONSE_DRAIN_GRACE, &mut *task).await;
                    let end_post = match state.end() {
                        e @ Some(PumpedBodyEnd::LengthLimit) => e,
                        _ => None,
                    };
                    guard.abort();
                    end.or(end_post)
                } else {
                    guard.abort();
                    end
                }
            }
            None => None,
        };
        let response = match response {
            Ok(Err(error)) => match pump_end {
                // The body told us why it ended; an upstream that died
                // first must not rewrite a 413 or a client-side timeout
                // into a 502.
                Some(PumpedBodyEnd::LengthLimit) => Err(ProxyError::BodyTooLarge),
                Some(PumpedBodyEnd::IdleTimeout) => Err(ProxyError::Timeout),
                _ => Ok(Err(error)),
            },
            other => other,
        };
        let response = match response {
            // Inner Err: the client call itself failed. Outer Err is the
            // upload timeout, which is never retried (Harry: the
            // upstream may still be working on it).
            Ok(Err(first)) if retry_seed.is_some() && retryable_stale_connection(&first) => {
                // The dead pooled connection is already out of hyper's
                // pool (a failed checkout evicts it), so the second call
                // opens a fresh connection. Same permits: concurrent
                // upstream load does not change, and the guard is
                // neither leaked nor double-acquired (Harry).
                //
                // Budget: the client waits one request_timeout in total,
                // not one per attempt (Thomas). saturating_sub because
                // elapsed can already exceed the timeout — and a zero
                // remainder skips the retry rather than issuing an
                // attempt with no budget (Harry).
                let remaining = config
                    .server
                    .request_timeout
                    .saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    Ok(Err(first))
                } else {
                    let (method, uri, headers) = retry_seed.expect("checked above");
                    self.metrics.upstream_retried();
                    // Path only: a full URI puts the query string in the
                    // log, and query strings carry tokens (Thomas/Harry).
                    debug!(
                        path = uri.path(),
                        "pooled upstream connection died; retrying once on a fresh connection"
                    );
                    let empty: RequestBody =
                        Box::pin(http_body_util::Empty::new().map_err(|never| match never {}));
                    let mut rebuilt = Request::new(empty);
                    *rebuilt.method_mut() = method;
                    *rebuilt.uri_mut() = uri;
                    *rebuilt.headers_mut() = headers;
                    with_upload_timeout(
                        &upload_tracker,
                        remaining,
                        config.server.idle_timeout,
                        self.client.request(rebuilt),
                    )
                    .await
                }
            }
            other => other,
        };
        // Success or failure, the observation lands in the histogram:
        // a success-only latency flatters a degrading upstream. One
        // observation per client request — the retry is not a second
        // data point (Harry).
        self.metrics
            .upstream_latency(crate::metrics::UpstreamKind::Http, started.elapsed());
        let response = match response {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                // Passive health marking (#15): connect-class failures
                // (TCP refused/timeout, TLS handshake — the upstream
                // never spoke) mark the upstream down for the cooldown.
                // A response — even a 500 — never marks: it answered.
                if error.is_connect() {
                    view.health
                        .mark_down(&upstream, view.config.server.upstream_down_cooldown);
                }
                return Err(upstream_client_error(error));
            }
            Err(elapsed) => return Err(elapsed),
        };
        let mut response = map_response(
            response,
            downstream_version,
            config.server.idle_timeout,
            Some(permits),
            activity,
            &preserve_upstream,
        );
        // Mark the chosen upstream for the access log.
        response
            .extensions_mut()
            .insert(ProxiedUpstream(upstream.to_string()));
        Ok(response)
    }

    async fn proxy_websocket(self: Arc<Self>, upgrade: WebSocketUpgrade) -> ProxyResult {
        let WebSocketUpgrade {
            request,
            downstream,
            base,
            key: websocket_key,
            lease: connection_lease,
            permits: upstream_permits,
            activity,
            upload_tracker,
            upstream_wait,
            preserve_upstream,
            view,
        } = upgrade;
        let config = &view.config;
        let _upstream_wait = upstream_wait;
        let authority = base.authority().ok_or(ProxyError::BadGateway)?.clone();
        let started = std::time::Instant::now();
        let stream = match timeout(
            config.server.upstream_connect_timeout,
            TcpStream::connect(authority.as_str()),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            result => {
                // Connect failures land in the latency histogram too —
                // a success-only distribution flatters a degrading
                // upstream (Harry, review of PR #8).
                self.metrics
                    .upstream_latency(crate::metrics::UpstreamKind::WebSocket, started.elapsed());
                return match result {
                    Ok(Err(_)) => Err(ProxyError::BadGateway),
                    _ => Err(ProxyError::Timeout),
                };
            }
        };
        // Small frames travel this leg interactively; Nagle would stall
        // each unacknowledged segment against delayed ACK (Harry, #19).
        let _ = stream.set_nodelay(true);
        // Tunnels carry no forwarding headers, so the metrics handler's
        // header guard can never fire for them: the connect-time check
        // is the only thing between a tunnel and the metrics listener.
        // It must fail CLOSED — an unnamed peer on an established socket
        // is anomalous (Thomas, review of PR #7), so an error refuses
        // the tunnel and is recorded, not silently passed. No test can
        // reach the error arm through the public path: a connected
        // socket's peer_addr does not fail on demand.
        let blocked = config.metrics.enabled.then_some(config.metrics.listen);
        match stream.peer_addr() {
            Ok(peer) if GuardedConnector::is_blocked(blocked, peer) => {
                debug!(%peer, "WebSocket upstream resolved to the metrics listener; refusing");
                self.metrics.upstream_failed();
                return Err(ProxyError::BadGateway);
            }
            Ok(_) => {}
            Err(error) => {
                warn!(%error, "WebSocket upstream has no peer address; refusing the tunnel");
                self.metrics.upstream_failed();
                return Err(ProxyError::BadGateway);
            }
        }
        // https upstream (#17 policy): TLS-wrap before any bytes
        // leave. The handshake shares the connect timeout — a backend
        // that accepts TCP and never completes TLS must not hold the
        // tunnel open. Timeout or failure is connect-class: the
        // upstream never spoke, so it marks down like a refused
        // connect.
        let stream = match timeout(
            config.server.upstream_connect_timeout,
            ws_upstream_tls(stream, &base, &view),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            result => {
                self.metrics
                    .upstream_latency(crate::metrics::UpstreamKind::WebSocket, started.elapsed());
                self.metrics.upstream_failed();
                view.health
                    .mark_down(&base, config.server.upstream_down_cooldown);
                return match result {
                    Ok(Ok(_)) => unreachable!("handled above"),
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(ProxyError::Timeout),
                };
            }
        };
        let (mut sender, connection) =
            match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
                Ok(parts) => parts,
                Err(_) => {
                    self.metrics.upstream_latency(
                        crate::metrics::UpstreamKind::WebSocket,
                        started.elapsed(),
                    );
                    return Err(ProxyError::BadGateway);
                }
            };
        let connection_task = tokio::spawn(async move {
            if let Err(error) = connection.with_upgrades().await {
                debug!(error = %error, "WebSocket upstream connection ended");
            }
        });

        let (mut parts, body) = request.into_parts();
        parts.uri = parts
            .uri
            .path_and_query()
            .cloned()
            .map(Uri::from)
            .ok_or(ProxyError::BadRequest)?;
        let request = Request::from_parts(parts, body);
        let response = with_upload_timeout(
            &upload_tracker,
            config.server.request_timeout,
            config.server.idle_timeout,
            sender.send_request(request),
        )
        .await;
        self.metrics
            .upstream_latency(crate::metrics::UpstreamKind::WebSocket, started.elapsed());
        let mut response = match response {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                connection_task.abort();
                return Err(upstream_request_error(error));
            }
            Err(_) => {
                connection_task.abort();
                return Err(ProxyError::Timeout);
            }
        };

        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            let mut response = response;
            response
                .extensions_mut()
                .insert(ProxiedUpstream(authority.to_string()));
            return Ok(map_response(
                response,
                http::Version::HTTP_11,
                config.server.idle_timeout,
                Some(upstream_permits),
                activity,
                &preserve_upstream,
            ));
        }
        if !valid_websocket_upgrade(response.headers(), &websocket_key) {
            connection_task.abort();
            self.metrics
                .websocket_upgrade(crate::metrics::WsTransport::H1, false);
            return Err(ProxyError::BadGateway);
        }
        self.metrics
            .websocket_upgrade(crate::metrics::WsTransport::H1, true);

        let upstream = hyper::upgrade::on(&mut response);
        let idle = config.server.websocket_idle_timeout;
        let lifetime = config.server.websocket_max_lifetime;
        let state = Arc::clone(&self);
        state.active_tunnels.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _connection_lease = connection_lease;
            let _upstream_permits = upstream_permits;
            let _activity = activity;
            let _guard = TunnelGuard {
                state: Arc::clone(&state),
            };
            let mut shutdown = state.shutdown.subscribe();
            tokio::select! {
                result = timeout(lifetime, tunnel(downstream, upstream, idle)) => {
                    match result {
                        Ok(Ok(())) => debug!("WebSocket tunnel closed"),
                        Ok(Err(error)) => debug!(error = %error, "WebSocket tunnel ended with an error"),
                        Err(_) => debug!("WebSocket tunnel reached its maximum lifetime"),
                    }
                }
                _ = shutdown.recv() => debug!("WebSocket tunnel closed during shutdown"),
            }
            connection_task.abort();
        });
        // Mark the chosen upstream for the access log (the HTTP path does
        // the same at map_response time).
        let mut response = response;
        response
            .extensions_mut()
            .insert(ProxiedUpstream(authority.to_string()));
        Ok(map_response(
            response,
            http::Version::HTTP_11,
            idle,
            None,
            None,
            &preserve_upstream,
        ))
    }

    /// RFC 8441 (#16): validate, dial the upstream with a classic h1
    /// WebSocket handshake (the upstream target comes from CONFIG —
    /// the request's :authority is never consulted), then bridge the
    /// H2 stream to the upgraded tunnel. The downstream answer is 200
    /// with a streaming body; the stream is the channel, so a
    /// misbridged path hangs — the e2e proves bytes flow both ways
    /// inside the idle timeout.
    async fn proxy_websocket_h2(self: Arc<Self>, handoff: WebSocketH2) -> ProxyResult {
        let WebSocketH2 {
            request,
            uri,
            base,
            permits: upstream_permits,
            activity,
            upstream_wait,
            conn_budget,
            view,
        } = handoff;
        let config = &view.config;
        // The stream slot is the H2 lease: per-connection and global
        // caps, released at stream end (RST_STREAM included).
        let Some(stream_permit) = WsStreamPermit::acquire(&conn_budget, &self) else {
            self.metrics
                .websocket_upgrade(crate::metrics::WsTransport::H2, false);
            return Err(ProxyError::RateLimited);
        };
        let authority = base.authority().ok_or(ProxyError::BadGateway)?.clone();
        let started = std::time::Instant::now();
        let stream = match timeout(
            config.server.upstream_connect_timeout,
            TcpStream::connect(authority.as_str()),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            result => {
                self.metrics
                    .upstream_latency(crate::metrics::UpstreamKind::WebSocket, started.elapsed());
                return match result {
                    Ok(Err(_)) => Err(ProxyError::BadGateway),
                    _ => Err(ProxyError::Timeout),
                };
            }
        };
        let _ = stream.set_nodelay(true);
        // Same fail-closed metrics-listener guard as the h1 tunnel.
        let blocked = config.metrics.enabled.then_some(config.metrics.listen);
        match stream.peer_addr() {
            Ok(peer) if GuardedConnector::is_blocked(blocked, peer) => {
                debug!(%peer, "WebSocket upstream resolved to the metrics listener; refusing");
                self.metrics.upstream_failed();
                return Err(ProxyError::BadGateway);
            }
            Ok(_) => {}
            Err(error) => {
                warn!(%error, "WebSocket upstream has no peer address; refusing the tunnel");
                self.metrics.upstream_failed();
                return Err(ProxyError::BadGateway);
            }
        }
        // https upstream (#17 policy): TLS-wrap before any bytes
        // leave. The handshake shares the connect timeout — a backend
        // that accepts TCP and never completes TLS must not hold the
        // tunnel open. Timeout or failure is connect-class: the
        // upstream never spoke, so it marks down like a refused
        // connect.
        let stream = match timeout(
            config.server.upstream_connect_timeout,
            ws_upstream_tls(stream, &base, &view),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            result => {
                self.metrics
                    .upstream_latency(crate::metrics::UpstreamKind::WebSocket, started.elapsed());
                self.metrics.upstream_failed();
                view.health
                    .mark_down(&base, config.server.upstream_down_cooldown);
                return match result {
                    Ok(Ok(_)) => unreachable!("handled above"),
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(ProxyError::Timeout),
                };
            }
        };
        let (mut sender, connection) =
            match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
                Ok(parts) => parts,
                Err(_) => {
                    self.metrics.upstream_latency(
                        crate::metrics::UpstreamKind::WebSocket,
                        started.elapsed(),
                    );
                    return Err(ProxyError::BadGateway);
                }
            };
        let connection_task = tokio::spawn(async move {
            if let Err(error) = connection.with_upgrades().await {
                debug!(error = %error, "WebSocket upstream connection ended");
            }
        });

        // The H2 stream rides hyper's upgrade mechanism: a successful
        // response fulfills it with the client stream. Take the handle
        // before the request is rebuilt for the upstream.
        let mut request = request;
        let downstream = hyper::upgrade::on(&mut request);
        // Build the h1 handshake: method and target from the config
        // route; Origin, the WS sub-protocol and extension offers, and
        // any auth headers forwarded unchanged; a FRESH key (the h2
        // handshake has none to forward).
        let (mut parts, _body) = request.into_parts();
        let key = fresh_websocket_key();
        parts.method = Method::GET;
        parts.uri = uri;
        parts.headers.remove(HOST);
        parts.headers.insert(
            HOST,
            authority
                .as_str()
                .parse()
                .map_err(|_| ProxyError::BadGateway)?,
        );
        parts.headers.remove(SEC_WEBSOCKET_KEY);
        parts.headers.insert(
            SEC_WEBSOCKET_KEY,
            key.parse().map_err(|_| ProxyError::BadGateway)?,
        );
        parts
            .headers
            .insert(UPGRADE, HeaderValue::from_static("websocket"));
        parts
            .headers
            .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        parts
            .headers
            .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
        let empty: RequestBody = Box::pin(
            Full::new(Bytes::new()).map_err(|never: std::convert::Infallible| match never {}),
        );
        let request = Request::from_parts(parts, empty);
        let response = sender.send_request(request).await;
        self.metrics
            .upstream_latency(crate::metrics::UpstreamKind::WebSocket, started.elapsed());
        let mut response = match response {
            Ok(response) => response,
            Err(error) => {
                connection_task.abort();
                return Err(upstream_request_error(error));
            }
        };
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            self.metrics
                .websocket_upgrade(crate::metrics::WsTransport::H2, false);
            connection_task.abort();
            return Err(ProxyError::BadGateway);
        }
        if !valid_websocket_upgrade(response.headers(), &key) {
            self.metrics
                .websocket_upgrade(crate::metrics::WsTransport::H2, false);
            connection_task.abort();
            return Err(ProxyError::BadGateway);
        }
        self.metrics
            .websocket_upgrade(crate::metrics::WsTransport::H2, true);

        // The bridge: on H2 the stream itself is delivered through
        // hyper's upgrade mechanism once the 200 goes out; from there
        // the pump is byte-for-byte the h1 tunnel.
        let upstream = hyper::upgrade::on(&mut response);
        let idle = config.server.websocket_idle_timeout;
        let lifetime = config.server.websocket_max_lifetime;
        let state = Arc::clone(&self);
        state.active_tunnels.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _stream_permit = stream_permit;
            let _upstream_permits = upstream_permits;
            let _activity = activity;
            // Hold the connection's upstream-wait slot for the life of
            // the stream: an upgraded H2 stream bypasses the request
            // bodies that otherwise mark the connection active, and a
            // WebSocket is legitimately silent for minutes — the
            // stream's own idle/lifetime timers govern it, not the
            // connection idle reaper.
            let _upstream_wait = upstream_wait;
            let _guard = TunnelGuard {
                state: Arc::clone(&state),
            };
            let mut shutdown = state.shutdown.subscribe();
            tokio::select! {
                result = timeout(lifetime, tunnel(downstream, upstream, idle)) => {
                    match result {
                        Ok(Ok(())) => debug!("WebSocket H2 tunnel closed"),
                        Ok(Err(error)) => debug!(error = %error, "WebSocket H2 tunnel ended with an error"),
                        Err(_) => debug!("WebSocket H2 tunnel reached its maximum lifetime"),
                    }
                }
                _ = shutdown.recv() => debug!("WebSocket H2 tunnel closed during shutdown"),
            }
            connection_task.abort();
        });

        // 200, never 101: RFC 8441 answers with an ordinary success
        // status and no content-length; the stream continues as the
        // channel. The upstream's sub-protocol choice rides along;
        // nothing else does.
        let mut builder = Response::builder().status(StatusCode::OK);
        if let Some(protocol) = response.headers().get(SEC_WEBSOCKET_PROTOCOL) {
            builder = builder.header(SEC_WEBSOCKET_PROTOCOL, protocol);
        }
        builder = builder.extension(ProxiedUpstream(authority.to_string()));
        let response = builder
            .body(
                http_body_util::Empty::new()
                    .map_err(|never: std::convert::Infallible| match never {})
                    .boxed(),
            )
            .map_err(|_| ProxyError::BadGateway)?;
        Ok(response)
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown.send(());
    }

    pub fn subscribe_shutdown(&self) -> broadcast::Receiver<()> {
        self.shutdown.subscribe()
    }

    pub async fn wait_for_tunnels(&self) {
        loop {
            let notified = self.tunnel_notify.notified();
            if self.active_tunnels.load(Ordering::Relaxed) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct TunnelGuard {
    state: Arc<AppState>,
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        self.state.active_tunnels.fetch_sub(1, Ordering::Relaxed);
        self.state.tunnel_notify.notify_waiters();
    }
}

impl Site {
    fn route(&self, path: &str) -> Option<&Route> {
        self.routes
            .iter()
            .find(|route| route_matches(&route.config.prefix, path))
    }
}

impl Route {
    fn next_upstream_index(&self) -> usize {
        self.next_upstream.fetch_add(1, Ordering::Relaxed) % self.config.upstreams.len()
    }
}

#[derive(Debug)]
enum ProxyError {
    BadRequest,
    MisdirectedRequest,
    UnknownHost,
    /// The client is banned at this site.
    Banned,
    NotFound,
    Forbidden,
    RateLimited,
    BodyTooLarge,
    BadGateway,
    UpstreamUnavailable,
    Timeout,
}

impl ProxyError {
    fn into_response(self) -> Response<ResponseBody> {
        let status = match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::MisdirectedRequest => StatusCode::MISDIRECTED_REQUEST,
            Self::UnknownHost | Self::NotFound => StatusCode::NOT_FOUND,
            Self::Banned => StatusCode::FORBIDDEN,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::BadGateway => StatusCode::BAD_GATEWAY,
            Self::UpstreamUnavailable => {
                let mut response = empty_response(StatusCode::SERVICE_UNAVAILABLE);
                // Static and cheap: the point is that well-behaved
                // clients back off, not precision about the deadline.
                response.headers_mut().insert(
                    http::header::RETRY_AFTER,
                    http::HeaderValue::from_static("1"),
                );
                return response;
            }
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
        };
        empty_response(status)
    }
}

struct RequestHost {
    name: String,
    authority: String,
}

fn request_host(request: &Request<Incoming>) -> Result<RequestHost, ProxyError> {
    let mut hosts = request.headers().get_all(HOST).iter();
    let host_header = hosts.next();
    if hosts.next().is_some() {
        return Err(ProxyError::BadRequest);
    }
    let host_header = host_header
        .map(|value| value.to_str().map_err(|_| ProxyError::BadRequest))
        .transpose()?;
    let uri_authority = request
        .uri()
        .authority()
        .map(|authority| authority.as_str());
    if let (Some(host), Some(authority)) = (host_header, uri_authority)
        && normalize_authority(host)? != normalize_authority(authority)?
    {
        return Err(ProxyError::BadRequest);
    }
    let authority = host_header
        .or(uri_authority)
        .ok_or(ProxyError::BadRequest)?;
    Ok(RequestHost {
        name: normalize_authority(authority)?,
        authority: authority.to_owned(),
    })
}

fn normalize_authority(value: &str) -> Result<String, ProxyError> {
    let value = value.trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(ProxyError::BadRequest);
    }
    let host = if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']').ok_or(ProxyError::BadRequest)?;
        let suffix = &rest[end + 1..];
        if !suffix.is_empty()
            && (!suffix.starts_with(':')
                || suffix.len() == 1
                || !suffix[1..].bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(ProxyError::BadRequest);
        }
        &rest[..end]
    } else {
        match value.rsplit_once(':') {
            Some((host, port))
                if !host.contains(':')
                    && !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                host
            }
            Some(_) => return Err(ProxyError::BadRequest),
            None => value,
        }
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    // Empty labels (".example.com", "example..com") and "*" must not
    // become routable names — with wildcard sites they would resolve
    // to the wildcard entry.
    if host.is_empty()
        || !host.is_ascii()
        || host.contains('*')
        || host.split('.').any(|label| label.is_empty())
    {
        return Err(ProxyError::BadRequest);
    }
    Ok(host.to_ascii_lowercase())
}

// `trusted_proxies` means "proxies we run that faithfully pass on the
// visitor's address". A host allowed through pf but not listed here reaches
// Rook as itself and cannot claim another identity through any header.
// `cloudflare_ranges` is the subset permitted to speak CF-Connecting-IP on
// the visitor's behalf; the trusted-peer test covers the UNION of both
// lists, so a Cloudflare edge is still walked past in X-Forwarded-For even
// when the operator keeps the two lists separate.
fn verified_client_ip(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted: &[IpNet],
    cloudflare: &[IpNet],
) -> Result<IpAddr, ProxyError> {
    let peer = peer.to_canonical();
    let is_trusted = |ip: IpAddr| {
        trusted
            .iter()
            .chain(cloudflare.iter())
            .any(|network| network.contains(&ip))
    };
    if !is_trusted(peer) {
        return Ok(peer);
    }

    // Peer membership first: a non-Cloudflare peer's CF-Connecting-IP is
    // ignored without being parsed, so junk in that header never turns a
    // legitimate trusted peer's traffic into 400s.
    if cloudflare.iter().any(|network| network.contains(&peer)) {
        let mut cloudflare_header = headers.get_all("cf-connecting-ip").iter();
        if let Some(value) = cloudflare_header.next() {
            if cloudflare_header.next().is_some() {
                return Err(ProxyError::BadRequest);
            }
            return value
                .to_str()
                .map_err(|_| ProxyError::BadRequest)?
                .parse::<IpAddr>()
                .map(|ip| ip.to_canonical())
                .map_err(|_| ProxyError::BadRequest);
        }
    }

    let mut addresses = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let value = value.to_str().map_err(|_| ProxyError::BadRequest)?;
        for part in value.split(',') {
            addresses.push(
                part.trim()
                    .parse::<IpAddr>()
                    .map(|ip| ip.to_canonical())
                    .map_err(|_| ProxyError::BadRequest)?,
            );
        }
    }
    for address in addresses.iter().rev() {
        if !is_trusted(*address) {
            return Ok(*address);
        }
    }
    Ok(peer)
}

/// Per-connection budget of concurrent WebSocket streams (#16): one
/// H2 connection can carry a hundred streams, so WebSocket capacity is
/// capped per stream — per connection AND server-wide — and released
/// at stream end, including on RST_STREAM.
#[derive(Clone)]
pub struct WsConnBudget(pub Arc<AtomicUsize>);

/// The most WebSocket streams one connection may hold at once. H1
/// upgrades are bounded by the connection limit itself; H2 is not, so
/// this is the H2 WebSocket shape's bound.
const MAX_WS_STREAMS_PER_CONN: usize = 8;
/// Server-wide cap on concurrent H2 WebSocket streams, independent of
/// the plain connection limit (an H2 connection is one connection
/// however many streams it carries).
const MAX_WS_STREAMS_GLOBAL: usize = 1024;

/// A held H2 WebSocket stream slot (per-connection + global). Drop
/// releases both: stream end, teardown, and refusal paths all return
/// the capacity here.
struct WsStreamPermit {
    conn: Arc<AtomicUsize>,
    state: Arc<AppState>,
}

impl WsStreamPermit {
    fn acquire(conn: &WsConnBudget, state: &Arc<AppState>) -> Option<Self> {
        if !try_increment(&state.ws_streams, MAX_WS_STREAMS_GLOBAL) {
            return None;
        }
        if !try_increment(&conn.0, MAX_WS_STREAMS_PER_CONN) {
            state.ws_streams.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self {
            conn: Arc::clone(&conn.0),
            state: Arc::clone(state),
        })
    }
}

/// CAS a counter up to a cap; false when the cap is reached.
fn try_increment(counter: &AtomicUsize, max: usize) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current >= max {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

impl Drop for WsStreamPermit {
    fn drop(&mut self) {
        self.conn.fetch_sub(1, Ordering::Relaxed);
        self.state.ws_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The H2 extended-CONNECT handoff (#16).
struct WebSocketH2 {
    request: Request<Incoming>,
    /// The normalised config-route target — the same `upstream_uri`
    /// the h1 path sends; rook and the upstream never disagree on an
    /// authorised path.
    uri: Uri,
    base: Uri,
    permits: UpstreamPermits,
    activity: Option<ActivityGuard>,
    upstream_wait: Option<UpstreamWaitGuard>,
    conn_budget: WsConnBudget,
    /// The config snapshot this request runs under (#14).
    view: Arc<ConfigView>,
}

/// The RFC 8441 handshake checks: version 13 and the origin allowlist.
/// No key exists on H2 (the stream itself is the channel, RFC 8441
/// §5); the method was checked at the gate.
fn validate_websocket_h2(
    request: &Request<Incoming>,
    route: &RouteConfig,
) -> Result<(), ProxyError> {
    if request
        .headers()
        .get(SEC_WEBSOCKET_VERSION)
        .and_then(|value| value.to_str().ok())
        != Some("13")
    {
        return Err(ProxyError::BadRequest);
    }
    websocket_origin_allowed(request, route)
}

/// The origin allowlist, shared by both transports.
fn websocket_origin_allowed(
    request: &Request<Incoming>,
    route: &RouteConfig,
) -> Result<(), ProxyError> {
    if !route.origins.is_empty() {
        let origin = request
            .headers()
            .get("origin")
            .and_then(|value| value.to_str().ok());
        if !origin.is_some_and(|origin| route.origins.iter().any(|allowed| allowed == origin)) {
            return Err(ProxyError::Forbidden);
        }
    }
    Ok(())
}

fn websocket_upgrade(request: &Request<Incoming>) -> Result<bool, ProxyError> {
    let connection_upgrade = connection_has_upgrade(request.headers());
    let upgrade = request.headers().get(UPGRADE);
    if upgrade.is_some() || connection_upgrade {
        let websocket = connection_upgrade
            && upgrade
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
        if !websocket {
            return Err(ProxyError::BadRequest);
        }
        return Ok(true);
    }
    Ok(false)
}

fn connection_has_upgrade(headers: &HeaderMap) -> bool {
    headers.get_all(CONNECTION).iter().any(|value| {
        value.to_str().ok().is_some_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
}

fn validate_websocket(request: &Request<Incoming>, route: &RouteConfig) -> Result<(), ProxyError> {
    if request.method() != Method::GET
        || request
            .headers()
            .get(SEC_WEBSOCKET_VERSION)
            .and_then(|value| value.to_str().ok())
            != Some("13")
    {
        return Err(ProxyError::BadRequest);
    }
    let valid_key = request
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| BASE64.decode(value).ok())
        .is_some_and(|key| key.len() == 16);
    if !valid_key {
        return Err(ProxyError::BadRequest);
    }
    websocket_origin_allowed(request, route)
}

fn prepare_request(
    request: Request<Incoming>,
    preparation: RequestPreparation,
) -> Result<(Request<RequestBody>, UploadTracker), ProxyError> {
    let RequestPreparation {
        uri,
        host,
        client_ip,
        websocket,
        max_body,
        idle,
        upload_activity,
    } = preparation;
    let secure = request
        .extensions()
        .get::<RequestScheme>()
        .is_some_and(|scheme| *scheme == RequestScheme::Https);
    let (mut parts, body) = request.into_parts();
    let cookies: Vec<_> = parts.headers.get_all(COOKIE).iter().collect();
    if cookies.len() > 1 {
        let mut joined = Vec::new();
        for (index, value) in cookies.iter().enumerate() {
            if index > 0 {
                joined.extend_from_slice(b"; ");
            }
            joined.extend_from_slice(value.as_bytes());
        }
        parts.headers.insert(
            COOKIE,
            HeaderValue::from_bytes(&joined).map_err(|_| ProxyError::BadRequest)?,
        );
    }
    let mut connection_headers = Vec::new();
    for value in parts.headers.get_all(CONNECTION) {
        let value = value.to_str().map_err(|_| ProxyError::BadRequest)?;
        for name in value.split(',') {
            if let Ok(name) = HeaderName::from_bytes(name.trim().as_bytes()) {
                connection_headers.push(name);
            }
        }
    }
    for name in &connection_headers {
        if (websocket && (*name == CONNECTION || *name == UPGRADE)) || protected_header(name) {
            continue;
        }
        parts.headers.remove(name);
    }
    for name in HOP_BY_HOP {
        if websocket && (*name == "connection" || *name == "upgrade") {
            continue;
        }
        parts.headers.remove(*name);
    }
    for name in FORWARDED {
        parts.headers.remove(*name);
    }
    let forwarded_headers: Vec<_> = parts
        .headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-forwarded-"))
        .cloned()
        .collect();
    for name in forwarded_headers {
        parts.headers.remove(name);
    }
    let ip = HeaderValue::from_str(&client_ip.to_string()).map_err(|_| ProxyError::BadRequest)?;
    parts.headers.insert("x-real-ip", ip.clone());
    parts.headers.insert("x-forwarded-for", ip);
    parts.headers.insert(
        "x-forwarded-proto",
        HeaderValue::from_static(if secure { "https" } else { "http" }),
    );
    parts.headers.insert(
        HOST,
        HeaderValue::from_str(&host).map_err(|_| ProxyError::BadRequest)?,
    );
    parts.uri = uri;
    parts.version = http::Version::HTTP_11;
    let limit = usize::try_from(max_body).unwrap_or(usize::MAX);
    let tracker = UploadTracker::new(body.is_end_stream());
    let mut idle_body =
        IdleBody::new(Limited::new(body, limit), idle).with_upload_tracker(tracker.clone());
    if let Some(upload_activity) = upload_activity {
        idle_body = idle_body.with_activity(upload_activity);
    }
    let body: RequestBody = Box::pin(idle_body);
    Ok((Request::from_parts(parts, body), tracker))
}

fn protected_header(name: &HeaderName) -> bool {
    *name == HOST
        || *name == CONTENT_LENGTH
        || matches!(
            name.as_str(),
            "authorization"
                | "cookie"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-protocol"
                | "sec-websocket-extensions"
        )
}

/// Errors from the pooled client: a connect failure is the upstream
/// refusing load — answer 503 with Retry-After so overload reads as a
/// refusal, not a failure (Thomas, saturation window 2026-11-13).
/// Errors after the request was accepted stay 502.
fn upstream_client_error(error: ClientError) -> ProxyError {
    if error.is_connect() {
        // A TLS failure against an https upstream (verification, wrong
        // name, expired, version floor) is Bad Gateway — the upstream
        // answered but its identity is unusable — not 503 Unavailable
        // (#17). There is never a plaintext fallback.
        let mut source: Option<&(dyn std::error::Error + 'static)> =
            std::error::Error::source(&error);
        while let Some(cause) = source {
            if cause.downcast_ref::<UpstreamTlsError>().is_some() {
                debug!(error = %error, "upstream TLS verification failed");
                return ProxyError::BadGateway;
            }
            source = cause.source();
        }
        debug!(error = %error, "upstream refused the connection");
        return ProxyError::UpstreamUnavailable;
    }
    upstream_request_error(error)
}

/// May this request be replayed once if the pooled connection turns out
/// to be dead? Only a safe method with no body: GET/HEAD/OPTIONS carry
/// no side effect, and an empty body means nothing is lost with the
/// consumed request. The method exclusion is pinned by unit tests —
/// Harry's M1: with only the e2e pair, a refactor to "any method with an
/// empty body" would replay POSTs and stay green.
fn retryable_seed(method: &http::Method, body_exact: Option<u64>) -> bool {
    matches!(
        *method,
        http::Method::GET | http::Method::HEAD | http::Method::OPTIONS
    ) && body_exact == Some(0)
}

/// Is this error the "pooled connection was already dead" race? Retryable
/// means: a connection-level failure where no response bytes arrived —
/// `is_closed` / `is_incomplete_message` from hyper, or an io reset/
/// broken-pipe underneath (measured on the n2 window 2026-11-14:
/// SendRequest wrapping `ECONNRESET`). Two exclusions carry the load
/// (Harry): a connect error is the upstream refusing, which maps to 503
/// and is never this race; and a timeout means the upstream may have the
/// request and still be working on it, so retrying doubles the load on a
/// struggling upstream — never retry a timeout.
fn retryable_stale_connection(error: &ClientError) -> bool {
    if error.is_connect() {
        return false;
    }
    let mut source = std::error::Error::source(error);
    while let Some(error) = source {
        if let Some(hyper_error) = error.downcast_ref::<hyper::Error>()
            && (hyper_error.is_closed() || hyper_error.is_incomplete_message())
        {
            return true;
        }
        if let Some(io_error) = error.downcast_ref::<std::io::Error>() {
            match io_error.kind() {
                std::io::ErrorKind::TimedOut => return false,
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::NotConnected => return true,
                _ => {}
            }
        }
        source = error.source();
    }
    false
}

fn upstream_request_error(error: impl std::error::Error) -> ProxyError {
    debug!(error = %error, "upstream request failed");
    let mut source = std::error::Error::source(&error);
    while let Some(error) = source {
        if let Some(hyper_error) = error.downcast_ref::<hyper::Error>() {
            // Diagnostic only (Thomas, before any 502 may be published):
            // which hyper kind produced a post-accept failure. Control
            // flow below still maps by io::ErrorKind.
            debug!(
                canceled = hyper_error.is_canceled(),
                closed = hyper_error.is_closed(),
                incomplete = hyper_error.is_incomplete_message(),
                timeout = hyper_error.is_timeout(),
                "post-accept upstream error kind"
            );
        }
        // Full chain: SendRequest with all flags false tells us nothing
        // without the io error underneath.
        debug!(chain = %format!("{error:?}"), "post-accept source level");
        // A streamed body tripping the size cap surfaces mid-send as
        // http-body's LengthLimitError: that is the client's 413, not
        // the upstream's 502.
        if error.is::<http_body_util::LengthLimitError>() {
            return ProxyError::BodyTooLarge;
        }
        if let Some(error) = error.downcast_ref::<std::io::Error>() {
            if error.kind() == std::io::ErrorKind::TimedOut {
                return ProxyError::Timeout;
            }
            // The early-answer race: the upstream responded and closed
            // while the body was still streaming, and the close (RST on
            // unread data) won against its own response on the wire. The
            // client gets a 502 — the same answer Caddy gives here —
            // and this is the one post-accept failure an operator needs
            // at info, because it means the upstream never saw the whole
            // request (found behind a CDN, 2026-12-06).
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) {
                info!(
                    error = %error,
                    "upstream closed while the request body was in flight"
                );
            }
        }
        source = error.source();
    }
    ProxyError::BadGateway
}

async fn with_upload_timeout<F, T>(
    tracker: &UploadTracker,
    duration: Duration,
    idle: Duration,
    future: F,
) -> Result<T, ProxyError>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(future);
    tokio::select! {
        result = future => Ok(result),
        _ = tracker.wait_for_timeout(duration) => Err(ProxyError::Timeout),
        _ = async {
            if tracker.wait_for_idle_timeout(idle).await.is_ok() {
                std::future::pending::<()>().await
            }
        } => Err(ProxyError::Timeout),
    }
}

async fn tunnel(
    downstream: hyper::upgrade::OnUpgrade,
    upstream: hyper::upgrade::OnUpgrade,
    idle: Duration,
) -> Result<(), BoxError> {
    let (downstream, upstream) = tokio::try_join!(downstream, upstream)?;
    let (downstream_read, downstream_write) = tokio::io::split(TokioIo::new(downstream));
    let (upstream_read, upstream_write) = tokio::io::split(TokioIo::new(upstream));
    let client_to_upstream = copy_with_idle(downstream_read, upstream_write, idle);
    let upstream_to_client = copy_with_idle(upstream_read, downstream_write, idle);
    let _ = tokio::join!(client_to_upstream, upstream_to_client);
    Ok(())
}

/// A fresh 128-bit value, base64'd: the h1 handshake key rook
/// generates for an H2-originated WebSocket (RFC 8441 has no key to
/// forward). The key is OURS — rook generates it and verifies the 101
/// accept against it — so the property that matters is uniqueness (a
/// confused cache or wrong server must never match), not secrecy
/// (RFC 6455 §4.1). A process-boot salt (OS-random via RandomState)
/// mixed with time and a per-process counter gives a fresh value per
/// attempt, portably and without unsafe.
fn fresh_websocket_key() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static SALT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let salt = *SALT.get_or_init(|| {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(std::process::id().into());
        hasher.finish()
    });
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut bytes = [0u8; 16];
    for (half, seed) in bytes
        .chunks_mut(8)
        .zip([salt ^ nanos, salt.rotate_left(32) ^ counter])
    {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(seed ^ counter);
        half.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    BASE64.encode(bytes)
}

async fn copy_with_idle<R, W>(mut reader: R, mut writer: W, idle: Duration) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0; 16 * 1024];
    loop {
        let read = timeout(idle, reader.read(&mut buffer)).await??;
        if read == 0 {
            writer.shutdown().await?;
            return Ok(());
        }
        timeout(idle, writer.write_all(&buffer[..read])).await??;
    }
}

fn request_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

fn valid_websocket_upgrade(headers: &HeaderMap, key: &str) -> bool {
    let connection_valid = connection_has_upgrade(headers);
    let upgrade_valid = headers
        .get(UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    let expected = BASE64.encode(Sha1::digest(format!("{key}{WEBSOCKET_MAGIC}").as_bytes()));
    let accept_valid = headers
        .get(SEC_WEBSOCKET_ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == expected);
    connection_valid && upgrade_valid && accept_valid
}

fn map_response(
    response: Response<Incoming>,
    downstream_version: http::Version,
    idle: Duration,
    upstream_permits: Option<UpstreamPermits>,
    activity: Option<ActivityGuard>,
    preserve_upstream: &[http::HeaderName],
) -> Response<ResponseBody> {
    let (mut parts, body) = response.into_parts();
    parts.version = downstream_version;
    // Disclosure headers come off every response, including a 101: they
    // are not framing, so the switching-protocols exception below does
    // not cover them. A site only keeps the ones it explicitly named.
    for name in DISCLOSURE_HEADERS {
        if !preserve_upstream.iter().any(|keep| keep.as_str() == *name) {
            parts.headers.remove(*name);
        }
    }
    if parts.status != StatusCode::SWITCHING_PROTOCOLS {
        let mut connection_headers = Vec::new();
        for value in parts.headers.get_all(CONNECTION) {
            if let Ok(value) = value.to_str() {
                for name in value.split(',') {
                    if let Ok(name) = HeaderName::from_bytes(name.trim().as_bytes()) {
                        connection_headers.push(name);
                    }
                }
            }
        }
        for name in &connection_headers {
            if !protected_header(name) {
                parts.headers.remove(name);
            }
        }
        for name in HOP_BY_HOP {
            parts.headers.remove(*name);
        }
        let underscore_headers: Vec<_> = parts
            .headers
            .keys()
            .filter(|name| name.as_str().contains('_'))
            .cloned()
            .collect();
        for name in underscore_headers {
            parts.headers.remove(name);
        }
    }
    let body = IdleBody::new(body, idle);
    let body = match upstream_permits {
        Some(permits) => body
            .with_upstream_permit(permits._global)
            .with_client_upstream_permit(permits._client),
        None => body,
    };
    let body = match activity {
        Some(activity) => body.with_activity(activity),
        None => body,
    };
    Response::from_parts(parts, body.map_err(Into::into).boxed())
}

fn apply_hsts(response: &mut Response<ResponseBody>, config: &Config) {
    let server = &config.server;
    if server.hsts_max_age == 0 || response.headers().contains_key("strict-transport-security") {
        return;
    }
    let mut value = format!("max-age={}", server.hsts_max_age);
    if server.hsts_include_subdomains {
        value.push_str("; includeSubDomains");
    }
    if server.hsts_preload {
        value.push_str("; preload");
    }
    if let Ok(value) = HeaderValue::from_str(&value) {
        response
            .headers_mut()
            .insert("strict-transport-security", value);
    }
}

fn https_redirect(
    host: &str,
    path: &str,
    query: Option<&str>,
    port: u16,
) -> Response<ResponseBody> {
    let authority = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let mut target = format!("https://{authority}{path}");
    if let Some(query) = query {
        target.push('?');
        target.push_str(query);
    }
    let mut response = empty_response(StatusCode::PERMANENT_REDIRECT);
    if let Ok(location) = HeaderValue::from_str(&target) {
        response.headers_mut().insert("location", location);
    }
    response
}

fn text_response(status: StatusCode, text: String) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from(text))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("static response is valid")
}

pub fn empty_response(status: StatusCode) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("static response is valid")
}

#[cfg(test)]
mod retry_seed_tests {
    use super::retryable_seed;

    #[test]
    fn safe_methods_with_empty_body_are_retryable() {
        for method in [http::Method::GET, http::Method::HEAD, http::Method::OPTIONS] {
            assert!(retryable_seed(&method, Some(0)), "{method} with empty body");
        }
    }

    #[test]
    fn writes_are_never_retryable_even_with_empty_body() {
        // Harry's M1: the method exclusion must pin on its own — a
        // refactor to "any method with an empty body" would replay POSTs.
        for method in [
            http::Method::POST,
            http::Method::PUT,
            http::Method::PATCH,
            http::Method::DELETE,
        ] {
            assert!(
                !retryable_seed(&method, Some(0)),
                "{method} with empty body"
            );
        }
    }

    #[test]
    fn a_body_or_unknown_length_is_never_retryable() {
        assert!(!retryable_seed(&http::Method::GET, Some(5)));
        assert!(!retryable_seed(&http::Method::GET, None));
    }
}

#[cfg(test)]
mod early_answer_tests {
    use super::*;

    #[test]
    fn head_scan_arms_on_a_final_status_line() {
        assert!(matches!(
            evaluate_head_scan(b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n"),
            ScanVerdict::Armed
        ));
    }

    #[test]
    fn head_scan_skips_interim_1xx_heads() {
        let bytes = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
        assert!(matches!(evaluate_head_scan(bytes), ScanVerdict::Armed));
        // Without the skip, arming would happen at the 100: the
        // scanner must not see a final head before it.
        let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
        assert!(matches!(evaluate_head_scan(interim), ScanVerdict::NeedMore));
    }

    #[test]
    fn head_scan_ignores_non_status_lines() {
        assert!(matches!(
            evaluate_head_scan(b"garbage HTTP/1.1-not-a-status\r\nmore bytes"),
            ScanVerdict::NeedMore
        ));
    }

    #[test]
    fn request_head_detection() {
        assert!(looks_like_request_head(
            b"POST /upload HTTP/1.1\r\nHost: x\r\n\r\n"
        ));
        assert!(looks_like_request_head(b"GET /x HTTP/1.1\r\n"));
        // RFC 9110 token method, and the four target forms.
        assert!(looks_like_request_head(b"M-SEARCH /x HTTP/1.1\r\n"));
        assert!(looks_like_request_head(b"OPTIONS * HTTP/1.1\r\n"));
        assert!(looks_like_request_head(
            b"GET http://example.com/x HTTP/1.1\r\n"
        ));
        assert!(looks_like_request_head(
            b"CONNECT example.com:443 HTTP/1.1\r\n"
        ));
        assert!(!looks_like_request_head(b"HTTP/1.1 200 OK\r\n"));
        assert!(!looks_like_request_head(b"\x00\x01binary upload bytes"));
        assert!(!looks_like_request_head(b"POST no version\r\n"));
        // A target form outside the four is not a request head.
        assert!(!looks_like_request_head(b"GET plainword HTTP/1.1\r\n"));
    }

    #[test]
    fn reset_requires_armed_and_a_request_head() {
        assert!(reset_for_request_head(true, false, b"GET /x HTTP/1.1\r\n"));
        assert!(reset_for_request_head(
            false,
            true,
            b"POST /x HTTP/1.1\r\n\r\n"
        ));
        assert!(!reset_for_request_head(
            false,
            false,
            b"GET /x HTTP/1.1\r\n"
        ));
        assert!(!reset_for_request_head(true, false, b"upload body bytes"));
    }

    const ONE_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const TWO_RESPONSES: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    struct ScriptedIo {
        response: std::io::Cursor<Vec<u8>>,
        writes: usize,
        fail_second_write: bool,
        first_response_ready: bool,
        second_response_ready: bool,
        read_waker: Option<std::task::Waker>,
    }

    impl ScriptedIo {
        fn new(connection: usize) -> Self {
            Self {
                response: std::io::Cursor::new(if connection == 0 {
                    TWO_RESPONSES.to_vec()
                } else {
                    ONE_RESPONSE.to_vec()
                }),
                writes: 0,
                fail_second_write: connection == 0,
                first_response_ready: false,
                second_response_ready: connection != 0,
                read_waker: None,
            }
        }
    }

    impl AsyncRead for ScriptedIo {
        fn poll_read(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let position = this.response.position() as usize;
            let response = this.response.get_ref();
            let available = if !this.first_response_ready {
                0
            } else if this.second_response_ready {
                response.len()
            } else {
                ONE_RESPONSE.len()
            };
            let count = buffer.remaining().min(available.saturating_sub(position));
            if count > 0 {
                buffer.put_slice(&response[position..position + count]);
                this.response.set_position((position + count) as u64);
            } else if position < response.len() {
                this.read_waker = Some(context.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptedIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            let write = this.writes;
            this.writes += 1;
            if write == 0 {
                this.first_response_ready = true;
                if let Some(waker) = this.read_waker.take() {
                    waker.wake();
                }
            }
            if this.fail_second_write && write == 1 {
                this.second_response_ready = true;
                if let Some(waker) = this.read_waker.take() {
                    waker.wake();
                }
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "scripted pooled write failure",
                )));
            }
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl hyper_util::client::legacy::connect::Connection for EarlyAnswerIo<ScriptedIo> {
        fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
            hyper_util::client::legacy::connect::Connected::new()
        }
    }

    #[derive(Clone)]
    struct ScriptedConnector {
        connections: Arc<AtomicUsize>,
    }

    impl tower_service::Service<Uri> for ScriptedConnector {
        type Response = TokioIo<EarlyAnswerIo<ScriptedIo>>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _uri: Uri) -> Self::Future {
            let connection = self.connections.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(TokioIo::new(EarlyAnswerIo::new(ScriptedIo::new(
                connection,
            )))))
        }
    }

    #[tokio::test]
    async fn pooled_requests_rearm_early_answer_write_handling() {
        let connections = Arc::new(AtomicUsize::new(0));
        let client: Client<ScriptedConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
            .build(ScriptedConnector {
                connections: Arc::clone(&connections),
            });

        let request = |path: &str| {
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://scripted{path}"))
                .body(Full::new(Bytes::new()))
                .unwrap()
        };

        let response = client.request(request("/first")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap();
        assert!(body.to_bytes().is_empty());

        let error = client
            .request(request("/second"))
            .await
            .expect_err("the pooled write failure must not be swallowed");
        assert!(format!("{error:?}").contains("BrokenPipe"));

        let response = client.request(request("/second")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap();
        assert!(body.to_bytes().is_empty());
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }
}

#[cfg(test)]
mod reload_carry_tests {
    //! #14: a reload must not reset live strike/ban state when the
    //! site's strike rules are unchanged; a rules change rebuilds the
    //! tracker (state resets — logged by the orchestrator).
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    fn config_with_strike_threshold(threshold: u32) -> Config {
        Config::parse(&format!(
            "[[sites]]\nhosts = ['example.com']\n[sites.strikes]\nenabled = true\nlog_only = false\nthreshold = {threshold}\nwindow_secs = 60\nban_secs = 300\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n"
        ))
        .unwrap()
    }

    fn metrics() -> crate::metrics::Metrics {
        crate::metrics::Metrics::with_access_log_dropped(Arc::new(AtomicU64::new(0)))
    }

    fn banned_client(view: &ConfigView) -> std::net::IpAddr {
        let site = view.sites.get("example.com").unwrap();
        let tracker = site.strikes.clone().expect("strikes enabled");
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        // threshold = 1: one strike bans.
        tracker.strike(ip, crate::strike::StrikeReason::MalformedRequest);
        assert!(tracker.is_banned(ip), "client banned before the reload");
        ip
    }

    #[test]
    fn a_reload_with_unchanged_strike_rules_keeps_the_ban() {
        let metrics = metrics();
        let view =
            ConfigView::build(Arc::new(config_with_strike_threshold(1)), &metrics, None).unwrap();
        let ip = banned_client(&view);

        let reloaded = ConfigView::build_for_reload(
            Arc::new(config_with_strike_threshold(1)),
            &metrics,
            &view,
        )
        .unwrap();
        let tracker = reloaded
            .sites
            .get("example.com")
            .unwrap()
            .strikes
            .as_ref()
            .unwrap();
        assert!(
            tracker.is_banned(ip),
            "a routine reload must not unban a banned client"
        );
    }

    #[test]
    fn a_reload_with_changed_strike_rules_rebuilds_the_tracker() {
        let metrics = metrics();
        let view =
            ConfigView::build(Arc::new(config_with_strike_threshold(1)), &metrics, None).unwrap();
        let ip = banned_client(&view);

        let reloaded = ConfigView::build_for_reload(
            Arc::new(config_with_strike_threshold(5)),
            &metrics,
            &view,
        )
        .unwrap();
        let tracker = reloaded
            .sites
            .get("example.com")
            .unwrap()
            .strikes
            .as_ref()
            .unwrap();
        assert!(
            !tracker.is_banned(ip),
            "changed strike rules rebuild the tracker: state resets"
        );
    }
}
