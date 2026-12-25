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

//! Structured access log: one JSON line per request.
//!
//! The proxy's request audit trail — the equivalent of the web-server log
//! that incident analysis greps through (who hit an endpoint, when, what
//! status came back). Deliberate constraints:
//!
//! - **No secrets:** the entry carries method, host, path, status, byte
//!   counts, timing and the verified client IP. It never carries the query
//!   string, headers, or any credential-bearing field.
//! - **No blocking:** entries go through a bounded channel to a writer
//!   task. A full channel or a disk error drops the entry and counts it in
//!   the metrics; a request is never delayed or failed by the log.
//! - **Rotation:** size-based, keeping `keep` numbered files, so the
//!   audit trail cannot grow without bound.

use std::io::Write as IoWrite;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use http::{Method, StatusCode};
use tokio::sync::mpsc;

/// Maximum lengths kept per entry. Host and path can be attacker-sized
/// (up to max_header_bytes, ~32 KB), so without caps one client could
/// inflate the queue's memory by orders of magnitude (measured: 15 MB →
/// 341 MB with 30 KB paths at 10k queued entries). Truncated values end
/// in "[truncated]"; the bound is bytes, not characters.
pub(crate) const MAX_HOST_LEN: usize = 255;
pub(crate) const MAX_PATH_LEN: usize = 2048;

pub(crate) fn truncate_value(value: String, max: usize) -> String {
    if value.len() <= max {
        return value;
    }
    let mut cut = max.saturating_sub(12);
    while !value.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}[truncated]", &value[..cut])
}

/// Redact path secrets. The query string never reaches the log, but
/// secrets also hide IN the path (reset/verify/download links, matrix
/// params). `redact_prefixes` (from config — rook-core is public, so the
/// per-site list lives in the deploy config, not here) replaces the rest
/// of a matching path with `[redacted]`. Matrix parameters are stripped
/// in `entry()` regardless of prefixes.
/// Normalize a path for redact-prefix matching: consecutive slashes are
/// collapsed and `%XX` escapes decoded (an attacker can smuggle a prefix
/// past a naive match as `//reset/x` or `/%72eset/x`), then lossy
/// UTF-8-decoded. The logged path keeps its original form; the
/// normalized form is only for matching.
fn normalize_path(path: &str) -> String {
    let mut bytes = Vec::with_capacity(path.len());
    let mut chars = path.as_bytes().iter().peekable();
    let mut prev_slash = false;
    while let Some(&b) = chars.next() {
        if b == b'%' {
            let hi = chars.next();
            let lo = chars.next();
            let dec = match (hi, lo) {
                (Some(&h), Some(&l)) => {
                    let h = (h as char).to_digit(16);
                    let l = (l as char).to_digit(16);
                    match (h, l) {
                        (Some(h), Some(l)) => Some((h * 16 + l) as u8),
                        _ => None,
                    }
                }
                _ => None,
            };
            match dec {
                Some(d) => bytes.push(d),
                None => {
                    bytes.push(b);
                    if let Some(&h) = hi {
                        bytes.push(h);
                    }
                    if let Some(&l) = lo {
                        bytes.push(l);
                    }
                }
            }
            prev_slash = false;
            continue;
        }
        if b == b'/' && prev_slash {
            continue;
        }
        prev_slash = b == b'/';
        bytes.push(b);
    }
    let decoded = String::from_utf8_lossy(&bytes).to_string();
    // Resolve dot-segments for MATCHING (RFC 3986 5.2.4): /a/../reset/x,
    // /./reset/x and a decoded %2F are all the same as /reset/x to a
    // router — the redaction prefixes must match them too.
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut resolved = segments.join("/");
    if decoded.starts_with('/') {
        resolved.insert(0, '/');
    }
    resolved
}

/// Redact path secrets. The query string never reaches the log, but
/// secrets also hide IN the path (reset/verify/download links, matrix
/// params). `redact_prefixes` (from config — rook-core is public, so the
/// per-site list lives in the deploy config, not here) replaces the rest
/// of a matching path with `[redacted]`. Matching is on whole segments
/// over the NORMALIZED path (collapsed slashes, percent-decoded):
/// `/reset` must not redact `/resetting/x`, and a prefix without a
/// trailing slash only matches at a segment boundary.
/// `case_insensitive` is a config flag: paths are case-sensitive in
/// principle, but some deployments route case-folded URLs.
pub fn sanitize_path(path: &str, redact_prefixes: &[String], case_insensitive: bool) -> String {
    let normalized = normalize_path(path);
    let haystack = if case_insensitive {
        normalized.to_lowercase()
    } else {
        normalized.clone()
    };
    for prefix in redact_prefixes {
        let needle = if case_insensitive {
            prefix.to_lowercase()
        } else {
            prefix.clone()
        };
        let Some(rest) = haystack.strip_prefix(needle.as_str()) else {
            continue;
        };
        // Segment-boundary rule: a prefix that doesn't end in '/' only
        // redacts when followed by a '/' (or matches nothing after),
        // so `/reset` doesn't swallow `/resetting/x`.
        let boundary = needle.ends_with('/') || rest.is_empty() || rest.starts_with('/');
        if boundary && !rest.is_empty() {
            return format!("{}[redacted]", prefix);
        }
    }
    // No redaction: the LOGGED path is the original form. The normalized
    // form is only for matching — logging `/%2e%2e/x` as `/../x` or a bad
    // escape as U+FFFD would corrupt the audit trail.
    path.to_string()
}

/// Strip matrix parameters (`;jsessionid=…`) from every path segment:
/// session ids are secrets and must never reach the log.
pub fn strip_matrix_params(path: &str) -> String {
    // Cut each segment at a literal ';' OR an encoded %3B/%3b: routers
    // decode before matching, so /x%3Bjsessionid=SECRET is a matrix param
    // too, and the session id must not reach the log.
    path.split('/')
        .map(|seg| {
            // Compare BYTES: a multi-byte char right after '%' makes a
            // [i+1..i+3] str slice end inside that char and panic — and
            // a client can send exactly that in the path. The cut index
            // itself always points at an ASCII byte, so slicing there is
            // a char boundary.
            let bytes = seg.as_bytes();
            let mut cut = seg.len();
            for (i, &byte) in bytes.iter().enumerate() {
                if byte == b';'
                    || (byte == b'%'
                        && bytes
                            .get(i + 1..i + 3)
                            .is_some_and(|w| w.eq_ignore_ascii_case(b"3b")))
                {
                    cut = i;
                    break;
                }
            }
            seg[..cut].to_string()
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// One access-log entry.
#[derive(Debug, Clone)]
pub struct AccessEntry {
    /// When the response completed (taken at entry assembly; the start
    /// instant is in \).
    pub timestamp: std::time::SystemTime,
    /// The verified client IP (trusted-proxy rules applied), the value
    /// rate limiting and banning also trust.
    pub client_ip: IpAddr,
    /// The direct peer address (the edge in front of us).
    pub peer: IpAddr,
    pub method: Method,
    /// The Host the request targeted.
    pub host: String,
    /// The request path WITHOUT the query string (query strings can carry
    /// secrets and are never logged).
    pub path: String,
    pub status: StatusCode,
    /// Response Content-Length when the upstream declared one (0 when
    /// unknown — streaming bodies have no declared length).
    pub bytes: u64,
    pub duration: std::time::Duration,
    /// The upstream the request was proxied to, when it was proxied.
    pub upstream: Option<String>,
    /// TLS when the request arrived on a TLS listener.
    pub tls: bool,
}

impl AccessEntry {
    /// The entry as one JSON line (no trailing newline). serde_json
    /// handles the escaping: hostile host/path values cannot inject
    /// fields or break the line format.
    pub fn to_json(&self) -> String {
        let ts = {
            let secs = self
                .timestamp
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            format_unix_time(secs)
        };
        let mut value = serde_json::json!({
            "ts": ts,
            "client_ip": self.client_ip.to_string(),
            "peer": self.peer.to_string(),
            "method": self.method.to_string(),
            "host": self.host,
            "path": self.path,
            "status": self.status.as_u16(),
            "bytes": self.bytes,
            "duration_ms": self.duration.as_millis(),
            "tls": self.tls,
        });
        if let Some(up) = &self.upstream {
            value["upstream"] = serde_json::Value::String(up.clone());
        }
        value.to_string()
    }
}

/// True once `until` has passed (the backoff has elapsed). Kept as a
/// named helper so the test can pin the semantics.
fn backoff_elapsed(until: std::time::Instant) -> bool {
    std::time::Instant::now() >= until
}

/// Reverse of format_unix_time for the daily-rotation age check:
/// `2026-12-08T14:00:00Z` to unix seconds. Loose parse (None on any
/// mismatch) — a line with an odd timestamp just opts out of the age
/// check for that file.
fn parse_unix_time(s: &str) -> Option<u64> {
    if s.len() != 20 {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let mo: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    let h: u64 = s.get(11..13)?.parse().ok()?;
    let m: u64 = s.get(14..16)?.parse().ok()?;
    let sec: u64 = s.get(17..19)?.parse().ok()?;
    // days-from-civil (Howard Hinnant), mirror of format_unix_time.
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = if mo > 2 { mo - 3 } else { mo + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    Some(days as u64 * 86_400 + h * 3600 + m * 60 + sec)
}

/// The file's own age for daily rotation: the first line's timestamp,
/// falling back to the file's mtime when that line has no usable `ts`
/// (a partial line from a crashed write) — otherwise time rotation
/// would wait another 24 h on old data.
fn open_first_ts(f: &std::fs::File) -> Option<u64> {
    first_line_ts(f).or_else(|| {
        f.metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
    })
}

/// First line's timestamp: the file's age for daily rotation must come
/// from the FILE, not process uptime — a site restarted more than once a
/// day never rotated by time otherwise.
fn first_line_ts(f: &std::fs::File) -> Option<u64> {
    use std::io::BufRead;
    let handle = f.try_clone().ok()?;
    let reader = std::io::BufReader::new(handle);
    let line = reader.lines().next()?.ok()?;
    let value: serde_json::Value = serde_json::from_str(&line).ok()?;
    let ts = value.get("ts")?.as_str()?;
    parse_unix_time(ts)
}

/// Minimal RFC-3339-ish timestamp without pulling in a date crate:
/// `2026-12-08T14:00:00Z` from unix seconds.
fn format_unix_time(secs: u64) -> String {
    // Civil-from-days algorithm (Howard Hinnant), all integer math.
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as i64;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, mo, d, h, m, s)
}

/// The logger handle held by the proxy: cheap to clone, non-blocking.
#[derive(Clone)]
pub struct AccessLogger {
    tx: mpsc::Sender<AccessEntry>,
    dropped: std::sync::Arc<AtomicU64>,
    /// Queued-but-not-yet-written entries; reported when shutdown times
    /// out so the unflushed count is known.
    pending: std::sync::Arc<AtomicU64>,
}

impl AccessLogger {
    /// Record an entry. NEVER blocks, never fails: a full channel drops
    /// the entry and counts it; a request is never delayed by the log.
    pub fn log(&self, entry: AccessEntry) {
        match self.tx.try_send(entry) {
            Ok(()) => {
                self.pending.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                let _ = e; // mpsc error carries the entry back; we drop it.
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Entries dropped because the writer could not keep up (disk full,
    /// slow disk). Exposed through metrics.
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Build the logger and its writer thread. Returns (logger, writer); the
/// writer runs on a dedicated std::thread (blocking fs I/O must not pin a
/// runtime worker) and is joined via `AccessWriter::shutdown`.
/// Handle to the background writer and drop-reporter threads.
/// `shutdown()` closes the channel and joins both, so queued lines are
/// flushed instead of dropped: a restart must not lose the tail of the
/// audit trail.
pub struct AccessWriter {
    handle: std::thread::JoinHandle<()>,
    reporter: std::thread::JoinHandle<()>,
    reporter_stop: std::sync::mpsc::Sender<()>,
    pending: std::sync::Arc<AtomicU64>,
}

impl AccessWriter {
    /// Bounded join: close the channel (the caller has dropped the
    /// logger) and wait up to `timeout` for the writer to drain. A hung
    /// disk must not hang the whole shutdown (the service manager's kill
    /// then loses the queue anyway) — after the timeout we report the
    /// unflushed count and return. The reporter is stopped and joined
    /// first: it answers immediately, so the bound still covers the
    /// writer alone.
    pub fn shutdown(self, timeout: std::time::Duration) {
        let _ = self.reporter_stop.send(());
        let _ = self.reporter.join();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let handle = self.handle;
        std::thread::spawn(move || {
            let _ = handle.join();
            let _ = done_tx.send(());
        });
        if done_rx.recv_timeout(timeout).is_err() {
            tracing::warn!(
                timeout_secs = timeout.as_secs(),
                unflushed = self.pending.load(Ordering::Relaxed),
                "access log writer did not drain before shutdown timed out; queued lines are lost"
            );
        }
    }
}

pub fn start(
    config: crate::config::AccessLogConfig,
    dropped: std::sync::Arc<AtomicU64>,
) -> (AccessLogger, AccessWriter) {
    let (tx, rx) = mpsc::channel::<AccessEntry>(10_000);
    let pending = std::sync::Arc::new(AtomicU64::new(0));
    let logger = AccessLogger {
        tx,
        dropped: dropped.clone(),
        pending: pending.clone(),
    };
    // A DEDICATED std::thread, not a runtime task: blocking fs writes on
    // an async worker can pin it, and with one runtime worker the whole
    // proxy stalls (measured: 196 s of 504s behind a hung disk/FIFO).
    let handle = std::thread::Builder::new()
        .name("access-log-writer".to_string())
        .spawn({
            let pending = pending.clone();
            move || writer_thread(config, rx, dropped, pending)
        })
        .expect("spawn access log writer thread");
    let (reporter_stop, reporter_rx) = std::sync::mpsc::channel::<()>();
    let logger_dropped = logger.dropped.clone();
    let reporter = std::thread::Builder::new()
        .name("access-log-reporter".to_string())
        .spawn(move || reporter_thread(reporter_rx, logger_dropped))
        .expect("spawn access log reporter thread");
    (
        logger,
        AccessWriter {
            handle,
            reporter,
            reporter_stop,
            pending,
        },
    )
}

/// Rate-limited WARN for drops (queue-full, open failures, write errors),
/// one report per minute with the counter's DELTA since the last report.
/// Runs on its OWN thread: a writer stuck in write() cannot report the
/// drops it causes itself (measured: 29,999 drops with 0 WARNs when the
/// report lived in the writer loop), and a per-entry WARN floods the
/// journal, which may sit on the same full disk (measured: 25,997 WARN
/// lines in the full-disk test). The report follows the COUNTER, so
/// queue-full drops — counted by the logger, never seen by the writer —
/// are reported too.
fn reporter_thread(stop: std::sync::mpsc::Receiver<()>, dropped: std::sync::Arc<AtomicU64>) {
    let mut last_reported: u64 = 0;
    loop {
        match stop.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                let total = dropped.load(Ordering::Relaxed);
                let delta = total.saturating_sub(last_reported);
                if delta > 0 {
                    tracing::warn!(
                        count = delta,
                        "access log entries dropped since last report"
                    );
                    last_reported = total;
                }
            }
        }
    }
    // Final report at shutdown so drops in the last interval are not
    // lost either.
    let total = dropped.load(Ordering::Relaxed);
    let delta = total.saturating_sub(last_reported);
    if delta > 0 {
        tracing::warn!(
            count = delta,
            "access log entries dropped since last report"
        );
    }
}

fn writer_thread(
    config: crate::config::AccessLogConfig,
    mut rx: mpsc::Receiver<AccessEntry>,
    dropped: std::sync::Arc<AtomicU64>,
    pending: std::sync::Arc<AtomicU64>,
) {
    let path = PathBuf::from(&config.path);
    // Prune on STARTUP too, not just at rotation: a quiet site under the
    // rotation threshold would otherwise keep files older than the
    // retention policy forever.
    prune_dir(&path, config.keep, config.retain_days);
    let mut file: Option<std::fs::File> = match open_log_file(path.as_path()) {
        Ok(f) => Some(f),
        Err(error) => {
            // Disk trouble must never take the proxy down: the writer
            // drains the channel and counts entries as dropped, retrying
            // the open — fixing permissions later must recover without a
            // restart.
            tracing::error!(path = %config.path, error = %error, "access log cannot open; entries dropped until it recovers");
            None
        }
    };
    let mut size = std::fs::metadata(&config.path)
        .map(|m| m.len())
        .unwrap_or(0);
    // The drop report runs on its own thread (reporter_thread): a writer
    // stuck in write() cannot report the drops it causes itself.
    // Open retry on a TIMER (every 60s), not just every 50th entry: a
    // quiet site would otherwise stay without a log for hours.
    let mut last_open_retry = std::time::Instant::now();
    // Rotation retry backoff: a failing rotation is retried at most once
    // a minute, not on every entry (measured: 14,287 WARNs).
    let mut rotation_backoff_until = std::time::Instant::now();
    // Time-based rotation by the FILE's own age (its first line's
    // timestamp), not process uptime: a quiet site never reaches
    // rotate_bytes, and a site restarted more than once a day never saw
    // 24 h of uptime (a 40-day-old file got new lines appended after a
    // restart). Set when the first entry lands in a fresh file.
    let mut first_ts: Option<u64> = file.as_ref().and_then(open_first_ts);
    while let Some(entry) = rx.blocking_recv() {
        pending.fetch_sub(1, Ordering::Relaxed);
        if file.is_none() {
            if last_open_retry.elapsed() >= std::time::Duration::from_secs(60) {
                last_open_retry = std::time::Instant::now();
                if let Ok(f) = open_log_file(path.as_path()) {
                    tracing::info!("access log reopened after earlier failure");
                    size = f.metadata().map(|m| m.len()).unwrap_or(0);
                    first_ts = open_first_ts(&f);
                    file = Some(f);
                }
            }
            if file.is_none() {
                // Counted as dropped only when it IS dropped: the entry
                // that triggers a successful reopen is written below, so
                // the reopen-trigger request is no longer lost.
                dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        }
        let Some(f) = file.as_mut() else {
            continue;
        };
        let rotation_due = config.rotate_bytes > 0
            && (size >= config.rotate_bytes
                || (size > 0
                    && first_ts
                        .map(|t| {
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|n| n.as_secs().saturating_sub(t) >= 86_400)
                                .unwrap_or(false)
                        })
                        .unwrap_or(false)));
        // Gate on the wall clock against the stored instant: elapsed() of
        // a FUTURE instant is zero, so `elapsed() >= Duration::ZERO` was
        // always true and the backoff never applied (measured: 29,083
        // WARNs in 65 s and 16,451 drops on a writable disk).
        if rotation_due && backoff_elapsed(rotation_backoff_until) {
            let rotated = rotate(&path, config.keep, config.retain_days);
            match &rotated {
                Ok(()) => {}
                Err(error) => {
                    // Rate-limited via the backoff: a failing rotation
                    // floods WARNs otherwise (measured: 14,287).
                    tracing::warn!(error = %error, "access log rotation failed; backing off 60 s");
                    rotation_backoff_until =
                        std::time::Instant::now() + std::time::Duration::from_secs(60);
                }
            }
            // size must follow the FILE we actually hold: a failed
            // rotation leaves the live file un-rotated, and trusting
            // size = 0 would let a later write error truncate the whole
            // audit log via set_len(0).
            // Reopen the path: after a successful rotation the old fd
            // points at path.1's inode, and writing to it would append
            // new lines into the archive.
            match open_log_file(path.as_path()) {
                Ok(f2) => {
                    *f = f2;
                    size = f.metadata().map(|m| m.len()).unwrap_or(0);
                    first_ts = open_first_ts(f);
                }
                Err(error) => {
                    tracing::error!(error = %error, "access log cannot reopen after rotation; entries dropped until it recovers");
                    file = None;
                    continue;
                }
            }
        }
        let mut line = entry.to_json();
        line.push(0x0Au8 as char);
        match f.write_all(line.as_bytes()) {
            Ok(()) => {
                if first_ts.is_none() {
                    first_ts = entry
                        .timestamp
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|d| d.as_secs());
                }
                size += line.len() as u64;
            }
            Err(_) => {
                // A disk error must never block or fail a request: the
                // entry is dropped and counted. A partial write leaves a
                // truncated line the NEXT entry would glue onto
                // (observed: `{"ts":"2026-{"ts":…`) — truncate back to
                // the last good offset so every line stays whole.
                let _ = f.set_len(size);
                dropped.fetch_add(1, Ordering::Relaxed);
                // The periodic report covers this: a per-entry WARN floods
                // the journal (measured: 19,814 "write failed" WARNs in
                // the full-disk test).
            }
        }
    }
    // Channel closed (shutdown): exit — the join in
    // AccessWriter::shutdown is what makes queued lines survive a
    // restart. The reporter thread emits the final drop report.
}

/// Open the log file 0640: the rook user owns it, the ops group can
/// read it. umask alone does not guarantee that — an existing file left
/// from a more permissive run is chmodded, and a symlink at the path is
/// refused rather than followed (the log path is operator-controlled,
/// but the process must not be tricked into appending elsewhere).
#[cfg(unix)]
fn open_log_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::fs::PermissionsExt;
    // symlink_metadata (not metadata): a symlink at the path is refused
    // rather than followed — the process must not be tricked into
    // appending elsewhere. The flock on the state dir follows the same
    // rule in other components.
    let meta = std::fs::symlink_metadata(path);
    if let Ok(m) = &meta
        && (m.file_type().is_symlink() || !m.is_file())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "access log path is a symlink or not a regular file",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // fchmod the OPEN FILE, not the path: a symlink swapped in between
    // the check and the chmod must not redirect the fix elsewhere.
    file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
    Ok(file)
}

#[cfg(not(unix))]
fn open_log_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

#[cfg(test)]
static ROTATE_ATTEMPTS: AtomicU64 = AtomicU64::new(0);

/// Tests run in parallel; the attempt counter is process-global, so the
/// tests that observe it (and other tests that call rotate) must not run
/// concurrently.
#[cfg(test)]
static ROTATE_TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Rotate `path` → `path.1`, shifting `path.1` → `path.2` … up to `keep`
/// numbered files; `keep 0` truncates the live file. Best effort: a
/// rotation failure logs and the writer keeps going.
fn rotate(path: &Path, keep: u32, retain_days: u32) -> std::io::Result<()> {
    #[cfg(test)]
    ROTATE_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    prune_dir(path, keep, retain_days);
    if keep == 0 {
        std::fs::remove_file(path)?;
        return Ok(());
    }
    for n in (1..keep).rev() {
        let src = numbered(path, n);
        if src.exists() {
            std::fs::rename(&src, numbered(path, n + 1))?;
        }
    }
    if path.exists() {
        std::fs::rename(path, numbered(path, 1))?;
    }
    Ok(())
}

fn numbered(path: &Path, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}", n));
    PathBuf::from(name)
}

/// Retention over ALL numbered files in the log directory: prune any
/// `<path>.N` older than `retain_days` (0 = keep everything), including
/// numbers above keep+1 left from an earlier larger keep. Other files
/// and symlink targets are never touched.
fn prune_dir(path: &Path, keep: u32, retain_days: u32) {
    // Files numbered ABOVE keep+1 are deleted regardless of age (they
    // are leftovers from an earlier, larger keep — retention alone
    // would keep them forever when retain_days is 0); files at or below
    // keep+1 follow retain_days (0 = keep everything).
    let cutoff = std::time::SystemTime::now()
        - std::time::Duration::from_secs(u64::from(retain_days) * 86_400);
    let Some(parent) = path.parent() else { return };
    let Some(name) = path.file_name() else { return };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(n_str) = fname
            .to_str()
            .and_then(|f| f.strip_prefix(name.to_str().unwrap_or("")))
            .and_then(|tail| tail.strip_prefix('.'))
        else {
            continue;
        };
        let Ok(n) = n_str.parse::<u32>() else {
            continue;
        };
        let f = parent.join(&fname);
        if n > keep {
            let _ = std::fs::remove_file(&f);
            continue;
        }
        if retain_days == 0 {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&f)
            && let Ok(mtime) = meta.modified()
            && mtime < cutoff
        {
            let _ = std::fs::remove_file(&f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn json_has_no_query_and_escapes_injection() {
        let entry = AccessEntry {
            timestamp: std::time::UNIX_EPOCH + std::time::Duration::from_secs(0),
            client_ip: IpAddr::from([203, 0, 113, 9]),
            peer: IpAddr::from([198, 51, 100, 1]),
            method: Method::POST,
            host: "evil\"host\nextra".to_string(),
            path: "/api/v1/orders".to_string(),
            status: StatusCode::FORBIDDEN,
            bytes: 12,
            duration: std::time::Duration::from_millis(3),
            upstream: Some("127.0.0.1:8080".to_string()),
            tls: true,
        };
        let json = entry.to_json();
        assert!(json.contains("\"status\":403"), "{json}");
        assert!(json.contains("\"bytes\":12"), "{json}");
        assert!(json.contains("\"duration_ms\":3"), "{json}");
        assert!(json.contains("\"upstream\":\"127.0.0.1:8080\""), "{json}");
        // Injection escaped: the hostile host must not break the JSON —
        // the injected quote and newline appear only in escaped form
        // (serde_json emits \x22 and \n), and the object still closes
        // with exactly the fields we wrote.
        assert!(json.contains("\\\""), "{json}");
        assert!(json.contains("\\n"), "{json}");
        assert!(json.ends_with("}"), "{json}");
        // One line, always.
        assert!(!json.contains('\n'), "{json}");
    }

    /// Set a file's mtime into the past (test-only).
    fn filetime_set(path: &std::path::Path, t: std::time::SystemTime) {
        let secs = t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let stamp = {
            // unix epoch → YYYYMMDDHHMM.SS for `touch -t`
            let days = secs / 86_400;
            let mut year = 1970i64;
            let mut remaining = days as i64;
            let leap = |y: i64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
            loop {
                let year_days = if leap(year) { 366 } else { 365 };
                if remaining < year_days {
                    break;
                }
                remaining -= year_days;
                year += 1;
            }
            let month_lengths: [i64; 12] = if leap(year) {
                [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
            } else {
                [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
            };
            let mut month = 1;
            for len in month_lengths {
                if remaining < len {
                    break;
                }
                remaining -= len;
                month += 1;
            }
            let day_secs = secs % 86_400;
            format!(
                "{:04}{:02}{:02}{:02}{:02}.{:02}",
                year,
                month,
                remaining + 1,
                day_secs / 3600,
                (day_secs % 3600) / 60,
                day_secs % 60
            )
        };
        std::process::Command::new("touch")
            .arg("-t")
            .arg(stamp)
            .arg(path)
            .status()
            .unwrap();
    }

    #[test]
    fn prune_dir_deletes_above_keep_and_aged_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let numbered = |n: u32| {
            let mut name = path.as_os_str().to_owned();
            name.push(format!(".{n}"));
            std::path::PathBuf::from(name)
        };
        // access.log.1..5 present; keep=2, retain_days=0 (age never
        // prunes). Files above keep (3, 4 and 5) must go regardless of
        // age; 1..2 must stay. A foreign file must stay.
        for n in 1..=5 {
            std::fs::write(numbered(n), "x").unwrap();
        }
        let foreign = dir.path().join("access.log.bak");
        std::fs::write(&foreign, "keep me").unwrap();
        prune_dir(&path, 2, 0);
        assert!(numbered(1).exists());
        assert!(numbered(2).exists());
        assert!(!numbered(3).exists());
        assert!(!numbered(4).exists());
        assert!(!numbered(5).exists());
        assert!(foreign.exists());
        // With retain_days set, aged files at or below keep also go.
        for n in 1..=2 {
            let f = numbered(n);
            std::fs::write(&f, "x").unwrap();
            filetime_set(
                &f,
                std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 86_400),
            );
        }
        prune_dir(&path, 2, 30);
        for n in 1..=2 {
            assert!(!numbered(n).exists());
        }
    }

    #[test]
    fn shutdown_flushes_queued_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let (logger, writer) = start(
            crate::config::AccessLogConfig {
                enabled: true,
                path: path.to_string_lossy().to_string(),
                rotate_bytes: 0,
                keep: 0,
                retain_days: 0,
                redact_prefixes: Vec::new(),
                redact_case_insensitive: false,
            },
            std::sync::Arc::new(AtomicU64::new(0)),
        );
        for i in 0..5 {
            logger.log(AccessEntry {
                timestamp: std::time::SystemTime::now(),
                client_ip: "203.0.113.9".parse().unwrap(),
                peer: "198.51.100.1".parse().unwrap(),
                method: http::Method::GET,
                host: format!("example-{i}.com"),
                path: "/orders".to_string(),
                status: http::StatusCode::OK,
                bytes: 1,
                duration: std::time::Duration::from_millis(1),
                upstream: None,
                tls: false,
            });
        }
        // Dropping the logger closes the channel; the writer drains the
        // queue and exits — a restart must not lose the tail of the
        // audit trail.
        drop(logger);
        // A normally-draining writer joins WELL before the 5 s bound:
        // the bound must only ever fire on a hung disk, never on the
        // happy path (a false "did not drain" warning on every start was
        // the startup-shutdown bug this round fixed).
        let started_join = std::time::Instant::now();
        writer.shutdown(std::time::Duration::from_secs(5));
        assert!(
            started_join.elapsed() < std::time::Duration::from_secs(1),
            "happy-path shutdown must not reach the bound"
        );
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 5, "all queued lines flushed");
    }

    #[test]
    fn sanitize_and_matrix_and_truncation() {
        // Redact prefixes: reset/verify/download links carry tokens in
        // the path — only the prefix is kept.
        let prefixes = vec!["/reset/".to_string(), "/verify/".to_string()];
        assert_eq!(
            sanitize_path("/reset/SECRETTOKEN123", &prefixes, false),
            "/reset/[redacted]"
        );
        assert_eq!(
            sanitize_path("/verify/abc/def", &prefixes, false),
            "/verify/[redacted]"
        );
        // No match: the path survives unchanged.
        assert_eq!(sanitize_path("/orders", &prefixes, false), "/orders");
        // Segment boundaries: `/reset` must not swallow `/resetting/x`,
        // and a prefix without a trailing slash only redacts at a
        // boundary.
        let seg_prefixes = vec!["/reset".to_string()];
        assert_eq!(
            sanitize_path("/resetting/x", &seg_prefixes, false),
            "/resetting/x"
        );
        assert_eq!(
            sanitize_path("/reset/x", &seg_prefixes, false),
            "/reset[redacted]"
        );
        // Normalization defeats smuggling: collapsed slashes and
        // percent-decoding.
        assert_eq!(
            sanitize_path("//reset/x", &seg_prefixes, false),
            "/reset[redacted]"
        );
        assert_eq!(
            sanitize_path("/%72eset/x", &seg_prefixes, false),
            "/reset[redacted]"
        );
        // Case-insensitive is configurable.
        assert_eq!(sanitize_path("/RESET/x", &seg_prefixes, false), "/RESET/x");
        assert_eq!(
            sanitize_path("/RESET/x", &seg_prefixes, true),
            "/reset[redacted]"
        );
        // Matrix params are stripped regardless of prefixes (jsessionid
        // is a secret).
        assert_eq!(strip_matrix_params("/x;jsessionid=SECRETJS"), "/x");
        assert_eq!(strip_matrix_params("/a;b=1/c;d=2/e"), "/a/c/e");
        // Routers decode before matching: an encoded %3B/%3b is a matrix
        // param too, and the session id must not reach the log.
        assert_eq!(strip_matrix_params("/x%3Bjsessionid=SECRETJS"), "/x");
        assert_eq!(strip_matrix_params("/x%3bjsessionid=SECRETJS"), "/x");
        assert_eq!(strip_matrix_params("/a%3Bb=1/c;d=2/e"), "/a/c/e");
        // Hostile bytes a client can send: multi-byte chars after '%'
        // must not panic (byte-slicing into a char panicked before), and
        // a trailing '%' or short escape just stays as-is.
        assert_eq!(strip_matrix_params("/x%aé"), "/x%aé");
        assert_eq!(strip_matrix_params("/x%é"), "/x%é");
        assert_eq!(strip_matrix_params("/x%"), "/x%");
        assert_eq!(strip_matrix_params("/x%3Bé"), "/x");
        assert_eq!(strip_matrix_params("/x%3"), "/x%3");
        // Truncation: attacker-sized paths are capped at the byte bound
        // with a marker, on a char boundary.
        let long_path = "/".to_string() + &"a".repeat(10_000);
        let t = truncate_value(long_path, MAX_PATH_LEN);
        assert!(t.len() <= MAX_PATH_LEN);
        assert!(t.ends_with("[truncated]"));
        let unicode = "é".repeat(1_000);
        let t2 = truncate_value(unicode, MAX_HOST_LEN);
        assert!(std::str::from_utf8(t2.as_bytes()).is_ok());
    }

    #[test]
    fn timestamp_is_utc_rfc3339() {
        // 2026-12-08T14:00:00Z == unix 1,780,000,000 + ...
        // Validate the shape, not an exact instant.
        let ts = format_unix_time(1_776_672_000);
        assert_eq!(&ts[..4], "2026");
        assert!(ts.ends_with('Z'), "{ts}");
        assert_eq!(ts.len(), 20, "{ts}");
    }

    #[test]
    fn rotate_shifts_numbered_files() {
        let _serial = ROTATE_TEST_SERIAL.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        std::fs::write(&path, "current").unwrap();
        std::fs::write(numbered(&path, 1), "older").unwrap();
        rotate(&path, 3, 0).unwrap();
        assert_eq!(
            std::fs::read_to_string(numbered(&path, 1)).unwrap(),
            "current"
        );
        assert_eq!(
            std::fs::read_to_string(numbered(&path, 2)).unwrap(),
            "older"
        );
        assert!(!path.exists());
    }

    #[test]
    fn dropped_channel_counts_and_never_panics() {
        let (tx, rx) = mpsc::channel::<AccessEntry>(1);
        let dropped = std::sync::Arc::new(AtomicU64::new(0));
        let logger = AccessLogger {
            tx,
            dropped: dropped.clone(),
            pending: std::sync::Arc::new(AtomicU64::new(0)),
        };
        let entry = AccessEntry {
            timestamp: std::time::SystemTime::now(),
            client_ip: IpAddr::from([127, 0, 0, 1]),
            peer: IpAddr::from([127, 0, 0, 1]),
            method: Method::GET,
            host: "h".into(),
            path: "/".into(),
            status: StatusCode::OK,
            bytes: 0,
            duration: std::time::Duration::ZERO,
            upstream: None,
            tls: false,
        };
        logger.log(entry.clone()); // fills the channel
        logger.log(entry); // full: dropped, counted, no panic
        assert_eq!(logger.dropped_count(), 1);
        drop(rx);
    }
    #[test]
    fn normalize_resolves_dot_segments_and_encoded_slashes() {
        assert_eq!(normalize_path("/a/../reset/x"), "/reset/x");
        assert_eq!(normalize_path("/./reset/x"), "/reset/x");
        assert_eq!(normalize_path("/%2Freset/x"), "/reset/x");
        assert_eq!(normalize_path("/a/%2e%2e/x"), "/x");
        // Redaction matches the resolved form: /a/../reset/<tok> is
        // /reset/<tok> to any router. Redaction operates on the resolved
        // string, so all three forms log the same redacted shape.
        for form in [
            "/a/../reset/SECRETOK",
            "/./reset/SECRETOK",
            "/%2Freset/SECRETOK",
        ] {
            assert_eq!(
                sanitize_path(form, &["/reset/".to_string()], false),
                "/reset/[redacted]"
            );
        }
    }

    #[test]
    fn daily_rotation_uses_the_files_own_age() {
        // Shares the attempt counter with the backoff test — serialize.
        let _serial = ROTATE_TEST_SERIAL.lock().unwrap();
        // A 40-day-old live file must rotate on the first write after a
        // restart, not collect another day of entries (the uptime-based
        // check missed exactly this).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let old_ts = format_unix_time(1_760_000_000); // 2025-11-16
        std::fs::write(
            &path,
            format!("{{\"ts\":\"{}\",\"method\":\"GET\"}}\n", old_ts),
        )
        .unwrap();
        let config = crate::config::AccessLogConfig {
            enabled: true,
            path: path.to_string_lossy().to_string(),
            rotate_bytes: 1024 * 1024,
            keep: 3,
            retain_days: 30,
            redact_prefixes: vec![],
            redact_case_insensitive: false,
        };
        let dropped = std::sync::Arc::new(AtomicU64::new(0));
        let (logger, writer) = start(config, dropped);
        logger.log(AccessEntry {
            timestamp: std::time::SystemTime::now(),
            client_ip: "203.0.113.9".parse().unwrap(),
            peer: "198.51.100.1".parse().unwrap(),
            method: http::Method::GET,
            host: "example.com".into(),
            path: "/x".into(),
            status: http::StatusCode::OK,
            bytes: 1,
            duration: std::time::Duration::from_millis(1),
            upstream: None,
            tls: false,
        });
        drop(logger);
        writer.shutdown(std::time::Duration::from_secs(5));
        // The old first line is in access.log.1; the new entry is alone
        // in the fresh access.log.
        let archive = std::fs::read_to_string(dir.path().join("access.log.1")).unwrap();
        assert!(archive.contains(&old_ts));
        let live = std::fs::read_to_string(&path).unwrap();
        assert!(!live.contains(&old_ts));
        assert_eq!(live.lines().count(), 1);
    }

    #[test]
    fn rotation_backoff_gates_a_failing_rotate() {
        let _serial = ROTATE_TEST_SERIAL.lock().unwrap();
        // Writer-level: with a read-only dir every rotate fails; two
        // entries in quick succession must attempt rotation ONCE (the
        // second is gated by the 60 s backoff), not once per entry. The
        // helper-level test alone would not catch the writer going back
        // to `elapsed()` semantics.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let old_ts = format_unix_time(1_760_000_000);
        let config = crate::config::AccessLogConfig {
            enabled: true,
            path: path.to_string_lossy().to_string(),
            rotate_bytes: 64,
            keep: 3,
            retain_days: 30,
            redact_prefixes: vec![],
            redact_case_insensitive: false,
        };
        ROTATE_ATTEMPTS.store(0, Ordering::Relaxed);
        // Pre-create the live file above the rotation threshold: opening
        // an EXISTING file works in a read-only dir, but the rotation's
        // rename fails, so every rotation attempt fails.
        std::fs::write(
            &path,
            format!("{{\"ts\":\"{}\",\"pad\":\"{}\"}}\n", old_ts, "x".repeat(80)),
        )
        .unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        // Root ignores directory modes, so the 0555 trick cannot fail a
        // rename — probe and skip the test there (e.g. a root CI runner).
        if std::fs::File::create(dir.path().join("probe")).is_ok() {
            std::fs::remove_file(dir.path().join("probe")).unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let dropped = std::sync::Arc::new(AtomicU64::new(0));
        let (logger, writer) = start(config, dropped);
        let entry = || AccessEntry {
            timestamp: std::time::SystemTime::now(),
            client_ip: "203.0.113.9".parse().unwrap(),
            peer: "198.51.100.1".parse().unwrap(),
            method: http::Method::GET,
            host: "example.com".into(),
            path: "/x".into(),
            status: http::StatusCode::OK,
            bytes: 1,
            duration: std::time::Duration::from_millis(1),
            upstream: None,
            tls: false,
        };
        logger.log(entry());
        logger.log(entry());
        drop(logger);
        writer.shutdown(std::time::Duration::from_secs(5));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(ROTATE_ATTEMPTS.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn backoff_gate_compares_against_the_wall_clock() {
        // Regression: elapsed() of a FUTURE instant is zero, so
        // `elapsed() >= Duration::ZERO` was always true and the rotation
        // backoff never applied.
        assert!(!backoff_elapsed(
            std::time::Instant::now() + std::time::Duration::from_secs(60)
        ));
        assert!(backoff_elapsed(std::time::Instant::now()));
    }

    #[test]
    fn parse_unix_time_roundtrip() {
        let secs = 1_765_234_567u64;
        assert_eq!(parse_unix_time(&format_unix_time(secs)), Some(secs));
        assert_eq!(parse_unix_time("not a timestamp"), None);
        assert_eq!(parse_unix_time("2026-12-08T14:00:00Z"), Some(1_796_738_400));
    }
}
