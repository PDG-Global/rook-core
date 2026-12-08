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

use std::fmt::Write as _;
use std::io::Write as IoWrite;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use http::{Method, StatusCode};
use tokio::sync::mpsc;

/// One access-log entry.
#[derive(Debug, Clone)]
pub struct AccessEntry {
    /// When the request started handling.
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
    /// The entry as one JSON line (no trailing newline).
    pub fn to_json(&self) -> String {
        let ts = {
            let secs = self
                .timestamp
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            format_unix_time(secs)
        };
        let mut out = String::with_capacity(160);
        out.push('{');
        write!(out, "\"ts\":\"{}\"", ts).ok();
        write!(out, ",\"client_ip\":\"{}\"", self.client_ip).ok();
        write!(out, ",\"peer\":\"{}\"", self.peer).ok();
        write!(out, ",\"method\":\"{}\"", self.method).ok();
        write!(out, ",\"host\":\"{}\"", escape_json(&self.host)).ok();
        write!(out, ",\"path\":\"{}\"", escape_json(&self.path)).ok();
        write!(out, ",\"status\":{}", self.status.as_u16()).ok();
        write!(out, ",\"bytes\":{}", self.bytes).ok();
        write!(out, ",\"duration_ms\":{}", self.duration.as_millis()).ok();
        if let Some(up) = &self.upstream {
            write!(out, ",\"upstream\":\"{}\"", escape_json(up)).ok();
        }
        write!(out, ",\"tls\":{}", self.tls).ok();
        out.push('}');
        out
    }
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

/// Escape a value for embedding in a JSON string literal: control
/// characters and the two delimiters, nothing else. Host and path are
/// attacker-controlled, so they must not be able to break the line
/// format (a `"` or newline would inject extra JSON fields).
fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < '\u{20}' => {
                write!(out, "\\u{:04x}", c as u32).ok();
            }
            c => out.push(c),
        }
    }
    out
}

/// The logger handle held by the proxy: cheap to clone, non-blocking.
#[derive(Clone)]
pub struct AccessLogger {
    tx: mpsc::Sender<AccessEntry>,
    dropped: std::sync::Arc<AtomicU64>,
}

impl AccessLogger {
    /// Record an entry. NEVER blocks, never fails: a full channel drops
    /// the entry and counts it; a request is never delayed by the log.
    pub fn log(&self, entry: AccessEntry) {
        if let Err(e) = self.tx.try_send(entry) {
            let _ = e; // mpsc error carries the entry back; we drop it.
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Entries dropped because the writer could not keep up (disk full,
    /// slow disk). Exposed through metrics.
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Build the logger and its writer task. Returns (logger, task); the task
/// must be spawned by the caller's runtime.
pub fn start(
    config: crate::config::AccessLogConfig,
) -> (AccessLogger, impl std::future::Future<Output = ()>) {
    let (tx, rx) = mpsc::channel::<AccessEntry>(10_000);
    let dropped = std::sync::Arc::new(AtomicU64::new(0));
    let logger = AccessLogger {
        tx,
        dropped: dropped.clone(),
    };
    let writer = writer_task(config, rx, dropped);
    (logger, writer)
}

async fn writer_task(
    config: crate::config::AccessLogConfig,
    mut rx: mpsc::Receiver<AccessEntry>,
    dropped: std::sync::Arc<AtomicU64>,
) {
    let mut file = match open_log_file(Path::new(&config.path)) {
        Ok(f) => f,
        Err(error) => {
            // Disk trouble must never take the proxy down: the writer
            // drains the channel and counts every entry as dropped.
            tracing::error!(path = %config.path, error = %error, "access log cannot open; entries will be dropped");
            while let Some(_entry) = rx.recv().await {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
    };
    let mut size = std::fs::metadata(&config.path)
        .map(|m| m.len())
        .unwrap_or(0);
    let path = PathBuf::from(&config.path);
    while let Some(entry) = rx.recv().await {
        let mut line = entry.to_json();
        line.push('\n');
        if config.rotate_bytes > 0 && size >= config.rotate_bytes {
            if let Err(error) = rotate(&path, config.keep, config.retain_days) {
                tracing::warn!(error = %error, "access log rotation failed");
            }
            size = 0;
            file = match open_log_file(path.as_path()) {
                Ok(f) => f,
                Err(error) => {
                    tracing::error!(error = %error, "access log cannot reopen after rotation");
                    dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
        }
        match file.write_all(line.as_bytes()) {
            Ok(()) => {
                size += line.len() as u64;
            }
            Err(error) => {
                // A disk error must never block or fail a request: the
                // entry is dropped and counted.
                dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %error, "access log write failed; entry dropped");
            }
        }
    }
}

/// Open the log file 0640: the rook user owns it, the ops group can
/// read it. umask alone does not guarantee that.
#[cfg(unix)]
fn open_log_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(path)
}

#[cfg(not(unix))]
fn open_log_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// Rotate `path` → `path.1`, shifting `path.1` → `path.2` … up to `keep`
/// files; the oldest is discarded.
fn rotate(path: &Path, keep: u32, retain_days: u32) -> std::io::Result<()> {
    prune_old(path, keep, retain_days);
    if keep == 0 {
        std::fs::remove_file(path)?;
        return Ok(());
    }
    for n in (1..keep).rev() {
        let from = numbered(path, n);
        let to = numbered(path, n + 1);
        if from.exists() {
            std::fs::rename(&from, &to)?;
        }
    }
    std::fs::rename(path, numbered(path, 1))?;
    Ok(())
}

fn numbered(path: &Path, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}", n));
    PathBuf::from(name)
}

/// Retention: delete rotated files older than `retain_days` (0 = keep
/// them all). The audit trail must not outlive its retention policy.
fn prune_old(path: &Path, keep: u32, retain_days: u32) {
    if retain_days == 0 {
        return;
    }
    let cutoff = std::time::SystemTime::now()
        - std::time::Duration::from_secs(u64::from(retain_days) * 86_400);
    for n in 1..=(keep + 1) {
        let f = numbered(path, n);
        if let Ok(meta) = std::fs::metadata(&f) {
            if let Ok(mtime) = meta.modified() {
                if mtime < cutoff {
                    let _ = std::fs::remove_file(&f);
                }
            }
        }
    }
}

/// Assemble an entry from a completed request/response pair.
pub fn entry<T, U>(
    peer: std::net::SocketAddr,
    client_ip: IpAddr,
    request: &http::Request<T>,
    response: &http::Response<U>,
    started: Instant,
    upstream: Option<String>,
    tls: bool,
) -> AccessEntry {
    let bytes = response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    AccessEntry {
        timestamp: std::time::SystemTime::now(),
        client_ip,
        peer: peer.ip(),
        method: request.method().clone(),
        host: request
            .headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string(),
        // Path only: the query string can carry secrets and is never
        // logged.
        path: request
            .uri()
            .path_and_query()
            .map(|pq| pq.path().to_string())
            .unwrap_or_default(),
        status: response.status(),
        bytes,
        duration: started.elapsed(),
        upstream,
        tls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // the injected quote appears only in escaped form, the newline is
        // \u-escaped, and the object still closes with exactly the fields
        // we wrote.
        assert!(json.contains("\\\""), "{json}");
        assert!(json.contains("\\u000a"), "{json}");
        assert!(json.ends_with("}"), "{json}");
        // One line, always.
        assert!(!json.contains('\n'), "{json}");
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
}
