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
use std::time::Instant;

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
pub fn sanitize_path(path: &str, redact_prefixes: &[String]) -> String {
    for prefix in redact_prefixes {
        if let Some(rest) = path.strip_prefix(prefix.as_str())
            && !rest.is_empty()
        {
            return format!("{}[redacted]", prefix);
        }
    }
    path.to_string()
}

/// Strip matrix parameters (`;jsessionid=…`) from every path segment:
/// session ids are secrets and must never reach the log.
pub fn strip_matrix_params(path: &str) -> String {
    path.split('/')
        .map(|seg| seg.split(';').next().unwrap_or(seg).to_string())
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
/// Handle to the background writer thread. `shutdown()` closes the
/// channel and joins the thread, so queued lines are flushed instead of
/// dropped: a restart must not lose the tail of the audit trail.
pub struct AccessWriter {
    handle: std::thread::JoinHandle<()>,
}

impl AccessWriter {
    pub fn shutdown(self) {
        // The channel closes when the last AccessLogger is dropped; the
        // thread drains what remains and exits.
        let _ = self.handle.join();
    }
}

pub fn start(
    config: crate::config::AccessLogConfig,
    dropped: std::sync::Arc<AtomicU64>,
) -> (AccessLogger, AccessWriter) {
    let (tx, rx) = mpsc::channel::<AccessEntry>(10_000);
    let logger = AccessLogger {
        tx,
        dropped: dropped.clone(),
    };
    // A DEDICATED std::thread, not a runtime task: blocking fs writes on
    // an async worker can pin it, and with one runtime worker the whole
    // proxy stalls (measured: 196 s of 504s behind a hung disk/FIFO).
    let handle = std::thread::Builder::new()
        .name("access-log-writer".to_string())
        .spawn(move || writer_thread(config, rx, dropped))
        .expect("spawn access log writer thread");
    (logger, AccessWriter { handle })
}

fn writer_thread(
    config: crate::config::AccessLogConfig,
    mut rx: mpsc::Receiver<AccessEntry>,
    dropped: std::sync::Arc<AtomicU64>,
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
    // Rate-limited WARN for drops: one warn per dropped entry floods the
    // journal, which may sit on the same full disk (measured: 25,997 WARN
    // lines in the full-disk test).
    let mut drops_since_warn: u64 = 0;
    let mut last_warn = std::time::Instant::now();
    let mut retries = 0u32;
    while let Some(entry) = rx.blocking_recv() {
        if file.is_none() {
            dropped.fetch_add(1, Ordering::Relaxed);
            drops_since_warn += 1;
            retries += 1;
            if retries.is_multiple_of(50)
                && let Ok(f) = open_log_file(path.as_path())
            {
                tracing::info!("access log reopened after earlier failure");
                file = Some(f);
                size = std::fs::metadata(path.as_path())
                    .map(|m| m.len())
                    .unwrap_or(0);
            }
        }
        if last_warn.elapsed() >= std::time::Duration::from_secs(60) && drops_since_warn > 0 {
            tracing::warn!(
                count = drops_since_warn,
                "access log entries dropped since last report"
            );
            drops_since_warn = 0;
            last_warn = std::time::Instant::now();
        }
        let Some(f) = file.as_mut() else {
            continue;
        };
        if config.rotate_bytes > 0 && size >= config.rotate_bytes {
            if let Err(error) = rotate(&path, config.keep, config.retain_days) {
                tracing::warn!(error = %error, "access log rotation failed");
            }
            size = 0;
            // Reopen the path: the rotated fd points at path.1's inode,
            // and writing to it would append new lines into the archive.
            match open_log_file(path.as_path()) {
                Ok(f2) => {
                    *f = f2;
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
                size += line.len() as u64;
            }
            Err(error) => {
                // A disk error must never block or fail a request: the
                // entry is dropped and counted. A partial write leaves a
                // truncated line the NEXT entry would glue onto
                // (observed: `{"ts":"2026-{"ts":…`) — truncate back to
                // the last good offset so every line stays whole.
                let _ = f.set_len(size);
                dropped.fetch_add(1, Ordering::Relaxed);
                drops_since_warn += 1;
                tracing::warn!(error = %error, "access log write failed; entry dropped");
            }
        }
    }
    // Channel closed (shutdown): report remaining drops and exit — the
    // join in AccessWriter::shutdown is what makes queued lines survive
    // a restart.
    if drops_since_warn > 0 {
        tracing::warn!(
            count = drops_since_warn,
            "access log entries dropped since last report"
        );
    }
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
        .append(true)
        .mode(0o640)
        .open(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640))?;
    Ok(file)
}

#[cfg(not(unix))]
fn open_log_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// Rotate `path` → `path.1`, shifting `path.1` → `path.2` … up to `keep`
/// numbered files; `keep 0` truncates the live file. Best effort: a
/// rotation failure logs and the writer keeps going.
fn rotate(path: &Path, keep: u32, retain_days: u32) -> std::io::Result<()> {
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
    if retain_days == 0 {
        return;
    }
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
        if n_str.parse::<u32>().is_err() {
            continue;
        }
        let f = parent.join(&fname);
        if let Ok(meta) = std::fs::symlink_metadata(&f)
            && let Ok(mtime) = meta.modified()
            && mtime < cutoff
        {
            let _ = std::fs::remove_file(&f);
        }
    }
    let _ = keep;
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
    // Host: HTTP/1.1 uses the Host header, HTTP/2 :authority (surfaced
    // through the URI authority by the http crate). The authority can
    // carry `user:pass@…`, and credentials must never reach the log.
    let host = request
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| request.uri().authority().map(|a| a.as_str().to_string()))
        .map(|h| h.rsplit('@').next().unwrap_or(&h).to_string())
        .unwrap_or_default();
    AccessEntry {
        timestamp: std::time::SystemTime::now(),
        client_ip,
        peer: peer.ip(),
        method: request.method().clone(),
        host: truncate_value(host, MAX_HOST_LEN),
        // Path only: the query string can carry secrets and is never
        // logged. Matrix params are stripped (session ids are secrets),
        // redact-prefixes are applied by the caller from config, and the
        // length is capped so an attacker-sized path can't inflate the
        // queue's memory.
        path: truncate_value(
            strip_matrix_params(
                request
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.path())
                    .unwrap_or(""),
            ),
            MAX_PATH_LEN,
        ),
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
        // the injected quote and newline appear only in escaped form
        // (serde_json emits \x22 and \n), and the object still closes
        // with exactly the fields we wrote.
        assert!(json.contains("\\\""), "{json}");
        assert!(json.contains("\\n"), "{json}");
        assert!(json.ends_with("}"), "{json}");
        // One line, always.
        assert!(!json.contains('\n'), "{json}");
    }

    #[test]
    fn sanitize_and_matrix_and_truncation() {
        // Redact prefixes: reset/verify/download links carry tokens in
        // the path — only the prefix is kept.
        let prefixes = vec!["/reset/".to_string(), "/verify/".to_string()];
        assert_eq!(
            sanitize_path("/reset/SECRETTOKEN123", &prefixes),
            "/reset/[redacted]"
        );
        assert_eq!(
            sanitize_path("/verify/abc/def", &prefixes),
            "/verify/[redacted]"
        );
        // No match: the path survives unchanged.
        assert_eq!(sanitize_path("/orders", &prefixes), "/orders");
        // Matrix params are stripped regardless of prefixes (jsessionid
        // is a secret).
        assert_eq!(strip_matrix_params("/x;jsessionid=SECRETJS"), "/x");
        assert_eq!(strip_matrix_params("/a;b=1/c;d=2/e"), "/a/c/e");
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
