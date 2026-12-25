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

//! Operational metrics (plan §8): counters and gauges rendered in
//! Prometheus text format for the loopback-only metrics endpoint.
//!
//! Two invariants keep the registry fixed-memory:
//!
//! - **Labels come only from closed sets.** Listener (`http`/`https`),
//!   response class (`1xx`–`5xx`), strike reason (the enum's static
//!   string), and strike scope (`global` or a site host from the
//!   configuration). Nothing request-derived — no paths, client
//!   addresses, or upstream URLs — ever becomes a label value, so a
//!   client cannot mint new series (the same failure shape as an
//!   unbounded strike vec, in a different map).
//! - **Counters are plain atomics**, so a scrape never allocates per
//!   request; only registering a strike tracker allocates, and that
//!   happens once per site at startup.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::strike::StrikeTracker;

/// The listeners metrics are counted for. The metrics listener itself
/// is deliberately not one: scrapes are operational traffic, not
/// requests, and counting them would let a scraper move the numbers it
/// is reading.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Listener {
    Http,
    Https,
}

const LISTENERS: [(&str, Listener); 2] = [("http", Listener::Http), ("https", Listener::Https)];

impl Listener {
    fn index(self) -> usize {
        match self {
            Self::Http => 0,
            Self::Https => 1,
        }
    }
}

/// What an upstream latency observation was for. A closed label set,
/// like `Listener`: nothing request-derived ever becomes a label value.
/// The downstream transport a WebSocket arrived on (#16): h1 Upgrade
/// or H2 extended CONNECT (RFC 8441).
#[derive(Clone, Copy)]
pub enum WsTransport {
    H1,
    H2,
}

impl WsTransport {
    fn index(self) -> usize {
        match self {
            WsTransport::H1 => 0,
            WsTransport::H2 => 1,
        }
    }

    fn label(self) -> &'static str {
        match self {
            WsTransport::H1 => "h1",
            WsTransport::H2 => "h2",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpstreamKind {
    Http,
    WebSocket,
}

const UPSTREAM_KINDS: [(&str, UpstreamKind); 2] = [
    ("http", UpstreamKind::Http),
    ("websocket", UpstreamKind::WebSocket),
];

impl UpstreamKind {
    fn index(self) -> usize {
        match self {
            Self::Http => 0,
            Self::WebSocket => 1,
        }
    }
}

/// Upper bounds (`le`) of the upstream-latency histogram, in seconds.
/// Fixed at compile time so the registry stays fixed-memory; spans fast
/// loopback upstreams up to the request-timeout range.
const UPSTREAM_LATENCY_BUCKETS: [f64; 12] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Slot count: one per bucket plus one overflow slot for observations
/// above the largest bound (the `le="+Inf"` count).
const UPSTREAM_LATENCY_SLOTS: usize = UPSTREAM_LATENCY_BUCKETS.len() + 1;

/// The shared registry. Cloning shares the counters.
#[derive(Clone, Default)]
pub struct Metrics {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    connections_accepted: [AtomicU64; 2],
    connections_rejected: [AtomicU64; 2],
    connections_active: [AtomicU64; 2],
    requests: AtomicU64,
    responses_by_class: [AtomicU64; 5],
    /// Config reload attempts by result: applied / refused / failed
    /// (#14). A climbing refused+failed pair means an operator is
    /// pushing configs that never take effect.
    config_reloads: [AtomicU64; 3],
    /// Which config is live (#14): a generation counter (1 at boot,
    /// +1 per applied reload) and the sha256 of the file it came from,
    /// so "did my reload land" is a metrics read, not a log grep.
    config_generation: AtomicU64,
    config_sha256: std::sync::Mutex<String>,
    tls_handshake_failures: AtomicU64,
    upstream_failures: AtomicU64,
    /// Requests retried once on a fresh connection after a pooled
    /// connection turned out to be dead (safe methods, no body only).
    /// A rising count means upstreams are closing idle pooled
    /// connections — normal in small amounts (keepalive timeouts), a
    /// symptom worth reading if it climbs.
    upstream_retries: AtomicU64,
    /// Access-log entries dropped (channel full or a disk error). A
    /// non-zero count means audit entries were lost — operators must be
    /// able to see that, or a silent disk failure looks like clean
    /// logging.
    access_log_dropped: std::sync::Arc<AtomicU64>,
    /// TCP connections opened to upstreams (attempts that connected).
    /// Next to `requests` this is the churn ratio: connections opened
    /// per request should sit far below 1 at steady state — a ratio
    /// near 1 means the idle pool is not absorbing anything (Harry,
    /// saturation window 2026-11-13).
    upstream_connections_opened: AtomicU64,
    /// WebSocket upgrade attempts by transport (h1 / h2) and result
    /// (accept / refuse) (#16). A rollout is watched here: a
    /// per-transport regression shows as refuse climbing on one slot
    /// only.
    websocket_upgrades: [[AtomicU64; 2]; 2],
    /// Upstream request-latency histogram, by kind. Slots are
    /// NON-cumulative (slot i counts observations in
    /// `(bucket[i-1], bucket[i]]`, the last slot counts the rest);
    /// rendering accumulates them into Prometheus's cumulative form.
    upstream_latency_slots: [[AtomicU64; UPSTREAM_LATENCY_SLOTS]; 2],
    /// Sum of observed latencies in microseconds (f64 seconds cannot
    /// be incremented atomically).
    upstream_latency_sum_micros: [AtomicU64; 2],
    acme_renewals_ok: AtomicU64,
    acme_renewals_failed: AtomicU64,
    acme_renewal_failure_streaks: Mutex<std::collections::HashMap<String, u64>>,
    /// Strike trackers to pull counters from at scrape time, labelled
    /// by scope (`global` or a site host). Registered once per tracker
    /// at startup.
    strike_trackers: Mutex<Vec<(String, StrikeTracker)>>,
    /// Upstream health entries (#15), keyed by normalized authority;
    /// the set is REPLACED on each config view build (boot or reload),
    /// so removed upstreams stop rendering while carried entries keep
    /// their counters.
    health_entries: Mutex<std::collections::HashMap<String, Arc<crate::health::HealthEntry>>>,
}

/// Keeps the active-connection gauge balanced with the connection's
/// lifetime.
pub struct ConnectionGauge {
    metrics: Metrics,
    listener: Listener,
}

impl Drop for ConnectionGauge {
    fn drop(&mut self) {
        self.metrics.inner.connections_active[self.listener.index()]
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl Metrics {
    /// A connection was accepted. The returned gauge holds the active
    /// count until it is dropped.
    pub fn connection_accepted(&self, listener: Listener) -> ConnectionGauge {
        self.inner.connections_accepted[listener.index()].fetch_add(1, Ordering::Relaxed);
        self.inner.connections_active[listener.index()].fetch_add(1, Ordering::Relaxed);
        ConnectionGauge {
            metrics: self.clone(),
            listener,
        }
    }

    /// A connection was refused before service (limit, ban).
    pub fn connection_rejected(&self, listener: Listener) {
        self.inner.connections_rejected[listener.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// A client request entered the proxy.
    /// Record access-log drops. The writer thread counts drops itself
    /// (channel full, disk error); this counter mirrors the logger's
    /// shared count into metrics so /metrics shows it.
    /// Build metrics with the access-log drop counter shared with the
    /// writer thread (the same Arc the writer increments and /metrics
    /// renders).
    pub fn with_access_log_dropped(counter: std::sync::Arc<AtomicU64>) -> Self {
        Self {
            inner: std::sync::Arc::new(Inner {
                access_log_dropped: counter,
                ..Inner::default()
            }),
        }
    }

    pub fn request(&self) {
        self.inner.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Record which config is live (#14): boot and every applied
    /// reload set the generation and the file's sha256.
    pub fn config_live(&self, sha256_hex: &str) {
        self.inner.config_generation.fetch_add(1, Ordering::Relaxed);
        let mut slot = self
            .inner
            .config_sha256
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = sha256_hex.to_owned();
    }

    /// A config reload attempt finished (#14): result is "applied",
    /// "refused" or "failed".
    pub fn config_reload(&self, result: &str) {
        let slot = match result {
            "applied" => 0,
            "refused" => 1,
            _ => 2,
        };
        self.inner.config_reloads[slot].fetch_add(1, Ordering::Relaxed);
    }

    /// A response went out; counted by status class.
    pub fn response(&self, status: u16) {
        let class = usize::from(status / 100).saturating_sub(1).min(4);
        self.inner.responses_by_class[class].fetch_add(1, Ordering::Relaxed);
    }

    pub fn tls_handshake_failed(&self) {
        self.inner
            .tls_handshake_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    /// An upstream connect/request failed or timed out.
    pub fn upstream_failed(&self) {
        self.inner.upstream_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// A request whose pooled upstream connection died is being retried
    /// once on a fresh connection.
    pub fn websocket_upgrade(&self, transport: WsTransport, accepted: bool) {
        self.inner.websocket_upgrades[transport.index()][usize::from(!accepted)]
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn upstream_retried(&self) {
        self.inner.upstream_retries.fetch_add(1, Ordering::Relaxed);
    }

    /// A new TCP connection to an upstream connected. Called by the
    /// guarded connector on every successful connect; pooled reuse
    /// never touches this, which is what makes it a churn meter.
    pub fn upstream_connection_opened(&self) {
        self.inner
            .upstream_connections_opened
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot of the churn counter, for tests and the startup log.
    pub fn upstream_connections_opened(&self) -> u64 {
        self.inner
            .upstream_connections_opened
            .load(Ordering::Relaxed)
    }

    /// An upstream request finished, one way or another: time from
    /// starting it (connect included) to the response head — for
    /// WebSockets, to the 101. Failures and timeouts are recorded too
    /// (and counted in `upstream_failed`): excluding them would let a
    /// degrading upstream make the success-only distribution look
    /// *faster*, so a p99 read off this histogram must see the slow
    /// failures (Harry, review of PR #8). A timed-out request's elapsed
    /// is a lower bound on its true latency.
    pub fn upstream_latency(&self, kind: UpstreamKind, elapsed: std::time::Duration) {
        let secs = elapsed.as_secs_f64();
        let slot = UPSTREAM_LATENCY_BUCKETS.partition_point(|le| secs > *le);
        self.inner.upstream_latency_slots[kind.index()][slot].fetch_add(1, Ordering::Relaxed);
        self.inner.upstream_latency_sum_micros[kind.index()]
            .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
    }

    /// An ACME issuance/renewal attempt finished.
    pub fn acme_renewal(&self, host: &str, success: bool) {
        let counter = if success {
            &self.inner.acme_renewals_ok
        } else {
            &self.inner.acme_renewals_failed
        };
        counter.fetch_add(1, Ordering::Relaxed);
        let mut streaks = lock_recover(&self.inner.acme_renewal_failure_streaks);
        if success {
            streaks.insert(host.to_owned(), 0);
        } else {
            *streaks.entry(host.to_owned()).or_insert(0) += 1;
        }
    }

    /// Pull this tracker's strike/ban counters into every scrape under
    /// `scope` (`global` or a site host from the configuration).
    pub fn register_strikes(&self, scope: String, tracker: StrikeTracker) {
        lock_recover(&self.inner.strike_trackers).push((scope, tracker));
    }

    /// Replace the upstream health set rendered in every scrape (#15).
    pub fn set_health_entries(
        &self,
        entries: std::collections::HashMap<String, Arc<crate::health::HealthEntry>>,
    ) {
        *lock_recover(&self.inner.health_entries) = entries;
    }

    /// Render every counter and gauge in Prometheus text format.
    /// `tunnels_active` lives in `AppState` (the drain logic owns it),
    /// so it is passed in rather than duplicated here.
    pub fn render(&self, tunnels_active: usize) -> String {
        let mut out = String::with_capacity(2048);
        let inner = &self.inner;

        out.push_str("# HELP rook_connections_accepted_total Connections accepted, by listener.\n");
        out.push_str("# TYPE rook_connections_accepted_total counter\n");
        for (name, listener) in LISTENERS {
            let value = inner.connections_accepted[listener.index()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "rook_connections_accepted_total{{listener=\"{name}\"}} {value}"
            );
        }

        out.push_str("# HELP rook_connections_rejected_total Connections refused before service, by listener.\n");
        out.push_str("# TYPE rook_connections_rejected_total counter\n");
        for (name, listener) in LISTENERS {
            let value = inner.connections_rejected[listener.index()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "rook_connections_rejected_total{{listener=\"{name}\"}} {value}"
            );
        }

        out.push_str("# HELP rook_connections_active Open connections, by listener.\n");
        out.push_str("# TYPE rook_connections_active gauge\n");
        for (name, listener) in LISTENERS {
            let value = inner.connections_active[listener.index()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "rook_connections_active{{listener=\"{name}\"}} {value}"
            );
        }

        let _ = writeln!(
            out,
            "# HELP rook_requests_total Client requests that entered the proxy.\n# TYPE rook_requests_total counter\nrook_requests_total {}",
            inner.requests.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP rook_access_log_dropped_total Access-log entries dropped (queue full or disk error); audit entries were lost.\n# TYPE rook_access_log_dropped_total counter\nrook_access_log_dropped_total {}",
            inner.access_log_dropped.load(Ordering::Relaxed)
        );

        let generation = inner.config_generation.load(Ordering::Relaxed);
        let sha = inner
            .config_sha256
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let _ = writeln!(
            out,
            "# HELP rook_config_generation Config generation: 1 at boot, +1 per applied reload (#14).\n# TYPE rook_config_generation gauge\nrook_config_generation {generation}"
        );
        let _ = writeln!(
            out,
            "# HELP rook_config_info The live config's file hash (#14).\n# TYPE rook_config_info gauge\nrook_config_info{{sha256=\"{sha}\"}} 1"
        );

        out.push_str("# HELP rook_config_reloads_total Config reload attempts, by result (#14).\n");
        out.push_str("# TYPE rook_config_reloads_total counter\n");
        for (result, slot) in [("applied", 0), ("refused", 1), ("failed", 2)] {
            let _ = writeln!(
                out,
                "rook_config_reloads_total{{result=\"{}\"}} {}",
                result,
                inner.config_reloads[slot].load(Ordering::Relaxed)
            );
        }

        out.push_str("# HELP rook_responses_total Responses sent, by status class.\n");
        out.push_str("# TYPE rook_responses_total counter\n");
        for (index, value) in inner.responses_by_class.iter().enumerate() {
            let value = value.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "rook_responses_total{{class=\"{}xx\"}} {value}",
                index + 1
            );
        }

        let _ = writeln!(
            out,
            "# HELP rook_tls_handshake_failures_total TLS handshakes that failed or timed out.\n# TYPE rook_tls_handshake_failures_total counter\nrook_tls_handshake_failures_total {}",
            inner.tls_handshake_failures.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP rook_upstream_failures_total Upstream requests that failed or timed out.\n# TYPE rook_upstream_failures_total counter\nrook_upstream_failures_total {}",
            inner.upstream_failures.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP rook_upstream_retries_total Requests retried once on a fresh upstream connection after a pooled connection died (safe methods without bodies only).\n# TYPE rook_upstream_retries_total counter\nrook_upstream_retries_total {}",
            inner.upstream_retries.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP rook_upstream_connections_opened_total TCP connections opened to upstreams. Compare with rook_requests_total: connections opened per request should sit far below 1 at steady state.\n# TYPE rook_upstream_connections_opened_total counter\nrook_upstream_connections_opened_total {}",
            inner.upstream_connections_opened.load(Ordering::Relaxed)
        );

        out.push_str("# HELP rook_upstream_request_duration_seconds Time from starting an upstream request (connect included) to its outcome: response head for HTTP, validated 101 for WebSockets. Failed and timed-out requests are included (they are also counted in rook_upstream_failures_total); a timeout's elapsed is a lower bound.\n");
        out.push_str("# TYPE rook_upstream_request_duration_seconds histogram\n");
        for (name, kind) in UPSTREAM_KINDS {
            let index = kind.index();
            let mut cumulative = 0u64;
            for (slot, le) in UPSTREAM_LATENCY_BUCKETS.iter().enumerate() {
                cumulative += inner.upstream_latency_slots[index][slot].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "rook_upstream_request_duration_seconds_bucket{{kind=\"{name}\",le=\"{le}\"}} {cumulative}"
                );
            }
            let total = cumulative
                + inner.upstream_latency_slots[index][UPSTREAM_LATENCY_SLOTS - 1]
                    .load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "rook_upstream_request_duration_seconds_bucket{{kind=\"{name}\",le=\"+Inf\"}} {total}"
            );
            let micros = inner.upstream_latency_sum_micros[index].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "rook_upstream_request_duration_seconds_sum{{kind=\"{name}\"}} {}",
                micros as f64 / 1_000_000.0
            );
            let _ = writeln!(
                out,
                "rook_upstream_request_duration_seconds_count{{kind=\"{name}\"}} {total}"
            );
        }
        if let Some(bytes) = resident_memory_bytes() {
            let _ = writeln!(
                out,
                "# HELP rook_process_resident_memory_bytes Current resident set size of the rookd process.\n# TYPE rook_process_resident_memory_bytes gauge\nrook_process_resident_memory_bytes {bytes}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP rook_acme_renewals_total ACME issuance/renewal attempts, by result.\n# TYPE rook_acme_renewals_total counter\nrook_acme_renewals_total{{result=\"success\"}} {}\nrook_acme_renewals_total{{result=\"failure\"}} {}",
            inner.acme_renewals_ok.load(Ordering::Relaxed),
            inner.acme_renewals_failed.load(Ordering::Relaxed)
        );

        out.push_str("# HELP rook_acme_renewal_consecutive_failures Consecutive ACME issuance/renewal failures, reset on success.\n# TYPE rook_acme_renewal_consecutive_failures gauge\n");
        let streaks = lock_recover(&inner.acme_renewal_failure_streaks);
        let mut hosts: Vec<&String> = streaks.keys().collect();
        hosts.sort();
        for host in hosts {
            let _ = writeln!(
                out,
                "rook_acme_renewal_consecutive_failures{{host=\"{}\"}} {}",
                escape_label(host),
                streaks[host]
            );
        }
        drop(streaks);

        let _ = writeln!(
            out,
            "# HELP rook_tunnels_active Open WebSocket tunnels.\n# TYPE rook_tunnels_active gauge\nrook_tunnels_active {tunnels_active}"
        );
        out.push_str("# HELP rook_websocket_upgrades_total WebSocket upgrade attempts, by transport (h1/h2) and result.\n# TYPE rook_websocket_upgrades_total counter\n");
        for transport in [WsTransport::H1, WsTransport::H2] {
            for (result, index) in [("accept", 0), ("refuse", 1)] {
                let value =
                    inner.websocket_upgrades[transport.index()][index].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "rook_websocket_upgrades_total{{transport=\"{}\",result=\"{result}\"}} {value}",
                    transport.label(),
                );
            }
        }

        out.push_str("# HELP rook_strikes_total Strikes recorded, by scope and reason.\n");
        out.push_str("# TYPE rook_strikes_total counter\n");
        out.push_str("# HELP rook_bans_total Bans applied (enforcing mode), by scope.\n");
        out.push_str("# TYPE rook_bans_total counter\n");
        out.push_str(
            "# HELP rook_would_ban_total Bans log-only mode would have applied, by scope.\n",
        );
        out.push_str("# TYPE rook_would_ban_total counter\n");
        out.push_str("# HELP rook_ban_rejected_total Requests a ban rejected, by scope.\n");
        out.push_str("# TYPE rook_ban_rejected_total counter\n");
        let trackers = lock_recover(&inner.strike_trackers);
        let mut snapshots = Vec::with_capacity(trackers.len());
        for (scope, tracker) in trackers.iter() {
            snapshots.push((scope.clone(), tracker.metrics()));
        }
        drop(trackers);
        for (scope, (strikes, bans, would_ban, rejected)) in &snapshots {
            let scope = escape_label(scope);
            for (reason, count) in strikes {
                let _ = writeln!(
                    out,
                    "rook_strikes_total{{scope=\"{scope}\",reason=\"{reason}\"}} {count}"
                );
            }
            let _ = writeln!(out, "rook_bans_total{{scope=\"{scope}\"}} {bans}");
            let _ = writeln!(out, "rook_would_ban_total{{scope=\"{scope}\"}} {would_ban}");
            let _ = writeln!(
                out,
                "rook_ban_rejected_total{{scope=\"{scope}\"}} {rejected}"
            );
        }

        // Upstream health (#15): healthy gauge + mark/probe counters,
        // labelled by the normalized authority.
        type HealthSnapshot = (bool, u64, u64, u64, u64);
        let health = lock_recover(&inner.health_entries);
        let mut health_snapshots: Vec<(String, HealthSnapshot)> = health
            .iter()
            .map(|(authority, entry)| (authority.clone(), entry.snapshot()))
            .collect();
        drop(health);
        health_snapshots.sort_by(|left, right| left.0.cmp(&right.0));
        out.push_str(
            "# HELP rook_upstream_healthy Upstream currently usable: 1 up, 0 marked down (#15).\n",
        );
        out.push_str("# TYPE rook_upstream_healthy gauge\n");
        for (authority, (healthy, _, _, _, _)) in &health_snapshots {
            let authority = escape_label(authority);
            let _ = writeln!(
                out,
                "rook_upstream_healthy{{upstream=\"{authority}\"}} {}",
                i32::from(*healthy)
            );
        }
        out.push_str(
            "# HELP rook_upstream_marks_total Upstream health state marks, by direction (#15).\n",
        );
        out.push_str("# TYPE rook_upstream_marks_total counter\n");
        for (authority, (_, down, up, _, _)) in &health_snapshots {
            let authority = escape_label(authority);
            let _ = writeln!(
                out,
                "rook_upstream_marks_total{{upstream=\"{authority}\",state=\"down\"}} {down}"
            );
            let _ = writeln!(
                out,
                "rook_upstream_marks_total{{upstream=\"{authority}\",state=\"up\"}} {up}"
            );
        }
        out.push_str("# HELP rook_upstream_probes_total Active health probes, by result (#15).\n");
        out.push_str("# TYPE rook_upstream_probes_total counter\n");
        for (authority, (_, _, _, ok, failed)) in &health_snapshots {
            let authority = escape_label(authority);
            let _ = writeln!(
                out,
                "rook_upstream_probes_total{{upstream=\"{authority}\",result=\"ok\"}} {ok}"
            );
            let _ = writeln!(
                out,
                "rook_upstream_probes_total{{upstream=\"{authority}\",result=\"failed\"}} {failed}"
            );
        }

        out
    }
}

/// Label values come from configuration, not requests, but escaping is
/// cheap insurance against a config string ever containing a quote.
fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Current resident set size of this process, in bytes, via the
/// `memory-stats` crate (its per-platform `unsafe` stays outside this
/// `#![forbid(unsafe_code)]` crate; Linux/Android, macOS/iOS, FreeBSD
/// and Windows are covered). Unsupported platforms return `None` and
/// the gauge is simply omitted from the scrape.
fn resident_memory_bytes() -> Option<u64> {
    memory_stats::memory_stats().map(|stats| stats.physical_mem as u64)
}

fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strike::{StrikeRules, StrikeTracker};

    #[test]
    fn counters_render_with_closed_label_sets() {
        let metrics = Metrics::default();
        {
            let _guard = metrics.connection_accepted(Listener::Http);
            let _guard = metrics.connection_accepted(Listener::Http);
            let _guard = metrics.connection_accepted(Listener::Https);
            metrics.connection_rejected(Listener::Https);
            metrics.request();
            metrics.request();
            metrics.response(200);
            metrics.response(404);
            metrics.response(502);
            metrics.tls_handshake_failed();
            metrics.upstream_failed();
            metrics.acme_renewal("example.com", true);
            metrics.acme_renewal("example.com", false);

            let rendered = metrics.render(3);
            assert!(rendered.contains("rook_connections_accepted_total{listener=\"http\"} 2"));
            assert!(rendered.contains("rook_connections_active{listener=\"http\"} 2"));
            assert!(rendered.contains("rook_connections_active{listener=\"https\"} 1"));
            assert!(rendered.contains("rook_connections_rejected_total{listener=\"https\"} 1"));
            assert!(rendered.contains("rook_requests_total 2"));
            assert!(rendered.contains("rook_responses_total{class=\"2xx\"} 1"));
            assert!(rendered.contains("rook_responses_total{class=\"4xx\"} 1"));
            assert!(rendered.contains("rook_responses_total{class=\"5xx\"} 1"));
            assert!(rendered.contains("rook_tls_handshake_failures_total 1"));
            assert!(rendered.contains("rook_upstream_failures_total 1"));
            assert!(rendered.contains("rook_acme_renewals_total{result=\"success\"} 1"));
            assert!(rendered.contains("rook_acme_renewals_total{result=\"failure\"} 1"));
            assert!(
                rendered.contains("rook_acme_renewal_consecutive_failures{host=\"example.com\"} 1")
            );
            assert!(rendered.contains("rook_tunnels_active 3"));
        }

        // Gauges drop with their guards.
        assert!(
            metrics
                .render(0)
                .contains("rook_connections_active{listener=\"http\"} 0")
        );
    }

    #[test]
    fn acme_failure_streaks_are_per_host_and_reset_on_success() {
        let metrics = Metrics::default();
        metrics.acme_renewal("example.com", false);
        metrics.acme_renewal("example.com", false);
        metrics.acme_renewal("example.org", false);
        metrics.acme_renewal("example.com", true);
        metrics.acme_renewal("example.org", false);
        let rendered = metrics.render(0);
        assert!(
            rendered.contains("rook_acme_renewal_consecutive_failures{host=\"example.com\"} 0")
        );
        assert!(
            rendered.contains("rook_acme_renewal_consecutive_failures{host=\"example.org\"} 2")
        );
    }

    #[test]
    fn strike_counters_render_per_scope() {
        let metrics = Metrics::default();
        let tracker = StrikeTracker::new(
            StrikeRules {
                enabled: true,
                log_only: true,
                threshold: 1,
                ..StrikeRules::default()
            },
            8,
            std::time::Duration::from_secs(60),
            Vec::new(),
            "example.com".to_owned(),
        );
        metrics.register_strikes("example.com".to_owned(), tracker.clone());
        tracker.strike(
            std::net::IpAddr::from(std::net::Ipv4Addr::new(203, 0, 113, 1)),
            crate::strike::StrikeReason::UnknownHost,
        );
        let rendered = metrics.render(0);
        assert!(
            rendered
                .contains("rook_strikes_total{scope=\"example.com\",reason=\"unknown-host\"} 1")
        );
        assert!(rendered.contains("rook_would_ban_total{scope=\"example.com\"} 1"));
        assert!(rendered.contains("rook_bans_total{scope=\"example.com\"} 0"));
    }

    #[test]
    fn labels_are_escaped() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn upstream_latency_renders_cumulative_histogram() {
        let metrics = Metrics::default();
        // 3 ms -> bucket 0.005; 40 ms -> 0.05; 700 ms -> 1.0;
        // 60 s -> overflow slot (only visible in le="+Inf").
        metrics.upstream_latency(UpstreamKind::Http, std::time::Duration::from_millis(3));
        metrics.upstream_latency(UpstreamKind::Http, std::time::Duration::from_millis(40));
        metrics.upstream_latency(UpstreamKind::Http, std::time::Duration::from_millis(700));
        metrics.upstream_latency(UpstreamKind::Http, std::time::Duration::from_secs(60));
        metrics.upstream_latency(UpstreamKind::WebSocket, std::time::Duration::from_millis(8));

        let rendered = metrics.render(0);
        // Cumulative: each le line counts everything at or below it.
        assert!(
            rendered.contains(
                "rook_upstream_request_duration_seconds_bucket{kind=\"http\",le=\"0.005\"} 1"
            ),
            "{rendered}"
        );
        assert!(rendered.contains(
            "rook_upstream_request_duration_seconds_bucket{kind=\"http\",le=\"0.05\"} 2"
        ));
        assert!(
            rendered.contains(
                "rook_upstream_request_duration_seconds_bucket{kind=\"http\",le=\"1\"} 3"
            )
        );
        assert!(
            rendered.contains(
                "rook_upstream_request_duration_seconds_bucket{kind=\"http\",le=\"30\"} 3"
            )
        );
        assert!(rendered.contains(
            "rook_upstream_request_duration_seconds_bucket{kind=\"http\",le=\"+Inf\"} 4"
        ));
        assert!(rendered.contains("rook_upstream_request_duration_seconds_count{kind=\"http\"} 4"));
        // Sum: 3 + 40 + 700 + 60000 ms = 60.743 s.
        assert!(
            rendered.contains("rook_upstream_request_duration_seconds_sum{kind=\"http\"} 60.743")
        );
        // Kinds are independent series.
        assert!(
            rendered.contains("rook_upstream_request_duration_seconds_count{kind=\"websocket\"} 1")
        );
        assert!(rendered.contains(
            "rook_upstream_request_duration_seconds_bucket{kind=\"websocket\",le=\"0.01\"} 1"
        ));
    }

    #[test]
    fn resident_memory_gauge_renders_on_supported_platforms() {
        let bytes = resident_memory_bytes().expect("getrusage works on unix test targets");
        assert!(bytes > 0);
        let rendered = Metrics::default().render(0);
        assert!(
            rendered.contains("# TYPE rook_process_resident_memory_bytes gauge"),
            "{rendered}"
        );
        // The gauge line carries a plausible value. Render samples RSS
        // again, so the number need not equal the sample above — parse
        // the rendered one instead of comparing.
        let rendered_bytes: u64 = rendered
            .lines()
            .find_map(|line| line.strip_prefix("rook_process_resident_memory_bytes "))
            .and_then(|value| value.parse().ok())
            .expect("gauge line present and numeric");
        assert!(rendered_bytes > 0);
    }
}

#[test]
fn config_live_sets_generation_and_hash() {
    let metrics =
        Metrics::with_access_log_dropped(std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)));
    metrics.config_live("aa11");
    metrics.config_live("bb22");
    let rendered = metrics.render(0);
    assert!(rendered.contains("rook_config_generation 2"), "{rendered}");
    assert!(
        rendered.contains("rook_config_info{sha256=\"bb22\"} 1"),
        "{rendered}"
    );
}
