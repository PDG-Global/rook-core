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

//! Upstream health checks (#15): passive failure marking (always on)
//! plus optional active probing.
//!
//! Security posture (Ben, design review): a probe VERIFIES — an https
//! upstream is probed with the same per-authority TLS policy the request
//! path uses (roots, server_name, TLS floor, live from the config view),
//! so a bad-certificate upstream can never be probed UP. Health state
//! never relaxes verification: fail-open when every upstream is down
//! still runs the full request path, TLS checks included.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::config::{Config, upstream_authority_key};

/// One upstream authority's health state. Entries are shared between the
/// metrics registry and the config view and CARRY ACROSS RELOADS for
/// unchanged authorities — a reload does not resurrect a dead upstream.
#[derive(Default)]
pub struct HealthEntry {
    /// `Some(until)` while the upstream is marked down.
    down_until: Mutex<Option<Instant>>,
    /// One probe in flight per upstream (Ben #5): no pileups.
    probe_in_flight: AtomicBool,
    marks_down: AtomicU64,
    marks_up: AtomicU64,
    probes_ok: AtomicU64,
    probes_failed: AtomicU64,
}

impl HealthEntry {
    pub fn is_down(&self) -> bool {
        let guard = self.down_until.lock().unwrap_or_else(|e| e.into_inner());
        guard.is_some_and(|until| until > Instant::now())
    }

    /// Mark down until `now + cooldown`. Returns true on a transition.
    pub fn mark_down(&self, cooldown: Duration) -> bool {
        let until = Instant::now() + cooldown;
        let mut guard = self.down_until.lock().unwrap_or_else(|e| e.into_inner());
        let was_down = guard.is_some_and(|t| t > Instant::now());
        *guard = Some(until);
        drop(guard);
        self.marks_down.fetch_add(1, Ordering::Relaxed);
        !was_down
    }

    /// Clear a down mark. Returns true on a transition.
    pub fn mark_up(&self) -> bool {
        let mut guard = self.down_until.lock().unwrap_or_else(|e| e.into_inner());
        let was_down = guard.is_some();
        *guard = None;
        drop(guard);
        if was_down {
            self.marks_up.fetch_add(1, Ordering::Relaxed);
        }
        was_down
    }

    fn probe_started(&self) -> bool {
        !self.probe_in_flight.swap(true, Ordering::Relaxed)
    }

    fn probe_finished(&self, ok: bool) {
        self.probe_in_flight.store(false, Ordering::Relaxed);
        if ok {
            self.probes_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.probes_failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counters for the metrics render (labelled by authority).
    pub fn snapshot(&self) -> (bool, u64, u64, u64, u64) {
        (
            !self.is_down(),
            self.marks_down.load(Ordering::Relaxed),
            self.marks_up.load(Ordering::Relaxed),
            self.probes_ok.load(Ordering::Relaxed),
            self.probes_failed.load(Ordering::Relaxed),
        )
    }
}

/// All upstream health state for one config view, keyed by the
/// normalized upstream authority (the #17 key: scheme + case-folded host
/// + default-port-normalized, so metrics labels have one spelling).
#[derive(Default)]
pub struct HealthTable {
    entries: HashMap<String, Arc<HealthEntry>>,
}

impl HealthTable {
    /// Build the table for a config. Entries for authorities the previous
    /// view also had are carried over (same rule as strike trackers, #14).
    pub fn build(config: &Config, previous: Option<&HealthTable>) -> Self {
        let mut entries = HashMap::new();
        for site in &config.sites {
            for route in &site.routes {
                for upstream in &route.upstreams {
                    let Some(key) = upstream_authority_key(upstream) else {
                        continue;
                    };
                    entries.entry(key.clone()).or_insert_with(|| {
                        previous
                            .and_then(|table| table.entries.get(&key).cloned())
                            .unwrap_or_default()
                    });
                }
            }
        }
        Self { entries }
    }

    /// Is this upstream currently marked down?
    pub fn is_down(&self, uri: &http::Uri) -> bool {
        upstream_authority_key(uri)
            .and_then(|key| self.entries.get(&key))
            .is_some_and(|entry| entry.is_down())
    }

    /// Passive marking (#15): a connect-class failure marks the upstream
    /// down for `cooldown`. Responses — even 500s — never mark: an
    /// upstream that answered is alive.
    pub fn mark_down(&self, uri: &http::Uri, cooldown: Duration) {
        if cooldown.is_zero() {
            return; // cooldown = 0 disables passive marking (documented)
        }
        if let Some(key) = upstream_authority_key(uri)
            && let Some(entry) = self.entries.get(&key)
        {
            entry.mark_down(cooldown);
        }
    }

    /// The entries, for metric registration.
    pub fn entries(&self) -> &HashMap<String, Arc<HealthEntry>> {
        &self.entries
    }

    /// One probe target per authority: the URI to dial, and the entry to
    /// record into. The TLS policy is NOT captured here — the probe loop
    /// reads it from the live view at probe time (Ben #4), so a ca_file
    /// reload changes what the next probe trusts.
    pub fn probe_targets(&self, config: &Config) -> Vec<(http::Uri, Arc<HealthEntry>)> {
        let mut targets = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for site in &config.sites {
            for route in &site.routes {
                for upstream in &route.upstreams {
                    if let Some(key) = upstream_authority_key(upstream)
                        && seen.insert(key.clone())
                        && let Some(entry) = self.entries.get(&key)
                    {
                        targets.push((upstream.clone(), Arc::clone(entry)));
                    }
                }
            }
        }
        targets
    }
}

/// One transport-level probe: TCP connect, plus a verifying TLS handshake
/// when the upstream is https. No HTTP request, no application surface.
/// Never consumes request permits, never counts toward the churn meter —
/// probes have their own counters (Ben #6).
async fn probe_once(
    uri: &http::Uri,
    policy: Option<&crate::proxy::UpstreamTlsPolicy>,
    timeout: Duration,
) -> bool {
    // Fail closed: an https upstream whose policy is missing must not
    // degrade to a TCP-only check (unreachable through the config view,
    // which always has both — but a probe that "just dials" is exactly
    // the regression this module exists to prevent).
    if uri.scheme_str() == Some("https") && policy.is_none() {
        return false;
    }
    let Some(host) = uri.host().map(str::to_owned) else {
        return false;
    };
    let Some(port) = uri.port_u16().or_else(|| {
        Some(if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        })
    }) else {
        return false;
    };
    let dial = async {
        let stream = tokio::net::TcpStream::connect((host.as_str(), port))
            .await
            .ok()?;
        match policy {
            Some(policy) => {
                // Same name rule as the connector (#17): server_name
                // overrides WHAT is checked, never WHETHER; IPv6 brackets
                // come off the URL host before parsing.
                let name = match &policy.server_name {
                    Some(name) => name.clone(),
                    None => {
                        let bare = host
                            .strip_prefix('[')
                            .and_then(|host| host.strip_suffix(']'))
                            .unwrap_or(&host);
                        bare.to_owned()
                    }
                };
                let server_name = rustls::pki_types::ServerName::try_from(name).ok()?;
                let connector = tokio_rustls::TlsConnector::from(policy.client_config.clone());
                connector.connect(server_name, stream).await.ok()?;
                Some(())
            }
            None => Some(()),
        }
    };
    matches!(tokio::time::timeout(timeout, dial).await, Ok(Some(())))
}

/// The active-probe loop (opt-in: `[server.health] interval`). One loop,
/// reading the LIVE view each tick (Ben #4): probe policy, interval,
/// timeout and cooldown all follow a reload without task churn; removed
/// upstreams simply stop being probed, re-added ones start UP.
pub async fn run_health_probes(
    view: Arc<arc_swap::ArcSwap<crate::proxy::ConfigView>>,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
) {
    loop {
        // Interval/timeout/cooldown are read from the live view every
        // tick, so a reload applies them without restarting this loop.
        let (interval, timeout, cooldown) = {
            let current = view.load_full();
            let server = &current.config().server;
            (
                server.health_probe_interval,
                server.health_probe_timeout,
                server.upstream_down_cooldown,
            )
        };
        let Some(interval) = interval else {
            // Probing disabled: park until a reload enables it or shutdown.
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                _ = shutdown.recv() => return,
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown.recv() => return,
        }
        let current = view.load_full();
        for (uri, entry) in current.health().probe_targets(current.config()) {
            if !entry.probe_started() {
                continue; // a probe is already running for this upstream
            }
            let policy = current.upstream_tls_policy(&uri);
            let entry = entry.clone();
            tokio::spawn(async move {
                let ok = probe_once(&uri, policy.as_ref(), timeout).await;
                if ok {
                    entry.mark_up();
                } else {
                    entry.mark_down(cooldown);
                }
                entry.probe_finished(ok);
            });
        }
    }
}
