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

//! Config reload without restart (#14).
//!
//! SIGHUP triggers a reload: the file is re-read and validated (the same
//! path `rookd --check` uses), changes a reload cannot honour are
//! refused by name, and everything else is built fully off to the side
//! and swapped in as ONE pointer (`AppState`'s [`ConfigView`]). A failed
//! or refused reload never touches the running config, so rollback is
//! not an operation: the old config simply never stopped running.
//!
//! Refused in v1 (log names the field; restart required): listen
//! addresses, the TLS version floor, the metrics listener, the access
//! log's file settings, and ACME state/trust/directory settings. These
//! need socket rebind with drain or writer/account re-initialisation —
//! an honest refusal beats a subtle half-swap.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use tracing::{error, info, warn};

use crate::certificates::CertificateStore;
use crate::config::Config;
use crate::proxy::{AppState, ConfigView};
use crate::server;
use crate::trust::TrustPolicy;

/// The TLS world the HTTPS listener and the certificate poll share,
/// swapped as one on reload so a handshake and the 2-second poll always
/// see the same store+config pair (never a new store with an old TLS
/// config).
pub struct HttpsWorld {
    pub certificates: Arc<CertificateStore>,
    pub server_config: Arc<rustls::ServerConfig>,
}

/// The shared, swappable TLS world. `None` until HTTPS is configured.
pub type SharedHttpsWorld = Arc<arc_swap::ArcSwapOption<HttpsWorld>>;

pub fn shared_https_world(world: Option<HttpsWorld>) -> SharedHttpsWorld {
    Arc::new(arc_swap::ArcSwapOption::from_pointee(world))
}

/// Build the TLS world for a validated config. The TLS floor is
/// refuse-listed, so `allow_tls12` here always equals the running
/// value — the rebuild can never silently default it.
fn build_https_world(config: &Config) -> Result<Option<HttpsWorld>> {
    if config.server.https_listen.is_none() {
        return Ok(None);
    }
    let certificates = CertificateStore::load(&config.sites)?;
    let server_config = certificates.server_config(config.server.allow_tls12)?;
    certificates.init_client_configs(config.server.allow_tls12)?;
    Ok(Some(HttpsWorld {
        certificates,
        server_config,
    }))
}

/// Per-site ACME tasks, keyed by the site's first host so a reload can
/// tell added, removed and changed sites apart.
#[derive(Default)]
pub struct AcmeTasks {
    tasks: Mutex<HashMap<String, (crate::config::SiteConfig, tokio::task::AbortHandle)>>,
}

/// Reconcile running ACME tasks with a site set: added or changed sites
/// (re)spawn, removed sites are aborted — an aborted task's deny-exempt
/// challenge path dies with it. An unchanged site's task keeps running;
/// it may hold the previous certificate store, which is safe: issuance
/// writes versioned pairs to disk first and the live store's 2-second
/// poll picks the new certificate up from there.
pub fn reconcile_acme(
    registry: &AcmeTasks,
    sites: &[crate::config::SiteConfig],
    state: &Arc<AppState>,
    world: &SharedHttpsWorld,
    trust: &Arc<TrustPolicy>,
) {
    let mut tasks = registry.tasks.lock().unwrap_or_else(|e| e.into_inner());
    let wanted: HashMap<String, crate::config::SiteConfig> = sites
        .iter()
        .filter(|site| site.acme.is_some())
        .filter_map(|site| site.hosts.first().map(|host| (host.clone(), site.clone())))
        .collect();
    tasks.retain(|host, (running, handle)| match wanted.get(host) {
        Some(site) if *site == *running => true,
        _ => {
            handle.abort();
            info!(site = %host, "ACME task stopped (site removed or ACME config changed)");
            false
        }
    });
    for (host, site) in wanted {
        if tasks.contains_key(&host) {
            continue;
        }
        let Some(current) = world
            .load_full()
            .as_ref()
            .map(|w| Arc::clone(&w.certificates))
        else {
            break;
        };
        let handle = tokio::spawn({
            let state = Arc::clone(state);
            let trust = Arc::clone(trust);
            let site_for_task = site.clone();
            let host_for_log = host.clone();
            async move {
                crate::acme::run_site(site_for_task, state, current, trust).await;
                warn!(site = %host_for_log, "ACME task exited");
            }
        });
        tasks.insert(host.clone(), (site, handle.abort_handle()));
        info!(site = %host, "ACME task started");
    }
}

/// Fields a reload cannot honour in v1, compared by name so the refusal
/// line tells the operator exactly what needs a restart.
fn refused_changes(old: &Config, new: &Config) -> Vec<String> {
    let mut refused = Vec::new();
    if old.server.listen != new.server.listen {
        refused.push("server.listen".to_owned());
    }
    if old.server.https_listen != new.server.https_listen {
        refused.push("server.https_listen".to_owned());
    }
    if old.server.allow_tls12 != new.server.allow_tls12 {
        refused.push("server.allow_tls12".to_owned());
    }
    // Structural server settings are read ONCE at startup: the limiter
    // table sizes, the upstream client's pool/timeout build, the global
    // strike rules and the drain budget. Without a refusal they would
    // silently keep the boot values on a reload — worse than an error.
    if old.server.max_connections != new.server.max_connections
        || old.server.max_connections_per_ip != new.server.max_connections_per_ip
        || old.server.max_tracked_clients != new.server.max_tracked_clients
    {
        refused.push("server connection/tracking table sizes".to_owned());
    }
    if old.server.upstream_connect_timeout != new.server.upstream_connect_timeout
        || old.server.upstream_pool_idle != new.server.upstream_pool_idle
        || old.server.upstream_pool_idle_timeout != new.server.upstream_pool_idle_timeout
    {
        refused.push("server upstream pool/connect settings".to_owned());
    }
    if old.server.max_connections_per_upstream != new.server.max_connections_per_upstream
        || old.server.max_upstream_per_ip != new.server.max_upstream_per_ip
    {
        refused.push("server upstream limiter sizes".to_owned());
    }
    // The blocklist poll task spawns only when a file is configured, and
    // the strike exemption set is baked into the trackers at build.
    if old.server.blocklist_file != new.server.blocklist_file {
        refused.push("server.blocklist_file".to_owned());
    }
    if old.server.trusted_proxies != new.server.trusted_proxies
        || old.server.cloudflare_ranges != new.server.cloudflare_ranges
        || old.server.strike_allowlist != new.server.strike_allowlist
    {
        refused.push("server trusted-proxies/ranges (strike exemptions)".to_owned());
    }
    if old.server.strikes != new.server.strikes {
        refused.push("server.strikes (global rules)".to_owned());
    }
    if old.server.shutdown_drain != new.server.shutdown_drain {
        refused.push("server.shutdown_drain".to_owned());
    }
    // The downstream framing cap / slowloris read timeout and the
    // upstream client header buffer are built ONCE at startup (server.rs
    // boot + AppState::new); a reload must refuse a change, not silently
    // keep the boot value (Ben, #45 round 1: F1/F2).
    if old.server.max_header_bytes != new.server.max_header_bytes
        || old.server.header_read_timeout != new.server.header_read_timeout
    {
        refused.push("server header framing limits".to_owned());
    }
    if old.metrics.enabled != new.metrics.enabled || old.metrics.listen != new.metrics.listen {
        refused.push("metrics".to_owned());
    }
    let (oa, na) = (&old.access_log, &new.access_log);
    if oa.enabled != na.enabled
        || oa.path != na.path
        || oa.rotate_bytes != na.rotate_bytes
        || oa.keep != na.keep
        || oa.retain_days != na.retain_days
    {
        refused.push("access_log file settings".to_owned());
    }
    // ACME state, trust root and directory define the account and its
    // store layout; changing them is a re-initialisation, not a reload.
    let acme_fixed = |site: &crate::config::SiteConfig| {
        site.acme.as_ref().map(|a| {
            (
                a.state_dir.clone(),
                a.trusted_root.clone(),
                a.directory_url.clone(),
            )
        })
    };
    for new_site in &new.sites {
        let Some(first) = new_site.hosts.first() else {
            continue;
        };
        let old_fixed = old
            .sites
            .iter()
            .find(|s| s.hosts.first() == Some(first))
            .map(acme_fixed);
        if old_fixed.is_some() && old_fixed != Some(acme_fixed(new_site)) {
            refused.push(format!("sites[{first}].acme state/trust/directory"));
        }
    }
    refused
}

/// sha256 of the config file, hex — the value behind
/// `rook_config_info{sha256=...}` so an operator can confirm WHICH file
/// is live without log access.
fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// What one reload attempt did.
pub enum ReloadOutcome {
    Applied,
    Refused(Vec<String>),
    Failed(anyhow::Error),
}

/// One reload: load + validate (the `--check` path), refuse what v1
/// cannot swap, build the new world fully, then swap. Any failure keeps
/// the running config untouched.
pub fn reload_once(
    config_path: &Path,
    state: &Arc<AppState>,
    world: &SharedHttpsWorld,
    acme: &AcmeTasks,
    trust: &Arc<TrustPolicy>,
    metrics: &crate::metrics::Metrics,
) -> ReloadOutcome {
    let attempt = (|| -> Result<ReloadOutcome> {
        let (config, bytes) = Config::load_with_bytes(config_path)?;
        server::validate_local(&config)?;
        let sha256_hex = hex_sha256(&bytes);
        let current = state.view();
        let refused = refused_changes(&current.config, &config);
        if !refused.is_empty() {
            return Ok(ReloadOutcome::Refused(refused));
        }
        let new_world = build_https_world(&config)?;
        // A ca_file that went missing or unparseable since validation
        // fails the WHOLE reload — the running view keeps serving.
        let view = ConfigView::build_for_reload(Arc::new(config), metrics, &current)?;
        drop(current);
        // Swap order: the TLS world first, then the request view. A
        // handshake between the two swaps pairs the new store with
        // still-old routing for one connection at most; requests keep a
        // consistent snapshot either way.
        world.store(new_world.map(Arc::new));
        state.swap_view(view);
        reconcile_acme(acme, &state.view().config.sites, state, world, trust);
        metrics.config_live(&sha256_hex);
        Ok(ReloadOutcome::Applied)
    })();
    let attempt = attempt.unwrap_or_else(ReloadOutcome::Failed);
    match &attempt {
        ReloadOutcome::Applied => {
            metrics.config_reload("applied");
            info!(path = %config_path.display(), "configuration reloaded");
        }
        ReloadOutcome::Refused(fields) => {
            metrics.config_reload("refused");
            error!(
                fields = %fields.join(", "),
                "reload refused: these settings need a restart"
            );
        }
        ReloadOutcome::Failed(error) => {
            metrics.config_reload("failed");
            error!(error = %format!("{error:#}"), "reload failed; running config unchanged");
        }
    }
    attempt
}

/// The SIGHUP loop: the signal only notifies; the orchestration runs
/// here in task context (never in signal context).
pub async fn run_sighup(
    config_path: PathBuf,
    state: Arc<AppState>,
    world: SharedHttpsWorld,
    acme: Arc<AcmeTasks>,
    trust: Arc<TrustPolicy>,
) {
    let mut sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(sighup) => sighup,
        Err(error) => {
            error!(%error, "could not subscribe to SIGHUP; config reload disabled");
            return;
        }
    };
    let mut shutdown = state.subscribe_shutdown();
    loop {
        tokio::select! {
            _ = sighup.recv() => {
                reload_once(&config_path, &state, &world, &acme, &trust, &state.metrics);
            }
            _ = shutdown.recv() => return,
        }
    }
}
