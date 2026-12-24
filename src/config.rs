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
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use http::Uri;
use ipnet::IpNet;
use serde::Deserialize;
use thiserror::Error;

/// Complete proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub server: ServerConfig,
    pub sites: Vec<SiteConfig>,
    pub metrics: MetricsConfig,
    pub access_log: AccessLogConfig,
}

/// The loopback-only operational metrics endpoint (plan §8).
///
/// Disabled by default. The listener only ever binds a loopback
/// address: a non-loopback `listen` is a config error even while the
/// endpoint is disabled, so no edit can turn the file into a public
/// metrics listener. `listen` parses as a numeric `SocketAddr`, so a
/// hostname that might resolve differently on different hosts is a
/// parse error, not a loophole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
}

/// The structured access log (JSON lines), the request audit trail.
///
/// Disabled by default. Writes are best effort: a full channel or a disk
/// error drops entries and counts them — a request is never delayed or
/// failed by the log. The path is rotated by size, keeping `keep`
/// numbered files, so the audit trail cannot grow without bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessLogConfig {
    pub enabled: bool,
    /// The file the JSON lines are appended to.
    pub path: String,
    /// Rotate when the file reaches this many bytes (0 = never rotate).
    pub rotate_bytes: u64,
    /// Numbered files kept after rotation (0 = truncate on rotate).
    pub keep: u32,
    /// Days a rotated file is kept before pruning (0 = keep forever).
    /// Default 30, so the audit trail matches the retention policy.
    pub retain_days: u32,
    /// Path prefixes whose remaining segments are secrets and get
    /// redacted in the log (e.g. `/reset/`, `/verify/` →
    /// `/reset/[redacted]`). Empty by default; the per-site list belongs
    /// in the deploy config, not the public repo.
    pub redact_prefixes: Vec<String>,
    /// Case-insensitive redact-prefix matching (paths are
    /// case-sensitive in principle; some deployments route case-folded
    /// URLs). Off by default.
    pub redact_case_insensitive: bool,
}

impl Default for AccessLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: String::new(),
            rotate_bytes: 100 * 1024 * 1024,
            keep: 5,
            retain_days: 30,
            redact_prefixes: Vec::new(),
            redact_case_insensitive: false,
        }
    }
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 9188)),
        }
    }
}

/// Server-wide connection, request, and timeout limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub https_listen: Option<SocketAddr>,
    pub allow_tls12: bool,
    pub hsts_max_age: u64,
    pub hsts_include_subdomains: bool,
    pub hsts_preload: bool,
    pub blocklist_file: Option<PathBuf>,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub max_connections_per_upstream: usize,
    /// Idle upstream connections kept for reuse, per upstream host
    /// (hyper's `pool_max_idle_per_host`). When unset, follows
    /// `min(max_connections, max_connections_per_upstream)`; an explicit
    /// value is clamped to the same bound at load, so the pool can never
    /// hold more descriptors than the client or upstream concurrency
    /// limits allow in flight (Harry/Thomas, saturation windows
    /// 2026-11-13: under saturation the upstream working set tracks
    /// in-flight requests, so a small fixed pool turns overload into
    /// dial churn — positive feedback on a CPU-bound box; the fd budget
    /// check is what makes a large pool safe).
    pub upstream_pool_idle: usize,
    /// How long an idle pooled upstream connection is kept before the
    /// pool drops it (hyper's `pool_idle_timeout`). A burst's parked
    /// sockets drain afterwards instead of idling on a quiet box
    /// (Thomas, 2026-11-13).
    pub upstream_pool_idle_timeout: Duration,
    pub max_upstream_per_ip: usize,
    pub max_tracked_clients: usize,
    pub requests_per_second: u32,
    pub request_burst: u32,
    pub max_header_bytes: usize,
    pub max_request_body_bytes: u64,
    pub header_read_timeout: Duration,
    pub request_timeout: Duration,
    pub upstream_connect_timeout: Duration,
    /// Active upstream probing interval (#15); None = probing off
    /// (passive marking still runs). Set by `[server.health] interval`.
    pub health_probe_interval: Option<Duration>,
    /// Active probe timeout; always < the probe interval.
    pub health_probe_timeout: Duration,
    /// Passive mark-down duration after a connect-class failure.
    /// Zero disables passive marking (documented).
    pub upstream_down_cooldown: Duration,
    pub idle_timeout: Duration,
    pub websocket_idle_timeout: Duration,
    pub websocket_max_lifetime: Duration,
    pub shutdown_drain: Duration,
    pub trusted_proxies: Vec<IpNet>,
    pub cloudflare_ranges: Vec<IpNet>,
    /// Server-wide strike rules for the pre-site offences (malformed
    /// requests, unknown hosts, failed handshakes).
    pub strikes: StrikeRulesConfig,
    /// Addresses that are never struck or banned (operator allowlist).
    /// The trusted proxies and Cloudflare ranges are exempt on top of
    /// this, always.
    pub strike_allowlist: Vec<IpNet>,
}

/// Per-site ACME certificate management settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeConfig {
    pub contact: String,
    pub directory_url: String,
    pub state_dir: PathBuf,
    pub trusted_root: PathBuf,
    pub renew_before_days: u32,
    pub challenge: AcmeChallenge,
    pub dns: Option<AcmeDnsConfig>,
}

/// The ACME challenge a site proves control with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeChallenge {
    Http01,
    Dns01,
}

/// DNS-01 provider settings. The API token is resolved from the named
/// environment variable at load — the value never appears in the
/// configuration file.
///
/// `ca_file`, when set, REPLACES the compiled-in Mozilla roots for the
/// provider client. Rotating the token means restarting the daemon
/// (the value is read once, at load).
#[derive(Clone, PartialEq, Eq)]
pub struct AcmeDnsConfig {
    pub api_token: String,
    pub base_url: String,
    pub ca_file: Option<PathBuf>,
}

impl std::fmt::Debug for AcmeDnsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a secret; nothing printed may contain it.
        f.debug_struct("AcmeDnsConfig")
            .field("api_token", &"<redacted>")
            .field("base_url", &self.base_url)
            .field("ca_file", &self.ca_file)
            .finish()
    }
}

/// Virtual host and its ordered routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteConfig {
    pub acme: Option<AcmeConfig>,
    pub hosts: Vec<String>,
    /// Serve static files from this directory (GET/HEAD only). Mutually
    /// exclusive with `routes`.
    pub root: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// PEM file with the CA (or CAs) that sign accepted client
    /// certificates. Set together with `require_client_certificate`.
    pub client_ca_file: Option<PathBuf>,
    /// Require a client certificate signed by a CA in
    /// `client_ca_file`: the TLS handshake refuses connections without
    /// one (or with a certificate from another CA, or expired) before
    /// any HTTP request is read. When false the file is unused and
    /// behaviour is unchanged.
    pub require_client_certificate: bool,
    pub routes: Vec<RouteConfig>,
    pub strikes: StrikeRulesConfig,
    /// Upstream response headers that may keep their disclosure value
    /// (validated against [`crate::proxy::DISCLOSURE_HEADERS`]). Empty
    /// strips them all, which is the default.
    pub preserve_upstream_headers: Vec<String>,
    /// Request deny rules (method + path matcher with exceptions):
    /// matching requests get a 403 before any routing or upstream
    /// contact. Defense-in-depth blocks live here (e.g. an incident's
    /// legacy-API block).
    pub deny: Vec<DenyRuleConfig>,
}

/// One request deny rule: a request whose method is in `methods` and
/// whose path matches any of `paths` is refused with 403, unless the
/// path matches any of `except_paths`. Path entries are exact, or a
/// prefix+suffix match with one `*` anywhere (Caddy path-matcher
/// semantics: `/a/b` exact, `/a/b/*` prefix, `/a/*/refund` middle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyRuleConfig {
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub except_paths: Vec<String>,
}

/// Per-site strike/ban rules (plan §6). `None` disables the tracker for
/// the site; present-but-`log_only` is the default way to turn it on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrikeRulesConfig {
    pub enabled: bool,
    pub log_only: bool,
    pub threshold: u32,
    pub window_secs: u64,
    pub ban_secs: u64,
    pub trap_paths: Vec<String>,
}

impl Default for StrikeRulesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            log_only: true,
            threshold: 10,
            window_secs: 600,
            ban_secs: 3600,
            trap_paths: Vec::new(),
        }
    }
}

/// Route matching and upstream policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteConfig {
    pub prefix: String,
    pub upstreams: Vec<Uri>,
    /// TLS policy for `https://` upstreams (#17): extra trust roots, the
    /// TLS 1.2 compat opt-in and the SNI/verification name override.
    /// Verification itself (chain + name) is not configurable — it is
    /// always on; there is no insecure mode.
    pub upstream_tls: UpstreamTlsConfig,
    pub websocket: bool,
    pub origins: Vec<String>,
    pub allow_remote_http: bool,
    pub requests_per_second: Option<u32>,
    pub request_burst: Option<u32>,
}

/** TLS policy for a route's `https://` upstreams (#17). */
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamTlsConfig {
    /// PEM file with extra trust roots for these upstreams, scoped to
    /// exactly the upstreams that reference it: a private CA trusted for
    /// one upstream cannot mint a certificate another upstream accepts.
    pub ca_file: Option<PathBuf>,
    /// Allow TLS 1.2 to the upstream (rustls's 1.2 suites are
    /// ECDHE+AEAD only). Default false: TLS 1.3, mirroring the
    /// downstream posture.
    pub tls12: bool,
    /// SNI and certificate verification name override, for upstreams
    /// whose certificate name differs from the URL host (IP-literal
    /// upstreams verify against the IP SAN and need no override).
    pub server_name: Option<String>,
}

/// Configuration loading, decoding, or validation failure.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("could not read configuration {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("could not parse configuration TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid {field}: {message}")]
    Validation { field: String, message: String },
}

/// Outcome of the file-descriptor budget check (Harry/Thomas,
/// saturation window 2026-11-13): the worst case the process can be
/// asked to hold is `max_connections` client sockets plus
/// `max_connections_per_upstream` per upstream host plus the
/// listeners, and that sum has to sit comfortably under
/// `RLIMIT_NOFILE` or the box hits EMFILE under load — the failure
/// arrives at 3am, not at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdBudget {
    /// The sum is at or under half the limit.
    Within { total: u64, limit: u64 },
    /// The sum exceeds half the limit: worth an operator's eye.
    Warn {
        total: u64,
        limit: u64,
        dominant: &'static str,
    },
    /// The sum exceeds 90% of the limit: the process would hit EMFILE
    /// under load, so it refuses to start.
    Exceeds {
        total: u64,
        limit: u64,
        dominant: &'static str,
    },
}

/// Check the worst-case descriptor budget against `nofile_limit`
/// (the process's soft RLIMIT_NOFILE). Pure so the thresholds are
/// testable without rlimit fiddling.
pub fn fd_budget(
    max_connections: u64,
    max_connections_per_upstream: u64,
    upstreams: u64,
    listeners: u64,
    nofile: u64,
) -> FdBudget {
    let client = max_connections;
    let upstream = max_connections_per_upstream.saturating_mul(upstreams);
    let total = client.saturating_add(upstream).saturating_add(listeners);
    let dominant = if client >= upstream && client >= listeners {
        "client connections (server.max_connections)"
    } else if upstream >= listeners {
        "upstream connections (server.max_connections_per_upstream x upstream count)"
    } else {
        "listeners"
    };
    if total > nofile * 90 / 100 {
        FdBudget::Exceeds {
            total,
            limit: nofile,
            dominant,
        }
    } else if total > nofile / 2 {
        FdBudget::Warn {
            total,
            limit: nofile,
            dominant,
        }
    } else {
        FdBudget::Within {
            total,
            limit: nofile,
        }
    }
}

/// The process's soft RLIMIT_NOFILE, if the platform reports one.
/// `None` (unlimited, or a platform without the call) skips the check.
fn rlimit_nofile() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile).current
}

impl Config {
    /// Read, parse, and validate a TOML configuration file.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        Self::load_with_bytes(path).map(|(config, _)| config)
    }

    /// Load and also return the exact bytes the config was parsed from
    /// (#14): the reload path pins its live-config hash to what was
    /// read — one read, no TOCTOU window between hash and parse.
    pub fn load_with_bytes(path: &Path) -> Result<(Config, Vec<u8>), ConfigError> {
        let bytes = fs::read(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        // Strict UTF-8, same contract as read_to_string: a config with
        // invalid bytes is a load error, never silently lossy-parsed.
        let input = String::from_utf8(bytes).map_err(|error| ConfigError::Read {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
        })?;
        let config = Self::parse(&input)?;
        config.check_fd_budget()?;
        let bytes = input.into_bytes();
        Ok((config, bytes))
    }

    /// Worst-case descriptor budget against RLIMIT_NOFILE. Warns on
    /// stderr above 50% of the limit and refuses to load above 90%,
    /// naming the dominant term either way (a pool too big and a
    /// client cap too big are different fixes).
    fn check_fd_budget(&self) -> Result<(), ConfigError> {
        let Some(nofile) = rlimit_nofile() else {
            return Ok(());
        };
        let upstreams: u64 = self
            .sites
            .iter()
            .flat_map(|site| site.routes.iter())
            .map(|route| route.upstreams.len() as u64)
            .sum();
        let listeners =
            1 + u64::from(self.server.https_listen.is_some()) + u64::from(self.metrics.enabled);
        match fd_budget(
            self.server.max_connections as u64,
            self.server.max_connections_per_upstream as u64,
            upstreams,
            listeners,
            nofile,
        ) {
            FdBudget::Within { .. } => Ok(()),
            FdBudget::Warn {
                total,
                limit,
                dominant,
            } => {
                eprintln!(
                    "warning: worst-case descriptor budget {total} exceeds 50% of \
                     RLIMIT_NOFILE ({limit}); dominant term: {dominant}"
                );
                Ok(())
            }
            FdBudget::Exceeds {
                total,
                limit,
                dominant,
            } => Err(validation(
                "server",
                format!(
                    "worst-case descriptor budget {total} exceeds 90% of RLIMIT_NOFILE \
                     ({limit}); the process would hit EMFILE under load. Dominant term: \
                     {dominant}"
                ),
            )),
        }
    }

    /// Parse and validate TOML configuration. Durations are integer seconds.
    pub fn parse(input: &str) -> Result<Config, ConfigError> {
        Self::parse_with_env(input, &|name| std::env::var(name).ok())
    }

    /// Parsing with the environment lookup injected, so tests exercise
    /// the token-resolution rules without touching process state.
    fn parse_with_env(
        input: &str,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Config, ConfigError> {
        let raw = toml::from_str::<RawConfig>(input)?;
        build_config(raw, env)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    server: RawServerConfig,
    #[serde(default)]
    sites: Vec<RawSiteConfig>,
    #[serde(default)]
    metrics: RawMetricsConfig,
    #[serde(default)]
    access_log: RawAccessLogConfig,
}

/// `[server.health]` — active upstream probing (#15).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawHealthConfig {
    interval: Option<u64>,
    timeout: Option<u64>,
    cooldown: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawMetricsConfig {
    enabled: bool,
    listen: String,
}

impl Default for RawMetricsConfig {
    fn default() -> Self {
        let d = MetricsConfig::default();
        Self {
            enabled: d.enabled,
            listen: d.listen.to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAccessLogConfig {
    enabled: bool,
    path: String,
    rotate_bytes: u64,
    keep: u32,
    retain_days: u32,
    #[serde(default)]
    redact_prefixes: Vec<String>,
    #[serde(default)]
    redact_case_insensitive: bool,
}

impl Default for RawAccessLogConfig {
    fn default() -> Self {
        let d = AccessLogConfig::default();
        Self {
            enabled: d.enabled,
            path: d.path,
            rotate_bytes: d.rotate_bytes,
            keep: d.keep,
            retain_days: d.retain_days,
            redact_prefixes: Vec::new(),
            redact_case_insensitive: false,
        }
    }
}

impl TryFrom<RawAccessLogConfig> for AccessLogConfig {
    type Error = ConfigError;

    fn try_from(raw: RawAccessLogConfig) -> Result<Self, Self::Error> {
        if raw.enabled && raw.path.trim().is_empty() {
            return Err(validation("access_log", "enabled access log needs a path"));
        }
        // Bounds: keep+1 is used as a rotation bound and must not
        // overflow, and absurd rotation/retention values are almost always
        // a typo.
        if raw.keep >= 1_000 {
            return Err(validation("access_log.keep", "keep must be under 1000"));
        }
        if raw.retain_days >= 365_000 {
            return Err(validation(
                "access_log.retain_days",
                "retain_days absurdly large",
            ));
        }
        if raw.rotate_bytes > (1u64 << 40) {
            return Err(validation(
                "access_log.rotate_bytes",
                "rotate_bytes absurdly large",
            ));
        }
        Ok(AccessLogConfig {
            enabled: raw.enabled,
            path: raw.path,
            rotate_bytes: raw.rotate_bytes,
            keep: raw.keep,
            retain_days: raw.retain_days,
            redact_prefixes: raw.redact_prefixes,
            redact_case_insensitive: raw.redact_case_insensitive,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawServerConfig {
    listen: String,
    https_listen: Option<String>,
    allow_tls12: bool,
    hsts_max_age: u64,
    hsts_include_subdomains: bool,
    hsts_preload: bool,
    blocklist_file: Option<String>,
    max_connections: usize,
    max_connections_per_ip: usize,
    max_connections_per_upstream: usize,
    upstream_pool_idle: Option<usize>,
    upstream_pool_idle_timeout: u64,
    max_upstream_per_ip: usize,
    max_tracked_clients: usize,
    requests_per_second: u32,
    request_burst: u32,
    max_header_bytes: usize,
    max_request_body_bytes: u64,
    header_read_timeout: u64,
    request_timeout: u64,
    upstream_connect_timeout: u64,
    health: Option<RawHealthConfig>,
    idle_timeout: u64,
    websocket_idle_timeout: u64,
    websocket_max_lifetime: u64,
    shutdown_drain: u64,
    trusted_proxies: Vec<String>,
    cloudflare_ranges: Vec<String>,
    strikes: Option<RawStrikeRulesConfig>,
    strike_allowlist: Vec<String>,
}

impl Default for RawServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:80".to_owned(),
            https_listen: None,
            allow_tls12: false,
            hsts_max_age: 31536000,
            hsts_include_subdomains: false,
            hsts_preload: false,
            blocklist_file: None,
            max_connections: 4096,
            max_connections_per_ip: 256,
            max_connections_per_upstream: 1024,
            upstream_pool_idle: None,
            upstream_pool_idle_timeout: 30,
            max_upstream_per_ip: 64,
            max_tracked_clients: 10000,
            requests_per_second: 100,
            request_burst: 200,
            max_header_bytes: 32768,
            max_request_body_bytes: 1048576,
            header_read_timeout: 10,
            request_timeout: 30,
            upstream_connect_timeout: 5,
            health: None,
            idle_timeout: 60,
            websocket_idle_timeout: 300,
            websocket_max_lifetime: 3600,
            shutdown_drain: 15,
            trusted_proxies: Vec::new(),
            cloudflare_ranges: Vec::new(),
            strikes: None,
            strike_allowlist: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAcmeConfig {
    contact: String,
    directory_url: String,
    state_dir: String,
    trusted_root: String,
    renew_before_days: u32,
    challenge: Option<String>,
    dns: Option<RawAcmeDns>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAcmeDns {
    provider: String,
    api_token_env: String,
    base_url: Option<String>,
    ca_file: Option<String>,
}

impl Default for RawAcmeDns {
    fn default() -> Self {
        Self {
            provider: String::new(),
            api_token_env: String::new(),
            base_url: None,
            ca_file: None,
        }
    }
}

impl Default for RawAcmeConfig {
    fn default() -> Self {
        Self {
            contact: String::new(),
            directory_url: "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
            state_dir: "./rookd-acme".to_owned(),
            trusted_root: String::new(),
            renew_before_days: 30,
            challenge: None,
            dns: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSiteConfig {
    acme: Option<RawAcmeConfig>,
    hosts: Vec<String>,
    root: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    client_ca_file: Option<String>,
    require_client_certificate: bool,
    routes: Vec<RawRouteConfig>,
    strikes: Option<RawStrikeRulesConfig>,
    preserve_upstream_headers: Vec<String>,
    deny: Vec<RawDenyRuleConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawDenyRuleConfig {
    methods: Vec<String>,
    paths: Vec<String>,
    except_paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawStrikeRulesConfig {
    enabled: bool,
    log_only: bool,
    threshold: u32,
    window_secs: u64,
    ban_secs: u64,
    trap_paths: Vec<String>,
}

impl Default for RawStrikeRulesConfig {
    fn default() -> Self {
        let d = StrikeRulesConfig::default();
        Self {
            enabled: d.enabled,
            log_only: d.log_only,
            threshold: d.threshold,
            window_secs: d.window_secs,
            ban_secs: d.ban_secs,
            trap_paths: d.trap_paths,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRouteConfig {
    prefix: String,
    upstreams: Vec<String>,
    websocket: bool,
    origins: Vec<String>,
    allow_remote_http: bool,
    requests_per_second: Option<u32>,
    request_burst: Option<u32>,
    upstream_tls: RawUpstreamTlsConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawUpstreamTlsConfig {
    ca_file: Option<PathBuf>,
    tls12: bool,
    server_name: Option<String>,
}

impl TryFrom<RawConfig> for Config {
    type Error = ConfigError;

    fn try_from(raw: RawConfig) -> Result<Self, Self::Error> {
        build_config(raw, &|name| std::env::var(name).ok())
    }
}

fn build_config(
    raw: RawConfig,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Config, ConfigError> {
    let server = parse_server(raw.server)?;
    let metrics = parse_metrics(raw.metrics)?;
    if raw.sites.is_empty() {
        return Err(validation("sites", "at least one site is required"));
    }

    let mut sites = Vec::with_capacity(raw.sites.len());
    let mut hosts_seen = HashMap::new();
    for (site_index, raw_site) in raw.sites.into_iter().enumerate() {
        let site = parse_site(site_index, raw_site, &server, &mut hosts_seen, env)?;
        sites.push(site);
    }
    reject_metrics_upstream(&metrics, &sites)?;
    check_upstream_tls_conflicts(&sites)?;

    Ok(Config {
        server,
        sites,
        metrics,
        access_log: raw.access_log.try_into()?,
    })
}

fn parse_metrics(raw: RawMetricsConfig) -> Result<MetricsConfig, ConfigError> {
    // `SocketAddr` parsing never resolves hostnames: "localhost:9188"
    // is an error here, which is what keeps the loopback check below
    // from depending on DNS.
    let listen = raw.listen.parse::<SocketAddr>().map_err(|error| {
        validation("metrics.listen", format!("invalid socket address: {error}"))
    })?;
    if !listen.ip().is_loopback() {
        return Err(validation(
            "metrics.listen",
            "metrics only binds loopback addresses; a public metrics listener is never allowed",
        ));
    }
    Ok(MetricsConfig {
        enabled: raw.enabled,
        listen,
    })
}

/// Thomas's guard: a route or tunnel whose upstream *is* the metrics
/// listener would publish `/metrics` through the proxy even though the
/// listener itself is loopback-only. Reject the literal case at load;
/// names that resolve to the listener later are refused at connect
/// time by the guarded connector (see `proxy::GuardedConnector`).
fn reject_metrics_upstream(
    metrics: &MetricsConfig,
    sites: &[SiteConfig],
) -> Result<(), ConfigError> {
    if !metrics.enabled {
        return Ok(());
    }
    for (site_index, site) in sites.iter().enumerate() {
        for (route_index, route) in site.routes.iter().enumerate() {
            for (upstream_index, upstream) in route.upstreams.iter().enumerate() {
                if upstream_matches_listener(upstream, metrics.listen) {
                    return Err(validation(
                        format!(
                            "sites[{site_index}].routes[{route_index}].upstreams[{upstream_index}]"
                        ),
                        "upstream is the metrics listener; proxying to it would publish /metrics",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Does this upstream URL address the metrics listener exactly? Only
/// IP literals answer here; names that resolve to the listener later
/// are refused at connect time (`proxy::GuardedConnector`). The port
/// defaults by scheme (Harry, review of PR #7: `https:` with no port
/// means 443 at connect time, so the two guards must agree).
fn upstream_matches_listener(upstream: &Uri, listen: SocketAddr) -> bool {
    let Some(host) = upstream.host() else {
        return false;
    };
    // Uri::host() keeps the brackets on IPv6 literals.
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() else {
        return false;
    };
    let default_port = if upstream.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    let port = upstream.port_u16().unwrap_or(default_port);
    ip.to_canonical() == listen.ip() && port == listen.port()
}

fn parse_server(raw: RawServerConfig) -> Result<ServerConfig, ConfigError> {
    let listen = raw
        .listen
        .parse::<SocketAddr>()
        .map_err(|error| validation("server.listen", format!("invalid socket address: {error}")))?;
    let https_listen = raw
        .https_listen
        .as_deref()
        .map(|address| {
            address.parse::<SocketAddr>().map_err(|error| {
                validation(
                    "server.https_listen",
                    format!("invalid socket address: {error}"),
                )
            })
        })
        .transpose()?;
    let blocklist_file = parse_tls_path(raw.blocklist_file.as_deref(), "server.blocklist_file")?;
    let mut trusted_proxies = Vec::with_capacity(raw.trusted_proxies.len());
    for (index, proxy) in raw.trusted_proxies.iter().enumerate() {
        let network = proxy.parse::<IpNet>().map_err(|error| {
            validation(
                format!("server.trusted_proxies[{index}]"),
                format!("invalid IP network or CIDR: {error}"),
            )
        })?;
        trusted_proxies.push(network);
    }
    let mut cloudflare_ranges = Vec::with_capacity(raw.cloudflare_ranges.len());
    for (index, range) in raw.cloudflare_ranges.iter().enumerate() {
        let network = range.parse::<IpNet>().map_err(|error| {
            validation(
                format!("server.cloudflare_ranges[{index}]"),
                format!("invalid IP network or CIDR: {error}"),
            )
        })?;
        cloudflare_ranges.push(network);
    }
    let mut strike_allowlist = Vec::with_capacity(raw.strike_allowlist.len());
    for (index, entry) in raw.strike_allowlist.iter().enumerate() {
        let network = entry.parse::<IpNet>().map_err(|error| {
            validation(
                format!("server.strike_allowlist[{index}]"),
                format!("invalid IP network or CIDR: {error}"),
            )
        })?;
        strike_allowlist.push(network);
    }
    let strikes = match raw.strikes {
        Some(raw_strikes) => {
            if raw_strikes.threshold == 0 {
                return Err(validation(
                    "server.strikes.threshold".to_string(),
                    "must be at least 1",
                ));
            }
            if raw_strikes.window_secs == 0 || raw_strikes.ban_secs == 0 {
                return Err(validation(
                    "server.strikes".to_string(),
                    "window_secs and ban_secs must be non-zero",
                ));
            }
            // Trap paths are matched against a request's site, so they
            // can only live on a site. Accepting them here would
            // silently do nothing, which reads as wired for months.
            if !raw_strikes.trap_paths.is_empty() {
                return Err(validation(
                    "server.strikes.trap_paths".to_string(),
                    "trap paths are per-site; move them to [[sites]].strikes.trap_paths",
                ));
            }
            StrikeRulesConfig {
                enabled: raw_strikes.enabled,
                log_only: raw_strikes.log_only,
                threshold: raw_strikes.threshold,
                window_secs: raw_strikes.window_secs,
                ban_secs: raw_strikes.ban_secs,
                trap_paths: raw_strikes.trap_paths,
            }
        }
        None => StrikeRulesConfig::default(),
    };

    // The idle pool follows the smaller of the client and upstream
    // concurrency caps when unset; an explicit value is clamped to
    // the same bound. Worst-case pool descriptors stay bounded by
    // numbers the operator already chose, and the fd budget check
    // covers their sum.
    let pool_bound = raw.max_connections.min(raw.max_connections_per_upstream);
    let upstream_pool_idle = raw.upstream_pool_idle.unwrap_or(pool_bound).min(pool_bound);
    // [server.health] (#15): interval >= 2s (a sub-2s probe cadence is a
    // self-DoS), timeout in [1s, interval) defaulting to 2s (or the
    // largest second below the interval), cooldown default 5s, 0 =
    // passive marking off (Ben #5: bounds are stated, not silently
    // clamped).
    let raw_health = raw.health.clone().unwrap_or_default();
    let health_probe_interval = raw_health.interval.map(Duration::from_secs);
    if let Some(interval) = health_probe_interval
        && interval < Duration::from_secs(2)
    {
        return Err(ConfigError::Validation {
            field: "server.health interval".to_owned(),
            message: "must be at least 2 seconds".to_owned(),
        });
    }
    let health_probe_timeout = match raw_health.timeout {
        Some(secs) => Duration::from_secs(secs),
        None => health_probe_interval
            .map(|interval| Duration::from_secs(2).min(interval - Duration::from_secs(1)))
            .unwrap_or(Duration::from_secs(2)),
    };
    if health_probe_timeout < Duration::from_secs(1) {
        return Err(ConfigError::Validation {
            field: "server.health timeout".to_owned(),
            message: "must be at least 1 second".to_owned(),
        });
    }
    if let Some(interval) = health_probe_interval
        && health_probe_timeout >= interval
    {
        return Err(ConfigError::Validation {
            field: "server.health timeout".to_owned(),
            message: "must be below the interval".to_owned(),
        });
    }
    let upstream_down_cooldown = Duration::from_secs(raw_health.cooldown.unwrap_or(5));

    let server = ServerConfig {
        listen,
        https_listen,
        allow_tls12: raw.allow_tls12,
        hsts_max_age: raw.hsts_max_age,
        hsts_include_subdomains: raw.hsts_include_subdomains,
        hsts_preload: raw.hsts_preload,
        blocklist_file,
        max_connections: raw.max_connections,
        max_connections_per_ip: raw.max_connections_per_ip,
        max_connections_per_upstream: raw.max_connections_per_upstream,
        upstream_pool_idle,
        upstream_pool_idle_timeout: Duration::from_secs(raw.upstream_pool_idle_timeout),
        max_upstream_per_ip: raw.max_upstream_per_ip,
        max_tracked_clients: raw.max_tracked_clients,
        requests_per_second: raw.requests_per_second,
        request_burst: raw.request_burst,
        max_header_bytes: raw.max_header_bytes,
        max_request_body_bytes: raw.max_request_body_bytes,
        header_read_timeout: Duration::from_secs(raw.header_read_timeout),
        request_timeout: Duration::from_secs(raw.request_timeout),
        upstream_connect_timeout: Duration::from_secs(raw.upstream_connect_timeout),
        health_probe_interval,
        health_probe_timeout,
        upstream_down_cooldown,
        idle_timeout: Duration::from_secs(raw.idle_timeout),
        websocket_idle_timeout: Duration::from_secs(raw.websocket_idle_timeout),
        websocket_max_lifetime: Duration::from_secs(raw.websocket_max_lifetime),
        shutdown_drain: Duration::from_secs(raw.shutdown_drain),
        trusted_proxies,
        cloudflare_ranges,
        strikes,
        strike_allowlist,
    };
    server.validate()?;
    Ok(server)
}

impl ServerConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        macro_rules! nonzero_limits {
            ($($field:ident),+ $(,)?) => {
                $(
                    if self.$field == 0 {
                        return Err(validation(
                            concat!("server.", stringify!($field)),
                            "must be greater than zero",
                        ));
                    }
                )+
            };
        }
        nonzero_limits!(
            max_connections,
            max_connections_per_ip,
            max_connections_per_upstream,
            upstream_pool_idle,
            max_upstream_per_ip,
            max_tracked_clients,
            requests_per_second,
            request_burst,
            max_header_bytes,
            max_request_body_bytes,
        );
        if !(8192..=16 * 1024 * 1024).contains(&self.max_header_bytes) {
            return Err(validation(
                "server.max_header_bytes",
                "must be between 8192 and 16777216 bytes",
            ));
        }

        macro_rules! nonzero_timeouts {
            ($($field:ident),+ $(,)?) => {
                $(
                    if self.$field == Duration::ZERO {
                        return Err(validation(
                            concat!("server.", stringify!($field)),
                            "must be greater than zero seconds",
                        ));
                    }
                )+
            };
        }
        nonzero_timeouts!(
            header_read_timeout,
            request_timeout,
            upstream_connect_timeout,
            upstream_pool_idle_timeout,
            idle_timeout,
            websocket_idle_timeout,
            websocket_max_lifetime,
            shutdown_drain,
        );

        if self.request_burst < self.requests_per_second {
            return Err(validation(
                "server.request_burst",
                "must be greater than or equal to server.requests_per_second",
            ));
        }
        if self.hsts_preload && !self.hsts_include_subdomains {
            return Err(validation(
                "server.hsts_preload",
                "requires server.hsts_include_subdomains = true",
            ));
        }
        if self.hsts_preload && self.hsts_max_age < 31536000 {
            return Err(validation(
                "server.hsts_preload",
                "requires server.hsts_max_age to be at least 31536000",
            ));
        }
        Ok(())
    }
}

fn parse_site(
    site_index: usize,
    raw: RawSiteConfig,
    server: &ServerConfig,
    hosts_seen: &mut HashMap<String, (usize, usize)>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<SiteConfig, ConfigError> {
    if raw.hosts.is_empty() {
        return Err(validation(
            format!("sites[{site_index}].hosts"),
            "at least one host is required",
        ));
    }
    let root = raw
        .root
        .as_deref()
        .map(|root| {
            let path = PathBuf::from(root);
            if !path.is_absolute() {
                return Err(validation(
                    format!("sites[{site_index}].root"),
                    "must be an absolute path",
                ));
            }
            // Resolve once, at load: a root that is missing, not a
            // directory, or itself a symlink is refused here (so
            // `rookd --check`, and with it the rc.d start gate, catches
            // it) rather than showing up as runtime 404s. Requests are
            // checked against the canonical path; a symlink in a PARENT
            // component is fine and simply resolves.
            if std::fs::symlink_metadata(&path)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(validation(
                    format!("sites[{site_index}].root"),
                    "must be a real directory, not a symlink",
                ));
            }
            let canonical = std::fs::canonicalize(&path)
                .map_err(|_| validation(format!("sites[{site_index}].root"), "does not exist"))?;
            if !canonical.is_dir() {
                return Err(validation(
                    format!("sites[{site_index}].root"),
                    "must be a directory",
                ));
            }
            Ok(canonical)
        })
        .transpose()?;
    if root.is_some() && !raw.routes.is_empty() {
        return Err(validation(
            format!("sites[{site_index}].root"),
            "root serves the whole site; it cannot be combined with routes",
        ));
    }
    if root.is_none() && raw.routes.is_empty() {
        return Err(validation(
            format!("sites[{site_index}].routes"),
            "at least one route is required (or set root to serve files)",
        ));
    }

    let tls_cert = parse_tls_path(
        raw.tls_cert.as_deref(),
        &format!("sites[{site_index}].tls_cert"),
    )?;
    let tls_key = parse_tls_path(
        raw.tls_key.as_deref(),
        &format!("sites[{site_index}].tls_key"),
    )?;
    let acme = raw
        .acme
        .map(|config| parse_acme(site_index, config, env))
        .transpose()?;
    match (tls_cert.is_some(), tls_key.is_some()) {
        (true, false) => {
            return Err(validation(
                format!("sites[{site_index}].tls_key"),
                "is required when tls_cert is provided",
            ));
        }
        (false, true) => {
            return Err(validation(
                format!("sites[{site_index}].tls_cert"),
                "is required when tls_key is provided",
            ));
        }
        _ => {}
    }
    let client_ca_file = parse_tls_path(
        raw.client_ca_file.as_deref(),
        &format!("sites[{site_index}].client_ca_file"),
    )?;
    if raw.require_client_certificate && client_ca_file.is_none() {
        return Err(validation(
            format!("sites[{site_index}].client_ca_file"),
            "is required when require_client_certificate is set",
        ));
    }
    if !raw.require_client_certificate && client_ca_file.is_some() {
        return Err(validation(
            format!("sites[{site_index}].client_ca_file"),
            "has no effect without require_client_certificate",
        ));
    }
    if raw.require_client_certificate && server.https_listen.is_none() {
        return Err(validation(
            format!("sites[{site_index}].require_client_certificate"),
            "client-certificate verification requires server.https_listen to be set",
        ));
    }
    if server.https_listen.is_some() && tls_cert.is_none() && acme.is_none() {
        return Err(validation(
            format!("sites[{site_index}].tls_cert"),
            "each HTTPS site requires acme or a tls_cert/tls_key pair",
        ));
    }
    if server.https_listen.is_none() && tls_cert.is_some() {
        return Err(validation(
            format!("sites[{site_index}].tls_cert"),
            "TLS certificates require server.https_listen to be set",
        ));
    }
    if server.https_listen.is_none() && acme.is_some() {
        return Err(validation(
            format!("sites[{site_index}].acme"),
            "ACME requires server.https_listen to be set",
        ));
    }

    // A wildcard host is served from a supplied wildcard certificate,
    // or issued via dns-01. HTTP-01 can never validate a wildcard.
    let http01_acme = acme
        .as_ref()
        .is_some_and(|acme| acme.challenge == AcmeChallenge::Http01);
    let mut hosts = Vec::with_capacity(raw.hosts.len());
    for (host_index, host) in raw.hosts.iter().enumerate() {
        let field = format!("sites[{site_index}].hosts[{host_index}]");
        let normalized = if let Some(rest) = host.strip_prefix("*.") {
            if http01_acme {
                return Err(validation(
                    field,
                    "wildcard hosts cannot use HTTP-01 ACME (the challenge cannot validate a wildcard); use challenge = \"dns-01\" or a supplied certificate",
                ));
            }
            let rest =
                normalize_host(rest).map_err(|message| validation(field.clone(), message))?;
            if !rest.contains('.') {
                return Err(validation(
                    field,
                    "wildcard must cover at least two labels (\"*.example.com\", not \"*.com\")",
                ));
            }
            format!("*.{rest}")
        } else {
            normalize_host(host).map_err(|message| validation(field.clone(), message))?
        };
        if let Some(&(other_site, other_host)) = hosts_seen.get(&normalized) {
            return Err(validation(
                field,
                format!(
                    "duplicate host {normalized:?}; already used by sites[{other_site}].hosts[{other_host}]"
                ),
            ));
        }
        // A wildcard must not cover another site's concrete host, nor
        // the reverse — routing would be ambiguous.
        for (seen, &(other_site, _)) in hosts_seen.iter() {
            let conflict = match (normalized.strip_prefix("*."), seen.strip_prefix("*.")) {
                (Some(new_suffix), None) => {
                    seen.strip_suffix(new_suffix)
                        .is_some_and(|head| head.ends_with('.') || head.is_empty())
                        && seen.len() > new_suffix.len()
                }
                (None, Some(seen_suffix)) => {
                    normalized
                        .strip_suffix(seen_suffix)
                        .is_some_and(|head| head.ends_with('.') || head.is_empty())
                        && normalized.len() > seen_suffix.len()
                }
                _ => false,
            };
            if conflict {
                return Err(validation(
                    field,
                    format!(
                        "host {normalized:?} overlaps {seen:?} (sites[{other_site}]); wildcard and covered names cannot both be configured"
                    ),
                ));
            }
        }
        hosts_seen.insert(normalized.clone(), (site_index, host_index));
        hosts.push(normalized);
    }

    let mut routes = Vec::with_capacity(raw.routes.len());
    let mut prefixes_seen = HashMap::new();
    for (route_index, raw_route) in raw.routes.into_iter().enumerate() {
        let route = parse_route(site_index, route_index, raw_route, server)?;
        if let Some(&other_route) = prefixes_seen.get(&route.prefix) {
            return Err(validation(
                format!("sites[{site_index}].routes[{route_index}].prefix"),
                format!(
                    "duplicate route prefix {:?}; already used by routes[{other_route}]",
                    route.prefix
                ),
            ));
        }
        prefixes_seen.insert(route.prefix.clone(), route_index);
        routes.push(route);
    }

    let strikes = match raw.strikes {
        Some(raw_strikes) => {
            let base = format!("sites[{site_index}].strikes");
            if raw_strikes.threshold == 0 {
                return Err(validation(
                    format!("{base}.threshold"),
                    "must be at least 1",
                ));
            }
            if raw_strikes.window_secs == 0 {
                return Err(validation(
                    format!("{base}.window_secs"),
                    "must be non-zero; zero would silently disable counting",
                ));
            }
            if raw_strikes.ban_secs == 0 {
                return Err(validation(
                    format!("{base}.ban_secs"),
                    "must be non-zero; zero would silently disable bans",
                ));
            }
            let mut trap_paths = Vec::with_capacity(raw_strikes.trap_paths.len());
            for (i, path) in raw_strikes.trap_paths.iter().enumerate() {
                if !path.starts_with('/') || path.contains('?') || path.contains('#') {
                    return Err(validation(
                        format!("{base}.trap_paths[{i}]"),
                        "must be an absolute path without query or fragment",
                    ));
                }
                // Normalized the same way request paths are, so a
                // configured trap can always match.
                let normalized = crate::path::normalize_path(path).map_err(|_| {
                    validation(
                        format!("{base}.trap_paths[{i}]"),
                        "is not a normalizable path".to_string(),
                    )
                })?;
                trap_paths.push(normalized);
            }
            StrikeRulesConfig {
                enabled: raw_strikes.enabled,
                log_only: raw_strikes.log_only,
                threshold: raw_strikes.threshold,
                window_secs: raw_strikes.window_secs,
                ban_secs: raw_strikes.ban_secs,
                trap_paths,
            }
        }
        None => StrikeRulesConfig::default(),
    };

    let mut deny = Vec::with_capacity(raw.deny.len());
    for (i, rule) in raw.deny.iter().enumerate() {
        let base = format!("sites[{site_index}].deny[{i}]");
        if rule.methods.is_empty() {
            return Err(validation(
                format!("{base}.methods"),
                "must list at least one method; an empty list would never match",
            ));
        }
        if rule.paths.is_empty() {
            return Err(validation(
                format!("{base}.paths"),
                "must list at least one path; an empty list would never match",
            ));
        }
        let mut methods = Vec::with_capacity(rule.methods.len());
        for (j, method) in rule.methods.iter().enumerate() {
            let upper = method.to_ascii_uppercase();
            if upper.bytes().any(|b| !b.is_ascii_uppercase()) {
                return Err(validation(
                    format!("{base}.methods[{j}]"),
                    format!("{method:?} is not an HTTP method token"),
                ));
            }
            methods.push(upper);
        }
        let check_path = |value: &str, field: String| -> Result<String, ConfigError> {
            // At most one `*` (prefix+suffix matcher), absolute path,
            // no query or fragment; each concrete segment must
            // normalize the way request paths do.
            if value.matches('*').count() > 1 {
                return Err(validation(
                    field,
                    "supports at most one '*' wildcard".to_string(),
                ));
            }
            let (prefix, suffix) = match value.split_once('*') {
                Some((pre, post)) => (pre, post),
                None => (value, ""),
            };
            for segment in [prefix, suffix] {
                let body = segment.strip_suffix('/').unwrap_or(segment);
                if body.is_empty() {
                    continue;
                }
                if !body.starts_with('/') || body.contains('?') || body.contains('#') {
                    return Err(validation(
                        field,
                        "must be an absolute path without query or fragment".to_string(),
                    ));
                }
                crate::path::normalize_path(body).map_err(|_| {
                    validation(field.clone(), "is not a normalizable path".to_string())
                })?;
            }
            Ok(value.to_string())
        };
        let mut paths = Vec::with_capacity(rule.paths.len());
        for (j, value) in rule.paths.iter().enumerate() {
            paths.push(check_path(value, format!("{base}.paths[{j}]"))?);
        }
        let mut except_paths = Vec::with_capacity(rule.except_paths.len());
        for (j, value) in rule.except_paths.iter().enumerate() {
            except_paths.push(check_path(value, format!("{base}.except_paths[{j}]"))?);
        }
        deny.push(DenyRuleConfig {
            methods,
            paths,
            except_paths,
        });
    }

    let mut preserve_upstream_headers = Vec::with_capacity(raw.preserve_upstream_headers.len());
    for (i, name) in raw.preserve_upstream_headers.iter().enumerate() {
        // The list exists to exempt a header from the disclosure strip,
        // so an entry that names anything else is a config mistake the
        // operator should hear about, not a no-op to store.
        let lowered = name.to_ascii_lowercase();
        if !crate::proxy::DISCLOSURE_HEADERS.contains(&lowered.as_str()) {
            return Err(validation(
                format!("sites[{site_index}].preserve_upstream_headers[{i}]"),
                format!(
                    "{name:?} is not a stripped upstream header; expected one of: {}",
                    crate::proxy::DISCLOSURE_HEADERS.join(", ")
                ),
            ));
        }
        preserve_upstream_headers.push(lowered);
    }

    Ok(SiteConfig {
        acme,
        hosts,
        root,
        tls_cert,
        tls_key,
        client_ca_file,
        require_client_certificate: raw.require_client_certificate,
        routes,
        strikes,
        preserve_upstream_headers,
        deny,
    })
}

fn parse_acme(
    site_index: usize,
    raw: RawAcmeConfig,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<AcmeConfig, ConfigError> {
    let base = format!("sites[{site_index}].acme");
    if raw.contact.is_empty() {
        return Err(validation(
            format!("{base}.contact"),
            "is required and must not be empty",
        ));
    }
    if !raw.contact.starts_with("mailto:") {
        return Err(validation(
            format!("{base}.contact"),
            "must start with mailto:",
        ));
    }
    if raw.trusted_root.is_empty() {
        return Err(validation(
            format!("{base}.trusted_root"),
            "is required and must not be empty",
        ));
    }
    if raw.state_dir.is_empty() {
        return Err(validation(
            format!("{base}.state_dir"),
            "path must not be empty",
        ));
    }
    if raw.directory_url.contains('#') {
        return Err(validation(
            format!("{base}.directory_url"),
            "must not contain a fragment",
        ));
    }
    let directory = raw.directory_url.parse::<Uri>().map_err(|error| {
        validation(
            format!("{base}.directory_url"),
            format!("invalid ACME directory URL: {error}"),
        )
    })?;
    validate_absolute_http_uri(&directory)
        .map_err(|message| validation(format!("{base}.directory_url"), message))?;
    if directory.scheme_str() != Some("https") {
        return Err(validation(
            format!("{base}.directory_url"),
            "must be an absolute HTTPS URL",
        ));
    }
    if directory.query().is_some() {
        return Err(validation(
            format!("{base}.directory_url"),
            "must not contain a query",
        ));
    }
    if !(1..=60).contains(&raw.renew_before_days) {
        return Err(validation(
            format!("{base}.renew_before_days"),
            "must be between 1 and 60 days",
        ));
    }

    let challenge = match raw.challenge.as_deref() {
        None | Some("http-01") => AcmeChallenge::Http01,
        Some("dns-01") => AcmeChallenge::Dns01,
        Some(other) => {
            return Err(validation(
                format!("{base}.challenge"),
                format!("unknown challenge {other:?}; expected \"http-01\" or \"dns-01\""),
            ));
        }
    };
    let dns = match (challenge, raw.dns) {
        (AcmeChallenge::Dns01, Some(raw_dns)) => {
            if raw_dns.provider != "cloudflare" {
                return Err(validation(
                    format!("{base}.dns.provider"),
                    format!(
                        "unknown provider {:?}; the only supported provider is \"cloudflare\"",
                        raw_dns.provider
                    ),
                ));
            }
            if raw_dns.api_token_env.is_empty() {
                return Err(validation(
                    format!("{base}.dns.api_token_env"),
                    "is required and must name an environment variable holding the API token",
                ));
            }
            let api_token = env(&raw_dns.api_token_env).ok_or_else(|| {
                validation(
                    format!("{base}.dns.api_token_env"),
                    format!("environment variable {} is not set", raw_dns.api_token_env),
                )
            })?;
            if api_token.is_empty() {
                return Err(validation(
                    format!("{base}.dns.api_token_env"),
                    format!("environment variable {} is empty", raw_dns.api_token_env),
                ));
            }
            let base_url = raw_dns
                .base_url
                .unwrap_or_else(|| "https://api.cloudflare.com/client/v4".to_owned());
            let parsed = base_url.parse::<Uri>().map_err(|error| {
                validation(
                    format!("{base}.dns.base_url"),
                    format!("invalid URL: {error}"),
                )
            })?;
            validate_absolute_http_uri(&parsed)
                .map_err(|message| validation(format!("{base}.dns.base_url"), message))?;
            // Plain HTTP only to loopback (mocks/tests) — a remote API
            // carrying a bearer token must be TLS.
            if parsed.scheme_str() == Some("http") && !is_loopback_uri(&parsed) {
                return Err(validation(
                    format!("{base}.dns.base_url"),
                    "plain HTTP is only allowed to loopback addresses",
                ));
            }
            let ca_file = raw_dns
                .ca_file
                .as_deref()
                .map(|path| {
                    if path.is_empty() {
                        Err(validation(
                            format!("{base}.dns.ca_file"),
                            "path must not be empty",
                        ))
                    } else {
                        Ok(PathBuf::from(path))
                    }
                })
                .transpose()?;
            Some(AcmeDnsConfig {
                api_token,
                base_url,
                ca_file,
            })
        }
        (AcmeChallenge::Dns01, None) => {
            return Err(validation(
                format!("{base}.dns"),
                "is required when challenge = \"dns-01\"",
            ));
        }
        (AcmeChallenge::Http01, Some(_)) => {
            return Err(validation(
                format!("{base}.dns"),
                "is only valid with challenge = \"dns-01\"",
            ));
        }
        (AcmeChallenge::Http01, None) => None,
    };

    Ok(AcmeConfig {
        contact: raw.contact,
        directory_url: raw.directory_url,
        state_dir: PathBuf::from(raw.state_dir),
        trusted_root: PathBuf::from(raw.trusted_root),
        renew_before_days: raw.renew_before_days,
        challenge,
        dns,
    })
}

/// The wildcard map key that covers `host`, if any: "*.example.com"
/// for "www.example.com" — exactly one label, never the bare domain
/// and never deeper nesting.
pub(crate) fn wildcard_key(host: &str) -> Option<String> {
    let (_, rest) = host.split_once('.')?;
    if rest.is_empty() || !rest.contains('.') {
        return None;
    }
    Some(format!("*.{rest}"))
}

/// True when the URI's host is a loopback address or "localhost".
fn is_loopback_uri(uri: &Uri) -> bool {
    match uri.host() {
        Some("localhost") => true,
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false),
        None => false,
    }
}

fn parse_tls_path(path: Option<&str>, field: &str) -> Result<Option<PathBuf>, ConfigError> {
    match path {
        Some("") => Err(validation(field, "path must not be empty")),
        Some(path) => Ok(Some(PathBuf::from(path))),
        None => Ok(None),
    }
}

fn normalize_host(host: &str) -> Result<String, String> {
    if host.is_empty() {
        return Err("host must not be empty".to_owned());
    }
    if host.chars().any(char::is_control) {
        return Err("host must not contain control characters".to_owned());
    }
    if host.contains('*') {
        return Err("wildcards are not allowed".to_owned());
    }
    if host.contains(':') || host.contains('[') || host.contains(']') {
        return Err("ports and bracketed hosts are not allowed".to_owned());
    }

    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return Err("host must contain a name".to_owned());
    }
    if !host.is_ascii() {
        return Err("host must use ASCII (use punycode for international names)".to_owned());
    }
    if host.len() > 253 {
        return Err("host exceeds 253 characters".to_owned());
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err("host contains an empty DNS label".to_owned());
        }
        if label.len() > 63 {
            return Err("host contains a DNS label longer than 63 characters".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS labels must not start or end with '-'".to_owned());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(
                "host must contain only ASCII letters, digits, dots, and hyphens".to_owned(),
            );
        }
    }
    Ok(host.to_ascii_lowercase())
}

fn parse_route(
    site_index: usize,
    route_index: usize,
    raw: RawRouteConfig,
    server: &ServerConfig,
) -> Result<RouteConfig, ConfigError> {
    let base = format!("sites[{site_index}].routes[{route_index}]");
    validate_prefix(&raw.prefix)
        .map_err(|message| validation(format!("{base}.prefix"), message))?;
    let prefix = crate::path::normalize_path(&raw.prefix).map_err(|_| {
        validation(
            format!("{base}.prefix"),
            "must be a normalized request path",
        )
    })?;
    if raw.upstreams.is_empty() {
        return Err(validation(
            format!("{base}.upstreams"),
            "at least one upstream is required",
        ));
    }

    let mut upstreams = Vec::with_capacity(raw.upstreams.len());
    for (upstream_index, upstream) in raw.upstreams.iter().enumerate() {
        let uri = parse_upstream(upstream, raw.allow_remote_http).map_err(|message| {
            validation(format!("{base}.upstreams[{upstream_index}]"), message)
        })?;
        upstreams.push(uri);
    }

    for (origin_index, origin) in raw.origins.iter().enumerate() {
        validate_origin(origin)
            .map_err(|message| validation(format!("{base}.origins[{origin_index}]"), message))?;
    }

    if raw.requests_per_second == Some(0) {
        return Err(validation(
            format!("{base}.requests_per_second"),
            "must be greater than zero",
        ));
    }
    if raw.request_burst == Some(0) {
        return Err(validation(
            format!("{base}.request_burst"),
            "must be greater than zero",
        ));
    }
    let rate = raw
        .requests_per_second
        .unwrap_or(server.requests_per_second);
    let burst = raw.request_burst.unwrap_or(server.request_burst);
    if burst < rate {
        return Err(validation(
            format!("{base}.request_burst"),
            format!(
                "effective burst {burst} must be greater than or equal to effective rate {rate}"
            ),
        ));
    }

    let upstream_tls = validate_upstream_tls(&raw.upstream_tls)
        .map_err(|message| validation(format!("{base}.upstream_tls"), message))?;

    Ok(RouteConfig {
        prefix,
        upstreams,
        upstream_tls,
        websocket: raw.websocket,
        origins: raw.origins,
        allow_remote_http: raw.allow_remote_http,
        requests_per_second: raw.requests_per_second,
        request_burst: raw.request_burst,
    })
}

/// Validate the route's upstream TLS policy (#17): the CA file must
/// exist and parse as PEM now (a bad file fails --check and refuses a
/// reload, never strands it half-applied), and a server_name override
/// must be a usable TLS name (DNS name or IP literal).
fn validate_upstream_tls(raw: &RawUpstreamTlsConfig) -> Result<UpstreamTlsConfig, String> {
    if let Some(ca_file) = &raw.ca_file {
        use rustls::pki_types::pem::PemObject;
        let file = std::fs::File::open(ca_file)
            .map_err(|error| format!("could not read ca_file {}: {error}", ca_file.display()))?;
        let mut found = 0_usize;
        let items =
            rustls::pki_types::CertificateDer::pem_reader_iter(std::io::BufReader::new(file));
        for item in items {
            item.map_err(|error| {
                format!("ca_file {} is not valid PEM: {error}", ca_file.display())
            })?;
            found += 1;
        }
        if found == 0 {
            return Err(format!(
                "ca_file {} holds no certificates",
                ca_file.display()
            ));
        }
    }
    if let Some(name) = &raw.server_name {
        rustls::pki_types::ServerName::try_from(name.as_str())
            .map_err(|_| format!("server_name {name:?} is not a valid DNS name or IP literal"))?;
    }
    Ok(UpstreamTlsConfig {
        ca_file: raw.ca_file.clone(),
        tls12: raw.tls12,
        server_name: raw.server_name.clone(),
    })
}

/// The identity of an upstream for TLS-policy purposes (#17): scheme,
/// case-folded host, and the port with the scheme default filled in.
/// `https://Host:443` and `https://host` are the SAME upstream — two
/// routes may not give it different TLS settings.
pub fn upstream_authority_key(uri: &Uri) -> Option<String> {
    let scheme = uri.scheme_str()?;
    let host = uri.host()?;
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let port = uri.port_u16().unwrap_or(default_port);
    Some(format!("{scheme}://{}:{port}", host.to_ascii_lowercase()))
}

/// Cross-route check (#17): one upstream identity, one TLS policy.
fn check_upstream_tls_conflicts(sites: &[SiteConfig]) -> Result<(), ConfigError> {
    let mut seen: std::collections::HashMap<String, &UpstreamTlsConfig> =
        std::collections::HashMap::new();
    for (site_index, site) in sites.iter().enumerate() {
        for (route_index, route) in site.routes.iter().enumerate() {
            for uri in &route.upstreams {
                if uri.scheme_str() != Some("https") {
                    continue;
                }
                let Some(key) = upstream_authority_key(uri) else {
                    continue;
                };
                match seen.get(&key) {
                    None => {
                        seen.insert(key, &route.upstream_tls);
                    }
                    Some(previous) if **previous == route.upstream_tls => {}
                    Some(_) => {
                        return Err(validation(
                            format!("sites[{site_index}].routes[{route_index}].upstream_tls"),
                            format!(
                                "upstream {key} already has different TLS settings on another route"
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_prefix(prefix: &str) -> Result<(), String> {
    if !prefix.starts_with('/') {
        return Err("route prefix must start with '/'".to_owned());
    }
    if prefix.chars().any(char::is_control) {
        return Err("route prefix must not contain control characters".to_owned());
    }
    if prefix.contains(['?', '#']) {
        return Err("route prefix must not contain a query or fragment".to_owned());
    }
    if prefix.contains('\\') {
        return Err("route prefix must not contain backslashes".to_owned());
    }
    if prefix.as_bytes().windows(2).any(|pair| pair == b"//") {
        return Err("route prefix must not contain repeated '/'".to_owned());
    }

    for segment in prefix.split('/').skip(1) {
        let decoded = decode_path_segment(segment)?;
        if decoded == b"." || decoded == b".." {
            return Err("route prefix must not contain dot segments".to_owned());
        }
    }
    Ok(())
}

fn decode_path_segment(segment: &str) -> Result<Vec<u8>, String> {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            decoded.push(bytes[index]);
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len() {
            return Err("route prefix contains an incomplete percent escape".to_owned());
        }
        let high = hex_value(bytes[index + 1]);
        let low = hex_value(bytes[index + 2]);
        let (Some(high), Some(low)) = (high, low) else {
            return Err("route prefix contains a non-hexadecimal percent escape".to_owned());
        };
        let byte = (high << 4) | low;
        if matches!(byte, b'/' | b'\\') {
            return Err(
                "route prefix must not contain percent-encoded slashes or backslashes".to_owned(),
            );
        }
        if byte.is_ascii_control() {
            return Err(
                "route prefix must not contain percent-encoded control characters".to_owned(),
            );
        }
        decoded.push(byte);
        index += 3;
    }
    Ok(decoded)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_upstream(value: &str, allow_remote_http: bool) -> Result<Uri, String> {
    if value.contains('#') {
        return Err("URI must not contain a fragment".to_owned());
    }
    let uri = value
        .parse::<Uri>()
        .map_err(|error| format!("invalid absolute HTTP URI: {error}"))?;
    validate_absolute_http_uri(&uri)?;
    if uri
        .path_and_query()
        .is_some_and(|path| path.query().is_some())
    {
        return Err("upstream must not contain a query".to_owned());
    }
    // https:// upstreams are TLS-verified end to end (#17), so the
    // loopback/allow_remote_http gate is about PLAIN HTTP only.
    if uri.scheme_str() == Some("http")
        && !allow_remote_http
        && !uri.host().is_some_and(is_loopback_host)
    {
        return Err("non-loopback HTTP upstream requires allow_remote_http = true".to_owned());
    }
    Ok(uri)
}

fn validate_absolute_http_uri(uri: &Uri) -> Result<(), String> {
    let Some(scheme) = uri.scheme() else {
        return Err("URI must be absolute and include an http or https scheme".to_owned());
    };
    if scheme != "http" && scheme != "https" {
        return Err("URI scheme must be http or https".to_owned());
    }
    let Some(authority) = uri.authority() else {
        return Err("URI must include a host".to_owned());
    };
    if uri.host().is_none() {
        return Err("URI must include a host".to_owned());
    }
    if authority.as_str().contains('@') {
        return Err("URI must not contain userinfo".to_owned());
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
    {
        return true;
    }
    let hostname = unbracketed.strip_suffix('.').unwrap_or(unbracketed);
    hostname.eq_ignore_ascii_case("localhost")
        || hostname
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("localhost"))
}

fn validate_origin(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("origin must not be empty".to_owned());
    }
    if value.contains('#') {
        return Err("URI must not contain a fragment".to_owned());
    }
    let uri = value
        .parse::<Uri>()
        .map_err(|error| format!("invalid HTTP(S) origin: {error}"))?;
    validate_absolute_http_uri(&uri)?;
    if uri.path() != "/" {
        return Err("origin must not contain a path".to_owned());
    }
    if uri.query().is_some() {
        return Err("origin must not contain a query".to_owned());
    }
    Ok(())
}

fn validation(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::Validation {
        field: field.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_FULL: &str = r#"
[server]
listen = "127.0.0.1:8080"
https_listen = "127.0.0.1:8443"
allow_tls12 = true
hsts_max_age = 63072000
hsts_include_subdomains = true
hsts_preload = true
blocklist_file = "/etc/rookd/acme-blocklist.pem"
max_connections = 1000
max_connections_per_ip = 50
max_connections_per_upstream = 100
max_upstream_per_ip = 25
max_tracked_clients = 5000
requests_per_second = 20
request_burst = 40
max_header_bytes = 16384
max_request_body_bytes = 2097152
header_read_timeout = 11
request_timeout = 31
upstream_connect_timeout = 6
idle_timeout = 61
websocket_idle_timeout = 301
websocket_max_lifetime = 3601
shutdown_drain = 16
trusted_proxies = ["10.0.0.0/8", "2001:db8::/32"]

[[sites]]
hosts = ["Example.COM.", "api.example.com"]
tls_cert = "/etc/rookd/example.com.crt"
tls_key = "/etc/rookd/example.com.key"

[[sites.routes]]
prefix = "/api"
upstreams = ["http://127.0.0.1:9000/base", "http://127.0.0.1:9001"]
websocket = true
origins = ["https://app.example.com", "http://localhost:3000"]
allow_remote_http = false
requests_per_second = 10
request_burst = 20
"#;

    fn minimal_config() -> &'static str {
        r#"
[[sites]]
hosts = ["example.com"]

[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1:8080"]
"#
    }

    fn config_with_route(prefix: &str) -> String {
        format!(
            "[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '{prefix}'\nupstreams = ['http://127.0.0.1:8080']\n"
        )
    }

    fn config_with_upstream(upstream: &str) -> String {
        format!(
            "[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['{upstream}']\n"
        )
    }

    fn config_with_acme(settings: &str) -> String {
        format!(
            "[server]\nhttps_listen = '127.0.0.1:8443'\n[[sites]]\nhosts = ['example.com']\n[sites.acme]\n{settings}\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n"
        )
    }

    #[test]
    fn invalid_utf8_config_is_a_load_error() {
        // Reload #14 review: load_with_bytes must keep read_to_string's
        // strict contract — an invalid byte is a load error, never a
        // lossy parse.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rookd.toml");
        std::fs::write(&path, b"[[sites]]\nhosts = [\"exa\xffmple.com\"]\n").unwrap();
        assert!(Config::load(&path).is_err());
        assert!(Config::load_with_bytes(&path).is_err());
    }

    #[test]
    fn parses_valid_full_config() {
        let config = Config::parse(VALID_FULL).unwrap();
        assert_eq!(config.server.listen, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(
            config.server.https_listen,
            Some("127.0.0.1:8443".parse().unwrap())
        );
        assert!(config.server.allow_tls12);
        assert_eq!(config.server.hsts_max_age, 63072000);
        assert!(config.server.hsts_include_subdomains);
        assert!(config.server.hsts_preload);
        assert_eq!(
            config.server.blocklist_file,
            Some(PathBuf::from("/etc/rookd/acme-blocklist.pem"))
        );
        assert_eq!(config.server.max_connections, 1000);
        assert_eq!(config.server.max_connections_per_ip, 50);
        assert_eq!(config.server.max_connections_per_upstream, 100);
        assert_eq!(config.server.max_upstream_per_ip, 25);
        assert_eq!(config.server.max_tracked_clients, 5000);
        assert_eq!(config.server.requests_per_second, 20);
        assert_eq!(config.server.request_burst, 40);
        assert_eq!(config.server.max_header_bytes, 16384);
        assert_eq!(config.server.max_request_body_bytes, 2097152);
        assert_eq!(config.server.header_read_timeout, Duration::from_secs(11));
        assert_eq!(config.server.request_timeout, Duration::from_secs(31));
        assert_eq!(
            config.server.upstream_connect_timeout,
            Duration::from_secs(6)
        );
        assert_eq!(config.server.idle_timeout, Duration::from_secs(61));
        assert_eq!(
            config.server.websocket_idle_timeout,
            Duration::from_secs(301)
        );
        assert_eq!(
            config.server.websocket_max_lifetime,
            Duration::from_secs(3601)
        );
        assert_eq!(config.server.shutdown_drain, Duration::from_secs(16));
        assert_eq!(config.server.trusted_proxies.len(), 2);
        assert_eq!(config.sites[0].hosts, ["example.com", "api.example.com"]);
        assert_eq!(
            config.sites[0].tls_cert,
            Some(PathBuf::from("/etc/rookd/example.com.crt"))
        );
        assert_eq!(
            config.sites[0].tls_key,
            Some(PathBuf::from("/etc/rookd/example.com.key"))
        );
        let route = &config.sites[0].routes[0];
        assert_eq!(route.prefix, "/api");
        assert_eq!(route.upstreams.len(), 2);
        assert!(route.websocket);
        assert_eq!(route.origins.len(), 2);
        assert!(!route.allow_remote_http);
        assert_eq!(route.requests_per_second, Some(10));
        assert_eq!(route.request_burst, Some(20));
    }

    #[test]
    fn applies_all_defaults() {
        let config = Config::parse(minimal_config()).unwrap();
        let server = config.server;
        assert_eq!(server.listen, "0.0.0.0:80".parse().unwrap());
        assert_eq!(server.https_listen, None);
        assert!(!server.allow_tls12);
        assert_eq!(server.hsts_max_age, 31536000);
        assert!(!server.hsts_include_subdomains);
        assert!(!server.hsts_preload);
        assert_eq!(server.blocklist_file, None);
        assert_eq!(server.max_connections, 4096);
        assert_eq!(server.max_connections_per_ip, 256);
        assert_eq!(server.max_connections_per_upstream, 1024);
        assert_eq!(server.max_upstream_per_ip, 64);
        assert_eq!(server.max_tracked_clients, 10000);
        assert_eq!(server.requests_per_second, 100);
        assert_eq!(server.request_burst, 200);
        assert_eq!(server.max_header_bytes, 32768);
        assert_eq!(server.max_request_body_bytes, 1048576);
        assert_eq!(server.header_read_timeout, Duration::from_secs(10));
        assert_eq!(server.request_timeout, Duration::from_secs(30));
        assert_eq!(server.upstream_connect_timeout, Duration::from_secs(5));
        assert_eq!(server.idle_timeout, Duration::from_secs(60));
        assert_eq!(server.websocket_idle_timeout, Duration::from_secs(300));
        assert_eq!(server.websocket_max_lifetime, Duration::from_secs(3600));
        assert_eq!(server.shutdown_drain, Duration::from_secs(15));
        assert!(server.trusted_proxies.is_empty());

        assert_eq!(config.sites[0].acme, None);
        assert_eq!(config.sites[0].tls_cert, None);
        assert_eq!(config.sites[0].tls_key, None);
        let route = &config.sites[0].routes[0];
        assert!(!route.websocket);
        assert!(route.origins.is_empty());
        assert!(!route.allow_remote_http);
        assert_eq!(route.requests_per_second, None);
        assert_eq!(route.request_burst, None);
    }

    #[test]
    fn rejects_duplicate_hosts_after_normalization() {
        let input = r#"
[[sites]]
hosts = ["Example.com."]
[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1"]
[[sites]]
hosts = ["example.COM"]
[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1"]
"#;
        let error = Config::parse(input).unwrap_err().to_string();
        assert!(error.contains("sites[1].hosts[0]"), "{error}");
        assert!(error.contains("duplicate host"), "{error}");
    }

    #[test]
    fn rejects_preserve_upstream_headers_outside_the_disclosure_list() {
        let input = r#"
[[sites]]
hosts = ["example.com"]
preserve_upstream_headers = ["x-forwarded-for"]
[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1:8080"]
"#;
        let error = Config::parse(input).unwrap_err().to_string();
        assert!(
            error.contains("sites[0].preserve_upstream_headers[0]"),
            "{error}"
        );
        assert!(error.contains("server"), "{error}");
    }

    #[test]
    fn accepts_preserve_upstream_headers_case_insensitively() {
        let input = r#"
[[sites]]
hosts = ["example.com"]
preserve_upstream_headers = ["Server"]
[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1:8080"]
"#;
        let config = Config::parse(input).unwrap();
        assert_eq!(config.sites[0].preserve_upstream_headers, ["server"]);
    }

    #[test]
    fn rejects_trap_paths_under_server_strikes() {
        let input = r#"
[server.strikes]
enabled = true
threshold = 5
trap_paths = ["/wp-admin"]

[[sites]]
hosts = ["example.com"]
[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1:8080"]
"#;
        let error = Config::parse(input).unwrap_err().to_string();
        assert!(error.contains("server.strikes.trap_paths"), "{error}");
        assert!(error.contains("[[sites]].strikes"), "{error}");
    }

    #[test]
    fn rejects_duplicate_route_prefixes_within_a_site() {
        let input = r#"
[[sites]]
hosts = ["example.com"]
[[sites.routes]]
prefix = "/api"
upstreams = ["http://127.0.0.1"]
[[sites.routes]]
prefix = "/api"
upstreams = ["http://127.0.0.1"]
"#;
        let error = Config::parse(input).unwrap_err().to_string();
        assert!(error.contains("sites[0].routes[1].prefix"), "{error}");
        assert!(error.contains("duplicate route prefix"), "{error}");
    }

    #[test]
    fn rejects_bad_route_paths() {
        let bad_prefixes = [
            "api",
            "/api//v1",
            "/api?query=yes",
            "/api#fragment",
            "/api\\v1",
            "/api/%2f",
            "/api/%5C",
            "/api/./v1",
            "/api/%2e%2e/v1",
            "/api/%",
            "/api/%xz",
            "/api/%00",
        ];
        for prefix in bad_prefixes {
            let error = Config::parse(&config_with_route(prefix))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("sites[0].routes[0].prefix"),
                "prefix {prefix:?}: {error}"
            );
        }
    }

    #[test]
    fn remote_http_requires_explicit_opt_in() {
        let remote = config_with_upstream("http://upstream.example.com");
        let error = Config::parse(&remote).unwrap_err().to_string();
        assert!(error.contains("allow_remote_http = true"), "{error}");

        let opted_in = remote.replace("upstreams =", "allow_remote_http = true\nupstreams =");
        assert!(Config::parse(&opted_in).is_ok());
        assert!(Config::parse(&config_with_upstream("http://127.0.0.1:8080")).is_ok());
        assert!(Config::parse(&config_with_upstream("http://[::1]:8080")).is_ok());
        assert!(Config::parse(&config_with_upstream("http://localhost:8080")).is_ok());
        // #17: https upstreams are supported and TLS-verified end to
        // end, so the remote gate does not apply to them (it exists to
        // keep PLAIN HTTP from leaving the box unchecked).
        assert!(Config::parse(&config_with_upstream("https://upstream.example.com")).is_ok());
    }

    #[test]
    fn dns01_requires_dns_block_and_valid_provider() {
        let base = "[server]\nhttps_listen = '127.0.0.1:8443'\n[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n[sites.acme]\ncontact = 'mailto:ops@example.com'\ntrusted_root = '/tmp/x.pem'\n";
        // dns-01 without [sites.acme.dns] refuses.
        let without = format!("{base}challenge = 'dns-01'\n");
        let error = Config::parse(&without).unwrap_err().to_string();
        assert!(error.contains("dns"), "{error}");
        // http-01 with a dns block refuses.
        let env = |name: &str| (name == "ROOK_TEST_CF_TOKEN").then(|| "token".to_owned());
        let with_dns = format!(
            "{base}[sites.acme.dns]\nprovider = 'cloudflare'\napi_token_env = 'ROOK_TEST_CF_TOKEN'\n"
        );
        let error = Config::parse(&with_dns).unwrap_err().to_string();
        assert!(error.contains("dns-01"), "{error}");
        // Unknown provider refuses.
        let bad_provider = format!(
            "{base}challenge = 'dns-01'\n[sites.acme.dns]\nprovider = 'route53'\napi_token_env = 'ROOK_TEST_CF_TOKEN'\n"
        );
        let error = Config::parse(&bad_provider).unwrap_err().to_string();
        assert!(error.contains("provider"), "{error}");
        // Missing env var refuses — the token never lives in the file.
        let missing_env = format!(
            "{base}challenge = 'dns-01'\n[sites.acme.dns]\nprovider = 'cloudflare'\napi_token_env = 'ROOK_TEST_NO_SUCH_VAR'\n"
        );
        let error = Config::parse(&missing_env).unwrap_err().to_string();
        assert!(error.contains("ROOK_TEST_NO_SUCH_VAR"), "{error}");
        let happy = format!(
            "{base}challenge = 'dns-01'\n[sites.acme.dns]\nprovider = 'cloudflare'\napi_token_env = 'ROOK_TEST_CF_TOKEN'\n"
        );
        assert!(Config::parse_with_env(&happy, &env).is_ok());
    }

    #[test]
    fn dns01_base_url_rules() {
        let env = |name: &str| (name == "ROOK_TEST_CF_TOKEN").then(|| "token".to_owned());
        let base = "[server]\nhttps_listen = '127.0.0.1:8443'\n[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n[sites.acme]\ncontact = 'mailto:ops@example.com'\ntrusted_root = '/tmp/x.pem'\nchallenge = 'dns-01'\n[sites.acme.dns]\nprovider = 'cloudflare'\napi_token_env = 'ROOK_TEST_CF_TOKEN'\n";
        // Default is the Cloudflare API.
        let config = Config::parse_with_env(base, &env).unwrap();
        let dns = config.sites[0].acme.as_ref().unwrap().dns.as_ref().unwrap();
        assert_eq!(dns.base_url, "https://api.cloudflare.com/client/v4");
        // Plain HTTP to a remote host refuses: a bearer token must not
        // leave the box in cleartext.
        let remote = format!("{base}base_url = 'http://198.51.100.7/v4'\n");
        let error = Config::parse_with_env(&remote, &env)
            .unwrap_err()
            .to_string();
        assert!(error.contains("loopback"), "{error}");
        // Loopback HTTP is allowed (mocks/tests).
        let local = format!("{base}base_url = 'http://127.0.0.1:8080/v4'\n");
        assert!(Config::parse_with_env(&local, &env).is_ok());
    }

    #[test]
    fn wildcard_hosts_require_dns01_and_must_not_overlap() {
        let env = |name: &str| (name == "ROOK_TEST_CF_TOKEN").then(|| "token".to_owned());
        let dns01 = "[sites.acme]\ncontact = 'mailto:ops@example.com'\ntrusted_root = '/tmp/x.pem'\nchallenge = 'dns-01'\n[sites.acme.dns]\nprovider = 'cloudflare'\napi_token_env = 'ROOK_TEST_CF_TOKEN'\n";
        let site = |hosts: &str, acme: &str| {
            // Sites without acme need a supplied cert under https_listen.
            let tls = if acme.is_empty() {
                "tls_cert = '/tmp/x.crt'\ntls_key = '/tmp/x.key'\n"
            } else {
                ""
            };
            format!(
                "[[sites]]\nhosts = [{hosts}]\n{acme}\n{tls}\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n"
            )
        };
        let config_of =
            |sites: String| format!("[server]\nhttps_listen = '127.0.0.1:8443'\n{sites}");
        // Wildcard with a supplied certificate is fine (no ACME needed).
        assert!(Config::parse(&config_of(site("'*.example.com'", ""))).is_ok());
        // Wildcard with HTTP-01 ACME refuses — the challenge can't validate it.
        let http01 =
            "[sites.acme]\ncontact = 'mailto:ops@example.com'\ntrusted_root = '/tmp/x.pem'\n";
        let error = Config::parse(&config_of(site("'*.example.com'", http01)))
            .unwrap_err()
            .to_string();
        assert!(error.contains("HTTP-01"), "{error}");
        // Wildcard with dns-01 parses, normalized and lowercased.
        let config =
            Config::parse_with_env(&config_of(site("'*.Example.com'", dns01)), &env).unwrap();
        assert_eq!(config.sites[0].hosts, ["*.example.com"]);
        // A second site's concrete host covered by the first's wildcard refuses.
        let two = config_of(format!(
            "{}\n{}",
            site("'*.example.com'", dns01),
            site("'www.example.com'", "")
        ));
        let error = Config::parse_with_env(&two, &env).unwrap_err().to_string();
        assert!(error.contains("overlaps"), "{error}");
        // A deeper name covered by the wildcard refuses too.
        let deep = config_of(format!(
            "{}\n{}",
            site("'*.example.com'", dns01),
            site("'a.b.example.com'", "")
        ));
        assert!(Config::parse_with_env(&deep, &env).is_err());
        // The wildcard does NOT cover the bare domain.
        let bare = config_of(format!(
            "{}\n{}",
            site("'*.example.com'", dns01),
            site("'example.com'", "")
        ));
        assert!(
            Config::parse_with_env(&bare, &env).is_ok(),
            "bare domain must not conflict"
        );
        // Two identical wildcards are plain duplicates.
        let dup = config_of(format!(
            "{}\n{}",
            site("'*.example.com'", dns01),
            site("'*.example.com'", dns01)
        ));
        assert!(Config::parse_with_env(&dup, &env).is_err());
    }

    #[test]
    fn websocket_route_accepts_https_upstreams() {
        // wss: TLS-wrapped WebSocket tunnels to https upstreams are
        // supported and ride the same verification policy as #17.
        let config = "[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nwebsocket = true\nupstreams = ['https://127.0.0.1:8443']\n";
        assert!(Config::parse(config).is_ok());
        // Mixed http/https upstream lists are fine too — TLS applies
        // per upstream, by scheme.
        let mixed = "[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nwebsocket = true\nupstreams = ['http://127.0.0.1:8080', 'https://127.0.0.1:8443']\n";
        assert!(
            Config::parse(mixed).is_ok(),
            "mixed ws upstreams must parse"
        );
    }

    #[test]
    fn upstream_tls_settings_validate() {
        // server_name must be a usable TLS name.
        let bad = "[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['https://127.0.0.1:8443']\n[sites.routes.upstream_tls]\nserver_name = 'not a name'\n";
        assert!(Config::parse(bad).is_err());
        // A missing ca_file fails at load, not at request time.
        let missing = "[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['https://127.0.0.1:8443']\n[sites.routes.upstream_tls]\nca_file = '/nonexistent/ca.pem'\n";
        let error = Config::parse(missing).unwrap_err().to_string();
        assert!(error.contains("ca_file"), "{error}");
    }

    #[test]
    fn health_check_settings_validate() {
        let base = "[server]\nlisten = '127.0.0.1:0'\nhealth.interval = {interval}\n{extra}[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n";
        // Sub-2s interval refused (probe-storm floor) — by its OWN reason.
        let sub2 = Config::parse(&base.replace("{interval}", "1").replace("{extra}", ""))
            .unwrap_err()
            .to_string();
        assert!(sub2.contains("2 seconds"), "interval floor reason: {sub2}");
        // interval = 0 must be a clean validation error, not an underflow panic.
        assert!(Config::parse(&base.replace("{interval}", "0").replace("{extra}", "")).is_err());
        // Timeout must stay below the interval.
        let clash = base
            .replace("{interval}", "5")
            .replace("{extra}", "health.timeout = 5\n");
        assert!(Config::parse(&clash).is_err());
        // Defaults: interval off without the table; timeout 2s at interval 10.
        let plain = base.replace(
            "[server]\nlisten = '127.0.0.1:0'\nhealth.interval = {interval}\n{extra}",
            "[server]\nlisten = '127.0.0.1:0'\n",
        );
        let config = Config::parse(&plain).unwrap();
        assert!(config.server.health_probe_interval.is_none());
        let on = Config::parse(&base.replace("{interval}", "10").replace("{extra}", "")).unwrap();
        assert_eq!(
            on.server.health_probe_interval,
            Some(std::time::Duration::from_secs(10))
        );
        assert_eq!(
            on.server.health_probe_timeout,
            std::time::Duration::from_secs(2)
        );
        assert_eq!(
            on.server.upstream_down_cooldown,
            std::time::Duration::from_secs(5)
        );
        // cooldown = 0 means passive marking off.
        let off = base
            .replace("{interval}", "10")
            .replace("{extra}", "health.cooldown = 0\n");
        assert!(
            Config::parse(&off)
                .unwrap()
                .server
                .upstream_down_cooldown
                .is_zero()
        );
    }

    #[test]
    fn one_upstream_one_tls_policy_across_routes() {
        // https://EXAMPLE.com:443 and https://example.com are the same
        // upstream identity; different TLS settings must conflict.
        let conflict = "[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['https://EXAMPLE.com:443']\n[sites.routes.upstream_tls]\ntls12 = true\n[[sites.routes]]\nprefix = '/x'\nupstreams = ['https://example.com']\n";
        let error = Config::parse(conflict).unwrap_err().to_string();
        assert!(error.contains("different TLS settings"), "{error}");
        // Same settings on both routes: fine.
        let same = conflict.replace(
            "prefix = '/x'\nupstreams = ['https://example.com']",
            "prefix = '/x'\nupstreams = ['https://example.com']\n[sites.routes.upstream_tls]\ntls12 = true",
        );
        assert!(
            Config::parse(&same).is_ok(),
            "{:?}",
            Config::parse(&same).err()
        );
    }

    #[test]
    fn rejects_invalid_upstreams() {
        let invalid = [
            "127.0.0.1:8080",
            "/relative",
            "ftp://127.0.0.1",
            "http://",
            "http://user@127.0.0.1",
            "http://127.0.0.1/path?query=yes",
            "http://127.0.0.1/#fragment",
        ];
        for upstream in invalid {
            let error = Config::parse(&config_with_upstream(upstream))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("sites[0].routes[0].upstreams[0]"),
                "upstream {upstream:?}: {error}"
            );
        }

        let empty =
            minimal_config().replace("upstreams = [\"http://127.0.0.1:8080\"]", "upstreams = []");
        let error = Config::parse(&empty).unwrap_err().to_string();
        assert!(error.contains("at least one upstream"), "{error}");
    }

    #[test]
    fn rejects_invalid_limits_and_timeouts() {
        let invalid_server_values = [
            "blocklist_file = ''",
            "https_listen = 'not-an-address'",
            "hsts_preload = true",
            "hsts_preload = true\nhsts_include_subdomains = true\nhsts_max_age = 31535999",
            "max_connections = 0",
            "max_connections_per_ip = 0",
            "max_connections_per_upstream = 0",
            "max_upstream_per_ip = 0",
            "max_tracked_clients = 0",
            "requests_per_second = 0",
            "request_burst = 0",
            "max_header_bytes = 0",
            "max_header_bytes = 8191",
            "max_header_bytes = 16777217",
            "max_request_body_bytes = 0",
            "header_read_timeout = 0",
            "request_timeout = 0",
            "upstream_connect_timeout = 0",
            "idle_timeout = 0",
            "websocket_idle_timeout = 0",
            "websocket_max_lifetime = 0",
            "shutdown_drain = 0",
            "requests_per_second = 201",
        ];
        for setting in invalid_server_values {
            let input = format!("[server]\n{setting}\n{}", minimal_config());
            let error = Config::parse(&input).unwrap_err().to_string();
            assert!(error.contains("server."), "setting {setting:?}: {error}");
        }

        let zero_route_rate =
            minimal_config().replace("upstreams =", "requests_per_second = 0\nupstreams =");
        assert!(Config::parse(&zero_route_rate).is_err());
        let zero_route_burst =
            minimal_config().replace("upstreams =", "request_burst = 0\nupstreams =");
        assert!(Config::parse(&zero_route_burst).is_err());
        let unbalanced_route = minimal_config().replace(
            "upstreams =",
            "requests_per_second = 10\nrequest_burst = 9\nupstreams =",
        );
        assert!(Config::parse(&unbalanced_route).is_err());
        let unbalanced_inherited_burst =
            minimal_config().replace("upstreams =", "requests_per_second = 201\nupstreams =");
        assert!(Config::parse(&unbalanced_inherited_burst).is_err());
    }

    #[test]
    fn enforces_tls_certificate_schema() {
        let tls_case = |server: &str, site: &str| {
            format!(
                "[server]\n{server}\n[[sites]]\nhosts = ['example.com']\n{site}\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n"
            )
        };
        let https = "https_listen = '127.0.0.1:8443'";
        let cert = "tls_cert = '/etc/rookd/example.com.crt'";
        let key = "tls_key = '/etc/rookd/example.com.key'";
        let pair =
            "tls_cert = '/etc/rookd/example.com.crt'\ntls_key = '/etc/rookd/example.com.key'";

        for (server, site, field) in [
            (https, cert, "sites[0].tls_key"),
            (https, key, "sites[0].tls_cert"),
            (https, "", "sites[0].tls_cert"),
            ("", pair, "sites[0].tls_cert"),
            (https, "tls_cert = ''\ntls_key = 'key'", "sites[0].tls_cert"),
            (https, "tls_cert = 'cert'\ntls_key = ''", "sites[0].tls_key"),
        ] {
            let error = Config::parse(&tls_case(server, site))
                .unwrap_err()
                .to_string();
            assert!(error.contains(field), "{error}");
        }

        let mut missing_second_pair = tls_case(https, pair);
        missing_second_pair.push_str(
            "[[sites]]\nhosts = ['other.example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n",
        );
        let error = Config::parse(&missing_second_pair).unwrap_err().to_string();
        assert!(error.contains("sites[1].tls_cert"), "{error}");

        let config = Config::parse(&tls_case(https, pair)).unwrap();
        assert_eq!(
            config.sites[0].tls_cert,
            Some(PathBuf::from("/etc/rookd/example.com.crt"))
        );
        assert_eq!(
            config.sites[0].tls_key,
            Some(PathBuf::from("/etc/rookd/example.com.key"))
        );
    }

    #[test]
    fn parses_valid_acme_config_with_certificate_fallback() {
        let input = config_with_acme(
            "contact = 'mailto:admin@example.com'\ndirectory_url = 'https://acme.example.com/directory'\nstate_dir = '/var/lib/rookd/acme'\ntrusted_root = '/etc/ssl/acme-root.pem'\nrenew_before_days = 45",
        )
        .replace(
            "hosts = ['example.com']",
            "hosts = ['example.com']\ntls_cert = '/etc/rookd/example.com.crt'\ntls_key = '/etc/rookd/example.com.key'",
        );
        let config = Config::parse(&input).unwrap();
        let acme = config.sites[0].acme.as_ref().unwrap();
        assert_eq!(acme.contact, "mailto:admin@example.com");
        assert_eq!(acme.directory_url, "https://acme.example.com/directory");
        assert_eq!(acme.state_dir, PathBuf::from("/var/lib/rookd/acme"));
        assert_eq!(acme.trusted_root, PathBuf::from("/etc/ssl/acme-root.pem"));
        assert_eq!(acme.renew_before_days, 45);
        assert!(config.sites[0].tls_cert.is_some());
        assert!(config.sites[0].tls_key.is_some());
    }

    #[test]
    fn applies_acme_defaults_when_table_is_present() {
        let input = config_with_acme(
            "contact = 'mailto:admin@example.com'\ntrusted_root = '/etc/ssl/acme-root.pem'",
        );
        let config = Config::parse(&input).unwrap();
        let acme = config.sites[0].acme.as_ref().unwrap();
        assert_eq!(
            acme.directory_url,
            "https://acme-v02.api.letsencrypt.org/directory"
        );
        assert_eq!(acme.state_dir, PathBuf::from("./rookd-acme"));
        assert_eq!(acme.renew_before_days, 30);
        assert_eq!(config.sites[0].tls_cert, None);
        assert_eq!(config.sites[0].tls_key, None);
    }

    #[test]
    fn rejects_invalid_acme_configuration() {
        for (settings, field) in [
            ("trusted_root = '/root.pem'", "sites[0].acme.contact"),
            (
                "contact = ''\ntrusted_root = '/root.pem'",
                "sites[0].acme.contact",
            ),
            (
                "contact = 'admin@example.com'\ntrusted_root = '/root.pem'",
                "sites[0].acme.contact",
            ),
            (
                "contact = 'mailto:admin@example.com'",
                "sites[0].acme.trusted_root",
            ),
            (
                "contact = 'mailto:admin@example.com'\ntrusted_root = ''",
                "sites[0].acme.trusted_root",
            ),
            (
                "contact = 'mailto:admin@example.com'\ntrusted_root = '/root.pem'\nstate_dir = ''",
                "sites[0].acme.state_dir",
            ),
            (
                "contact = 'mailto:admin@example.com'\ntrusted_root = '/root.pem'\nrenew_before_days = 0",
                "sites[0].acme.renew_before_days",
            ),
            (
                "contact = 'mailto:admin@example.com'\ntrusted_root = '/root.pem'\nrenew_before_days = 61",
                "sites[0].acme.renew_before_days",
            ),
        ] {
            let error = Config::parse(&config_with_acme(settings))
                .unwrap_err()
                .to_string();
            assert!(error.contains(field), "{error}");
        }

        for url in [
            "",
            "http://example.com/directory",
            "/directory",
            "https:///directory",
            "https://example.com/directory?x=1",
            "https://example.com/directory#fragment",
        ] {
            let settings = format!(
                "contact = 'mailto:admin@example.com'\ntrusted_root = '/root.pem'\ndirectory_url = '{url}'"
            );
            let error = Config::parse(&config_with_acme(&settings))
                .unwrap_err()
                .to_string();
            assert!(error.contains("sites[0].acme.directory_url"), "{error}");
        }

        let without_https =
            config_with_acme("contact = 'mailto:admin@example.com'\ntrusted_root = '/root.pem'")
                .replace("[server]\nhttps_listen = '127.0.0.1:8443'\n", "");
        let error = Config::parse(&without_https).unwrap_err().to_string();
        assert!(error.contains("sites[0].acme"), "{error}");
    }

    #[test]
    fn upstream_pool_idle_defaults_and_clamps() {
        // Default: the pool follows the smaller of the client and
        // upstream concurrency caps — here min(4096, 1024) — so it can
        // absorb the working set under saturation instead of churning
        // (saturation windows 2026-11-13).
        let config = Config::parse(minimal_config()).unwrap();
        assert_eq!(config.server.upstream_pool_idle, 1024);

        // The client cap binds when it is the smaller one.
        let small_clients = format!("[server]\nmax_connections = 10\n{}", minimal_config());
        assert_eq!(
            Config::parse(&small_clients)
                .unwrap()
                .server
                .upstream_pool_idle,
            10
        );

        // Explicit value survives when it is inside the bound.
        let set = format!("[server]\nupstream_pool_idle = 64\n{}", minimal_config());
        assert_eq!(Config::parse(&set).unwrap().server.upstream_pool_idle, 64);

        // An explicit value past the bound is clamped to it: pool
        // descriptors stay bounded by numbers the operator already chose.
        let over = format!(
            "[server]\nupstream_pool_idle = 5000\nmax_connections_per_upstream = 100\n{}",
            minimal_config()
        );
        let config = Config::parse(&over).unwrap();
        assert_eq!(config.server.upstream_pool_idle, 100);

        // Zero disables reuse, which is the churn bug this knob exists
        // to fix — rejected like every other zero limit.
        let zero = format!("[server]\nupstream_pool_idle = 0\n{}", minimal_config());
        assert!(Config::parse(&zero).is_err());
    }

    #[test]
    fn upstream_pool_idle_timeout_parses() {
        // Default 30 seconds (Thomas, 2026-11-13: a burst's parked
        // sockets must drain on their own afterwards).
        let config = Config::parse(minimal_config()).unwrap();
        assert_eq!(
            config.server.upstream_pool_idle_timeout,
            Duration::from_secs(30)
        );

        let set = format!(
            "[server]\nupstream_pool_idle_timeout = 5\n{}",
            minimal_config()
        );
        assert_eq!(
            Config::parse(&set)
                .unwrap()
                .server
                .upstream_pool_idle_timeout,
            Duration::from_secs(5)
        );

        // Zero would keep the pool permanently expired — the churn bug
        // again, a config line away. Rejected like the other timeouts.
        let zero = format!(
            "[server]\nupstream_pool_idle_timeout = 0\n{}",
            minimal_config()
        );
        assert!(Config::parse(&zero).is_err());
    }

    #[test]
    fn fd_budget_thresholds() {
        // Well under half the limit: quiet.
        assert_eq!(
            fd_budget(100, 100, 1, 3, 11000),
            FdBudget::Within {
                total: 203,
                limit: 11000
            }
        );
        // Over half, under 90%: warn, naming the dominant term.
        assert_eq!(
            fd_budget(6000, 1024, 1, 3, 11000),
            FdBudget::Warn {
                total: 7027,
                limit: 11000,
                dominant: "client connections (server.max_connections)",
            }
        );
        // An oversized upstream side dominates and is named instead —
        // the fix is different, so the message has to say which.
        assert_eq!(
            fd_budget(1000, 1024, 8, 3, 11000),
            FdBudget::Warn {
                total: 9195,
                limit: 11000,
                dominant: "upstream connections (server.max_connections_per_upstream x upstream count)",
            }
        );
        // Over 90%: refuse.
        assert!(matches!(
            fd_budget(10000, 1024, 1, 3, 11000),
            FdBudget::Exceeds { .. }
        ));
        // Stock config on a small (11k fd) box: 4096 + 1024 + 3 = 5123,
        // 46% of the limit — must start without a warning.
        assert!(matches!(
            fd_budget(4096, 1024, 1, 3, 11000),
            FdBudget::Within { .. }
        ));
    }

    #[test]
    fn accepts_valid_hsts_modes() {
        let disabled = format!("[server]\nhsts_max_age = 0\n{}", minimal_config());
        let config = Config::parse(&disabled).unwrap();
        assert_eq!(config.server.hsts_max_age, 0);

        let preload = format!(
            "[server]\nhsts_max_age = 31536000\nhsts_include_subdomains = true\nhsts_preload = true\n{}",
            minimal_config()
        );
        assert!(Config::parse(&preload).is_ok());
    }

    #[test]
    fn rejects_invalid_hosts_proxies_and_origins() {
        assert!(Config::parse("").unwrap_err().to_string().contains("sites"));

        let no_routes = "[[sites]]\nhosts = ['example.com']";
        assert!(Config::parse(no_routes).is_err());

        let bad_host = minimal_config().replace("example.com", "example.com:443");
        assert!(Config::parse(&bad_host).is_err());

        let bad_proxy = minimal_config().replace(
            "[[sites]]",
            "[server]\ntrusted_proxies = ['not-a-cidr']\n[[sites]]",
        );
        let error = Config::parse(&bad_proxy).unwrap_err().to_string();
        assert!(error.contains("server.trusted_proxies[0]"), "{error}");

        for origin in ["", "https://example.com/path", "https://example.com?x=1"] {
            let input = minimal_config().replace(
                "upstreams =",
                &format!("origins = ['{origin}']\nupstreams ="),
            );
            let error = Config::parse(&input).unwrap_err().to_string();
            assert!(error.contains("sites[0].routes[0].origins[0]"), "{error}");
        }
    }

    #[test]
    fn metrics_defaults_to_disabled_on_loopback() {
        let config = Config::parse(minimal_config()).unwrap();
        assert!(!config.metrics.enabled);
        assert_eq!(config.metrics.listen, "127.0.0.1:9188".parse().unwrap());
    }

    #[test]
    fn metrics_accepts_only_loopback() {
        for (listen, ok) in [
            ("127.0.0.1:9188", true),
            ("[::1]:9188", true),
            // The two that look harmless but publish to everyone.
            ("0.0.0.0:9188", false),
            ("[::]:9188", false),
            ("192.0.2.1:9188", false),
        ] {
            let input = format!(
                "[metrics]\nenabled = true\nlisten = '{listen}'\n{}",
                minimal_config()
            );
            let parsed = Config::parse(&input);
            assert_eq!(parsed.is_ok(), ok, "listen = {listen}");
            if let Err(error) = parsed {
                assert!(error.to_string().contains("metrics.listen"), "{error}");
            }
        }
    }

    #[test]
    fn site_root_serves_files_and_rejects_routes() {
        // A file-serving site needs no routes. The root must be a real
        // directory at load time, so use one.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().expect("utf8 tempdir");
        let input = format!("\n[[sites]]\nhosts = [\"example.com\"]\nroot = \"{root}\"\n");
        let config = Config::parse(&input).expect("root-only site parses");
        let canonical = std::fs::canonicalize(dir.path()).expect("canonical tempdir");
        assert_eq!(config.sites[0].root.as_deref(), Some(canonical.as_path()));

        // But it cannot ALSO proxy: the two must never mix.
        let mixed = format!(
            "\n[[sites]]\nhosts = [\"example.com\"]\nroot = \"{root}\"\n\n[[sites.routes]]\nprefix = \"/\"\nupstreams = [\"http://127.0.0.1:8080\"]\n"
        );
        assert!(Config::parse(&mixed).is_err());

        // The root must be absolute, must exist, and must not be a
        // symlink or a file.
        let relative = "\n[[sites]]\nhosts = [\"example.com\"]\nroot = \"www/example\"\n";
        assert!(Config::parse(relative).is_err());
        let missing = "\n[[sites]]\nhosts = [\"example.com\"]\nroot = \"/nonexistent-rook-root\"\n";
        assert!(Config::parse(missing).is_err());
        let file = dir.path().join("a-file");
        std::fs::write(&file, "x").expect("file");
        let as_file = format!(
            "\n[[sites]]\nhosts = [\"example.com\"]\nroot = \"{}\"\n",
            file.display()
        );
        assert!(Config::parse(&as_file).is_err());
        let link = dir.path().join("a-link");
        std::os::unix::fs::symlink(dir.path(), &link).expect("symlink");
        let as_link = format!(
            "\n[[sites]]\nhosts = [\"example.com\"]\nroot = \"{}\"\n",
            link.display()
        );
        assert!(Config::parse(&as_link).is_err());
    }

    #[test]
    fn metrics_rejects_a_non_loopback_listen_even_when_disabled() {
        let input = format!("[metrics]\nlisten = '0.0.0.0:9188'\n{}", minimal_config());
        assert!(Config::parse(&input).is_err());
    }

    #[test]
    fn metrics_listen_never_resolves_hostnames() {
        // "localhost" happens to resolve to loopback on most hosts, so a
        // resolving parser would accept it; a SocketAddr parser does not.
        let input = format!(
            "[metrics]\nenabled = true\nlisten = 'localhost:9188'\n{}",
            minimal_config()
        );
        assert!(Config::parse(&input).is_err());
    }

    #[test]
    fn metrics_upstream_match_defaults_the_port_by_scheme() {
        // Harry's review point: the load-time guard must default the
        // port the way the connector does, or an https upstream with no
        // port would slip past it onto a listener on 443.
        let listen_443: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let listen_80: SocketAddr = "127.0.0.1:80".parse().unwrap();
        assert!(upstream_matches_listener(
            &"https://127.0.0.1".parse().unwrap(),
            listen_443
        ));
        assert!(!upstream_matches_listener(
            &"http://127.0.0.1".parse().unwrap(),
            listen_443
        ));
        assert!(upstream_matches_listener(
            &"http://127.0.0.1".parse().unwrap(),
            listen_80
        ));
        assert!(upstream_matches_listener(
            &"https://127.0.0.1:443".parse().unwrap(),
            listen_443
        ));
        assert!(!upstream_matches_listener(
            &"https://127.0.0.1:444".parse().unwrap(),
            listen_443
        ));
        assert!(!upstream_matches_listener(
            &"https://127.0.0.2".parse().unwrap(),
            listen_443
        ));
        // Names never answer here; the connect-time guard owns them.
        assert!(!upstream_matches_listener(
            &"http://localhost:80".parse().unwrap(),
            listen_80
        ));
    }

    #[test]
    fn metrics_rejects_an_upstream_that_is_the_listener() {
        let upstream = config_with_upstream("http://127.0.0.1:9188");
        let enabled = format!("[metrics]\nenabled = true\n{upstream}");
        let error = Config::parse(&enabled).unwrap_err().to_string();
        assert!(error.contains("upstreams[0]"), "{error}");

        // Disabled metrics: nothing is listening, so the route stands.
        assert!(Config::parse(&upstream).is_ok());
        // A different port is a different service.
        let other_port = format!(
            "[metrics]\nenabled = true\n{}",
            config_with_upstream("http://127.0.0.1:9189")
        );
        assert!(Config::parse(&other_port).is_ok());
        // An IPv4-mapped literal is the same listener (allow_remote_http
        // so the route itself validates and the metrics guard is the
        // thing under test).
        let mapped = "[metrics]\nenabled = true\n[[sites]]\nhosts = ['example.com']\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://[::ffff:127.0.0.1]:9188']\nallow_remote_http = true\n";
        let error = Config::parse(mapped).unwrap_err().to_string();
        assert!(error.contains("upstreams[0]"), "{error}");
        // Default ports count: http://127.0.0.1 is port 80.
        let portless = format!(
            "[metrics]\nenabled = true\nlisten = '127.0.0.1:80'\n{}",
            config_with_upstream("http://127.0.0.1")
        );
        assert!(Config::parse(&portless).is_err());
    }

    fn config_with_client_auth(settings: &str, https: bool) -> String {
        let https_listen = if https {
            "[server]\nhttps_listen = '127.0.0.1:8443'\n"
        } else {
            ""
        };
        format!(
            "{https_listen}[[sites]]\nhosts = ['example.com']\ntls_cert = '/etc/rookd/cert.pem'\ntls_key = '/etc/rookd/key.pem'\n{settings}\n[[sites.routes]]\nprefix = '/'\nupstreams = ['http://127.0.0.1:8080']\n"
        )
    }

    #[test]
    fn require_client_certificate_needs_a_ca_file() {
        let error = Config::parse(&config_with_client_auth(
            "require_client_certificate = true",
            true,
        ))
        .unwrap_err();
        assert!(error.to_string().contains("client_ca_file"));
    }

    #[test]
    fn client_ca_file_needs_the_require_flag() {
        let error = Config::parse(&config_with_client_auth(
            "client_ca_file = '/etc/rookd/ca.pem'",
            true,
        ))
        .unwrap_err();
        assert!(error.to_string().contains("require_client_certificate"));
    }

    #[test]
    fn require_client_certificate_needs_an_https_listener() {
        let error = Config::parse(&config_with_client_auth(
            "require_client_certificate = true\nclient_ca_file = '/etc/rookd/ca.pem'",
            false,
        ))
        .unwrap_err();
        assert!(error.to_string().contains("https_listen"));
    }

    #[test]
    fn client_certificate_config_parses_when_complete() {
        let config = Config::parse(&config_with_client_auth(
            "require_client_certificate = true\nclient_ca_file = '/etc/rookd/ca.pem'",
            true,
        ))
        .unwrap();
        let site = &config.sites[0];
        assert!(site.require_client_certificate);
        assert_eq!(
            site.client_ca_file.as_deref(),
            Some(std::path::Path::new("/etc/rookd/ca.pem"))
        );
    }
}
