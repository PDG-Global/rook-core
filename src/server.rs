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

use std::{convert::Infallible, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use bytes::Bytes;
use http::{HeaderName, Method, Request, Response, header::CONTENT_TYPE};
use http_body_util::{BodyExt, Full};
use hyper::{StatusCode, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder as AutoBuilder,
};
use rustls::ServerConfig;
use rustls::server::Acceptor as TlsClientHelloAcceptor;
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, interval, sleep, timeout},
};
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, info, warn};

use crate::{
    body::activity::{ConnectionActivity, wait_for_idle_timeout},
    certificates::CertificateStore,
    config::Config,
    framing::FramingGuardIo,
    io::WriteTimeoutIo,
    proxy::{AppState, ClientCertVerified, ConnectionLease, RequestScheme, TlsServerName},
};

pub fn validate_local(config: &Config) -> Result<()> {
    let trust = crate::trust::TrustPolicy::load(config.server.blocklist_file.as_deref())?;
    if config.server.https_listen.is_some() {
        let certificates = CertificateStore::load_strict(&config.sites)?;
        certificates.server_config(config.server.allow_tls12)?;
        for acme in config.sites.iter().filter_map(|site| site.acme.as_ref()) {
            trust.acme_account_builder(&acme.trusted_root)?;
            crate::acme::validate_state_directory(&acme.state_dir)?;
        }
    }
    Ok(())
}

pub async fn run(
    config: Config,
    config_path: std::path::PathBuf,
    boot_config_sha256: String,
) -> Result<()> {
    // What the operator asked the upstream side for, as one number:
    // pool x upstreams is the idle-socket working set this config can
    // park, and seeing it at startup beats discovering it at 3am
    // (Harry, saturation window 2026-11-13).
    let upstreams: usize = config
        .sites
        .iter()
        .flat_map(|site| site.routes.iter())
        .map(|route| route.upstreams.len())
        .sum();
    info!(
        pool_idle_per_upstream = config.server.upstream_pool_idle,
        upstreams,
        pool_idle_total = config.server.upstream_pool_idle * upstreams,
        "upstream connection pool configured"
    );
    // The structured access log: a bounded channel to a dedicated writer
    // thread, so a full channel or a disk error drops entries instead of
    // delaying requests. None when disabled.
    let dropped_counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    // The writer thread's handle is kept here in run() and joined at
    // SHUTDOWN, after the servers stop and every logger clone is dropped
    // — never in a spawn_blocking at start (a bounded join started at
    // boot expires 5 s in, logs a false "lost" warning, and leaves the
    // writer detached).
    let (access_log, writer_handle) = if config.access_log.enabled {
        let (logger, writer) =
            crate::access::start(config.access_log.clone(), dropped_counter.clone());
        (Some(logger), Some(writer))
    } else {
        (None, None)
    };
    let state = AppState::new(config.clone(), access_log, dropped_counter)?;
    // The live-config gauge starts at generation 1 for the boot config
    // (#14) — the hash of the exact bytes main parsed, no re-read.
    state.metrics.config_live(&boot_config_sha256);
    let trust = crate::trust::TrustPolicy::load(config.server.blocklist_file.as_deref())?;
    // The TLS world is swappable as one unit (#14): a reload rebuilds
    // store + TLS config together and swaps the pointer, so the accept
    // path and the 2-second certificate poll never mix a new store with
    // an old TLS config.
    let world = crate::reload::shared_https_world(match config.server.https_listen {
        Some(_) => {
            let certificates = CertificateStore::load(&config.sites)?;
            let server_config = certificates.server_config(config.server.allow_tls12)?;
            certificates.init_client_configs(config.server.allow_tls12)?;
            Some(crate::reload::HttpsWorld {
                certificates,
                server_config,
            })
        }
        None => None,
    });

    let acme_tasks = Arc::new(crate::reload::AcmeTasks::default());
    let mut servers = JoinSet::new();
    // Active upstream health probing (#15): opt-in via [server.health]
    // interval; the loop reads the live view each tick, so reloads apply
    // without task churn.
    {
        let view = state.view_handle();
        let shutdown = state.subscribe_shutdown();
        tokio::spawn(crate::health::run_health_probes(view, shutdown));
    }

    servers.spawn(run_http(Arc::clone(&state)));
    if config.metrics.enabled {
        servers.spawn(run_metrics(Arc::clone(&state)));
    }
    if config.server.blocklist_file.is_some() {
        servers.spawn(run_trust_reload(Arc::clone(&state), Arc::clone(&trust)));
    }
    crate::reload::reconcile_acme(&acme_tasks, &config.sites, &state, &world, &trust);
    servers.spawn({
        let state = Arc::clone(&state);
        let world = Arc::clone(&world);
        async move {
            crate::reload::run_sighup(config_path, state, world, acme_tasks, trust).await;
            Ok(())
        }
    });
    if world.load_full().is_some() {
        servers.spawn(run_https(Arc::clone(&state), Arc::clone(&world)));
    }

    let mut first_error = None;
    while let Some(result) = servers.join_next().await {
        state.shutdown();
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(anyhow::Error::new(error));
                }
            }
        }
    }
    // Shutdown: the servers are done. Dropping AppState drops the last
    // logger clone, which closes the channel — the writer drains what
    // remains and exits. The bounded join keeps a hung disk from holding
    // the process open past SIGTERM; on timeout it reports the unflushed
    // count.
    drop(state);
    if let Some(writer) = writer_handle {
        writer.shutdown(std::time::Duration::from_secs(5));
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn run_trust_reload(
    state: Arc<AppState>,
    trust: Arc<crate::trust::TrustPolicy>,
) -> Result<()> {
    let mut reload = interval(Duration::from_secs(2));
    let mut shutdown = state.subscribe_shutdown();
    loop {
        tokio::select! {
            _ = shutdown.recv() => return Ok(()),
            _ = reload.tick() => trust.reload(),
        }
    }
}

/// The loopback-only operational metrics endpoint (plan §8). The
/// configuration guarantees `listen` is loopback; the proxy can never
/// reach this listener (`proxy::GuardedConnector`), and the handler
/// refuses anything that looks proxied (see `metrics_response`).
///
/// Loopback limits *who* can scrape, not *how many*: anything local
/// (a co-tenant, a compromised service) could otherwise hold
/// connections open until the task set grows without limit, on the
/// proxy. So the listener takes a small fixed cap and refuses beyond
/// it (Harry, review of PR #7).
pub const MAX_METRICS_CONNECTIONS: usize = 16;

async fn run_metrics(state: Arc<AppState>) -> Result<()> {
    // Boot snapshot: the metrics bind is refuse-listed for reload (#14),
    // so the value cannot change while this task lives.
    let boot = state.config_snapshot();
    let listen = boot.metrics.listen;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("could not bind metrics listener {listen}"))?;
    info!(%listen, "Rook metrics is listening (loopback only)");

    let mut shutdown = state.subscribe_shutdown();
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.recv() => break,
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        debug!(error = %error, "metrics accept failed; continuing");
                        continue;
                    }
                };
                let opened = active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if opened >= MAX_METRICS_CONNECTIONS {
                    active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    debug!("metrics connection refused; at the connection cap");
                    continue;
                }
                let active = Arc::clone(&active);
                let state = Arc::clone(&state);
                connections.spawn(async move {
                    // Balances the slot on every exit path.
                    let _slot = DecrementOnDrop(active);
                    serve_metrics_connection(stream, state).await;
                });
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = completed {
                    warn!(error = %error, "metrics connection task failed");
                }
            }
        }
    }
    // Scrape connections are operator tooling; on shutdown they are
    // simply cut rather than drained.
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    Ok(())
}

struct DecrementOnDrop(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for DecrementOnDrop {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

async fn serve_metrics_connection(stream: TcpStream, state: Arc<AppState>) {
    let service = service_fn(move |request: Request<Incoming>| {
        let state = Arc::clone(&state);
        async move { Ok::<_, Infallible>(metrics_response(&state, &request)) }
    });
    let mut builder = http1::Builder::new();
    builder
        .max_buf_size(8192)
        .max_headers(32)
        .header_read_timeout(Duration::from_secs(5))
        .timer(TokioTimer::new());
    if let Err(error) = builder
        .serve_connection(TokioIo::new(stream), service)
        .await
    {
        debug!(error = %error, "metrics connection ended");
    }
}

fn metrics_response(
    state: &AppState,
    request: &Request<Incoming>,
) -> Response<crate::proxy::ResponseBody> {
    // Thomas's guard: a direct scrape never carries forwarding headers,
    // so their presence means the request arrived through a proxy —
    // possibly this one, if the connect-time guard ever has a gap.
    let proxied = request.headers().contains_key(http::header::FORWARDED)
        || request
            .headers()
            .keys()
            .any(|name: &HeaderName| name.as_str().starts_with("x-forwarded-"));
    if proxied {
        return crate::proxy::empty_response(StatusCode::FORBIDDEN);
    }
    if request.method() != Method::GET {
        return crate::proxy::empty_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.uri().path() != "/metrics" {
        return crate::proxy::empty_response(StatusCode::NOT_FOUND);
    }
    let body = state.metrics.render(state.active_tunnels());
    Response::builder()
        .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("static response is valid")
}

async fn run_http(state: Arc<AppState>) -> Result<()> {
    // Boot snapshot: listen addresses, timeouts and the drain budget are
    // refuse-listed for reload (#14); this task's values cannot change.
    let boot = state.config_snapshot();
    let shutdown = shutdown_signal()?;
    tokio::pin!(shutdown);
    let listener = TcpListener::bind(boot.server.listen)
        .await
        .with_context(|| format!("could not bind {}", boot.server.listen))?;
    info!(listen = %boot.server.listen, "Rook HTTP is listening");

    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        if let Some(delay) = accept_retry_delay(&error) {
                            warn!(error = %error, "HTTP accept failed; retrying");
                            sleep(delay).await;
                        } else {
                            debug!(error = %error, "HTTP accept failed; retrying immediately");
                        }
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let peer = canonical_peer(peer);
                let gauge = state.metrics.connection_accepted(crate::metrics::Listener::Http);
                let Some(permit) = state.connections.acquire(peer.ip()) else {
                    debug!(%peer, "Connection rejected by limit");
                    state.metrics.connection_rejected(crate::metrics::Listener::Http);
                    continue;
                };
                spawn_http_connection(&mut connections, &state, stream, peer, permit, gauge);
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = completed {
                    warn!(error = %error, "HTTP connection task failed");
                }
            }
        }
    }

    state.shutdown();
    drain(&mut connections, &state, boot.server.shutdown_drain).await;
    Ok(())
}

fn spawn_http_connection(
    connections: &mut JoinSet<()>,
    state: &Arc<AppState>,
    stream: TcpStream,
    peer: std::net::SocketAddr,
    permit: crate::limit::ConnectionPermit,
    gauge: crate::metrics::ConnectionGauge,
) {
    let permit = Arc::new(permit);
    let service_permit = Arc::clone(&permit);
    let service_state = Arc::clone(state);
    let connection_state = Arc::clone(state);
    // Per-connection snapshot: connection-level timeouts follow a config
    // reload for connections accepted after it (#14).
    let boot = state.config_snapshot();
    let max_header_bytes = boot.server.max_header_bytes;
    let header_read_timeout = boot.server.header_read_timeout;
    let header_deadline = Instant::now() + header_read_timeout;
    let idle_timeout = boot.server.idle_timeout;
    let _strikes = state.strikes_global();
    connections.spawn(async move {
        let _permit = permit;
        let _gauge = gauge;
        if !ready_for_http(&stream, remaining_header_time(header_deadline)).await {
            debug!(%peer, "Connection closed before sending a complete first byte");
            return;
        }
        let io = FramingGuardIo::new(
            WriteTimeoutIo::new(TokioIo::new(stream), idle_timeout),
            max_header_bytes,
        );
        let framing_control = io.control();
        let io = Box::pin(io);
        let service = service_fn(move |mut request| {
            request
                .extensions_mut()
                .insert(ConnectionLease(Arc::clone(&service_permit)));
            request.extensions_mut().insert(RequestScheme::Http);
            let framing_control = framing_control.clone();
            let service_state = Arc::clone(&service_state);
            async move {
                let response = service_state.handle(peer, request).await;
                if response
                    .as_ref()
                    .is_ok_and(|response| response.status() == StatusCode::SWITCHING_PROTOCOLS)
                {
                    framing_control.disable();
                }
                response
            }
        });
        let mut builder = http1::Builder::new();
        builder
            .max_buf_size(max_header_bytes)
            .max_headers(100)
            .header_read_timeout(remaining_header_time(header_deadline))
            .timer(TokioTimer::new());
        let connection = builder.serve_connection(io, service).with_upgrades();
        tokio::pin!(connection);
        let mut shutdown = connection_state.subscribe_shutdown();
        tokio::select! {
            result = &mut connection => {
                if let Err(error) = result {
                    debug!(%peer, error = %error, "HTTP connection ended");
                }
            }
            _ = shutdown.recv() => {
                connection.as_mut().graceful_shutdown();
                if let Err(error) = connection.await {
                    debug!(%peer, error = %error, "HTTP connection ended during shutdown");
                }
            }
        }
    });
}

async fn run_https(state: Arc<AppState>, world: crate::reload::SharedHttpsWorld) -> Result<()> {
    // Boot snapshot: listen addresses, timeouts and the drain budget are
    // refuse-listed for reload (#14); this task's values cannot change.
    let boot = state.config_snapshot();
    let shutdown = shutdown_signal()?;
    tokio::pin!(shutdown);
    let listen = boot
        .server
        .https_listen
        .context("HTTPS listener is not configured")?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("could not bind {listen}"))?;
    info!(%listen, "Rook HTTPS is listening");

    let mut reload = interval(Duration::from_secs(2));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            // Poll through the swap (#14): the tick always reloads the
            // CURRENT store, never one a config reload replaced.
            _ = reload.tick() => {
                if let Some(current) = world.load_full().as_ref() {
                    current.certificates.reload();
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        if let Some(delay) = accept_retry_delay(&error) {
                            warn!(error = %error, "HTTPS accept failed; retrying");
                            sleep(delay).await;
                        } else {
                            debug!(error = %error, "HTTPS accept failed; retrying immediately");
                        }
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let peer = canonical_peer(peer);
                let gauge = state
                    .metrics
                    .connection_accepted(crate::metrics::Listener::Https);
                let Some(permit) = state.connections.acquire(peer.ip()) else {
                    debug!(%peer, "Connection rejected by limit");
                    state
                        .metrics
                        .connection_rejected(crate::metrics::Listener::Https);
                    continue;
                };
                // The connection's TLS world comes from one swap load:
                // store and TLS config always pair up (#14).
                let Some(tls_world) = world.load_full().as_ref().cloned() else {
                    continue;
                };
                spawn_https_connection(
                    &mut connections,
                    &state,
                    (tls_world.server_config.clone(), tls_world.certificates.clone()),
                    stream,
                    peer,
                    permit,
                    gauge,
                );
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = completed {
                    warn!(error = %error, "HTTPS connection task failed");
                }
            }
        }
    }

    state.shutdown();
    drain(&mut connections, &state, boot.server.shutdown_drain).await;
    Ok(())
}

fn spawn_https_connection(
    connections: &mut JoinSet<()>,
    state: &Arc<AppState>,
    tls: (Arc<ServerConfig>, Arc<CertificateStore>),
    stream: TcpStream,
    peer: std::net::SocketAddr,
    permit: crate::limit::ConnectionPermit,
    gauge: crate::metrics::ConnectionGauge,
) {
    let permit = Arc::new(permit);
    let service_permit = Arc::clone(&permit);
    let service_state = Arc::clone(state);
    let connection_state = Arc::clone(state);
    // Per-connection snapshot: connection-level timeouts follow a config
    // reload for connections accepted after it (#14).
    let boot = state.config_snapshot();
    let max_header_bytes = boot.server.max_header_bytes;
    let header_read_timeout = boot.server.header_read_timeout;
    let header_deadline = Instant::now() + header_read_timeout;
    let idle_timeout = boot.server.idle_timeout;
    let strikes = state.strikes_global();
    connections.spawn(async move {
        let _permit = permit;
        let _gauge = gauge;
        if !ready_for_http(&stream, remaining_header_time(header_deadline)).await {
            debug!(%peer, "HTTPS connection closed before its first byte");
            return;
        }
        // Read the ClientHello first: sites that require a client
        // certificate need a different TLS configuration (a verifier of
        // the site's CA file), chosen by server name before the
        // handshake completes.
        let accepted = match timeout(
            remaining_header_time(header_deadline),
            LazyConfigAcceptor::new(TlsClientHelloAcceptor::default(), stream),
        )
        .await
        {
            Ok(Ok(accepted)) => accepted,
            Ok(Err(error)) => {
                debug!(%peer, error = %error, "TLS handshake failed");
                connection_state.metrics.tls_handshake_failed();
                // A failed handshake on a direct connection strikes. A
                // trusted-proxy peer is exempt (it cannot be attributed
                // to a visitor), which the tracker enforces itself.
                strikes.strike(peer.ip(), crate::strike::StrikeReason::FailedHandshake);
                return;
            }
            Err(_) => {
                debug!(%peer, "TLS handshake timed out");
                connection_state.metrics.tls_handshake_failed();
                strikes.strike(peer.ip(), crate::strike::StrikeReason::FailedHandshake);
                return;
            }
        };
        let (default_config, certificates) = &tls;
        let server_name_for_config = accepted.client_hello().server_name().map(ToOwned::to_owned);
        let auth_config = server_name_for_config
            .as_deref()
            .and_then(|name| certificates.client_auth_config(name));
        let client_auth_chosen = auth_config.is_some();
        let server_config = auth_config.unwrap_or_else(|| default_config.clone());
        let stream = match timeout(
            remaining_header_time(header_deadline),
            accepted.into_stream(server_config),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                debug!(%peer, error = %error, "TLS handshake failed");
                connection_state.metrics.tls_handshake_failed();
                strikes.strike(peer.ip(), crate::strike::StrikeReason::FailedHandshake);
                return;
            }
            Err(_) => {
                debug!(%peer, "TLS handshake timed out");
                connection_state.metrics.tls_handshake_failed();
                strikes.strike(peer.ip(), crate::strike::StrikeReason::FailedHandshake);
                return;
            }
        };
        // Proof for the request layer, taken from what the handshake
        // ACTUALLY verified: a client certificate is present on this
        // connection and a client-auth configuration was chosen for the
        // server name. Never set from the configuration choice alone.
        let client_cert_verified = if client_auth_chosen
            && stream
                .get_ref()
                .1
                .peer_certificates()
                .is_some_and(|certificates| !certificates.is_empty())
        {
            server_name_for_config.clone()
        } else {
            None
        };
        let server_name = stream.get_ref().1.server_name().map(ToOwned::to_owned);
        let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        let mut io = FramingGuardIo::new(
            WriteTimeoutIo::new(TokioIo::new(stream), idle_timeout),
            max_header_bytes,
        );
        if http2 {
            io.disable();
        }
        let framing_control = io.control();
        let io = Box::pin(io);
        let activity = ConnectionActivity::default();
        let service_activity = activity.clone();
        let service_client_cert_verified = client_cert_verified.clone();
        // Per-connection concurrent-WebSocket budget: one H2 connection
        // carries many streams, so WebSocket capacity is capped per
        // stream, not per connection (#16).
        let service_ws_budget = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service = service_fn(move |mut request| {
            request
                .extensions_mut()
                .insert(ConnectionLease(Arc::clone(&service_permit)));
            request
                .extensions_mut()
                .insert(crate::proxy::WsConnBudget(Arc::clone(&service_ws_budget)));
            request.extensions_mut().insert(RequestScheme::Https);
            request.extensions_mut().insert(service_activity.clone());
            if let Some(server_name) = &server_name {
                request
                    .extensions_mut()
                    .insert(TlsServerName(server_name.clone()));
            }
            if let Some(verified) = &service_client_cert_verified {
                request
                    .extensions_mut()
                    .insert(ClientCertVerified(verified.clone()));
            }
            let framing_control = framing_control.clone();
            let service_state = Arc::clone(&service_state);
            async move {
                let response = service_state.handle(peer, request).await;
                if response
                    .as_ref()
                    .is_ok_and(|response| response.status() == StatusCode::SWITCHING_PROTOCOLS)
                {
                    framing_control.disable();
                }
                response
            }
        });
        let mut builder = AutoBuilder::new(TokioExecutor::new());
        builder
            .http1()
            .max_buf_size(max_header_bytes)
            .max_headers(100)
            .header_read_timeout(remaining_header_time(header_deadline))
            .timer(TokioTimer::new());
        builder
            .http2()
            .max_header_list_size(max_header_bytes as u32)
            .max_concurrent_streams(100)
            .keep_alive_interval(Some(idle_timeout / 2))
            .keep_alive_timeout(idle_timeout)
            .timer(TokioTimer::new());
        // RFC 8441 extended CONNECT (WebSockets over HTTP/2). A CONNECT
        // without :protocol=websocket is refused in the proxy before
        // any routing — this flag only lets the pseudo-header through.
        builder.http2().enable_connect_protocol();
        let connection = builder.serve_connection_with_upgrades(io, service);
        tokio::pin!(connection);
        let mut shutdown = connection_state.subscribe_shutdown();
        tokio::select! {
            result = &mut connection => {
                if let Err(error) = result {
                    debug!(%peer, error = %error, "HTTPS connection ended");
                }
            }
            _ = shutdown.recv() => {
                connection.as_mut().graceful_shutdown();
                if let Err(error) = connection.await {
                    debug!(%peer, error = %error, "HTTPS connection ended during shutdown");
                }
            }
            _ = wait_for_idle_timeout(&activity, idle_timeout) => {
                connection.as_mut().graceful_shutdown();
                debug!(%peer, "HTTPS connection exceeded its idle deadline");
            }
        }
    });
}

fn accept_retry_delay(error: &std::io::Error) -> Option<Duration> {
    match error.kind() {
        std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted => None,
        _ => Some(Duration::from_millis(100)),
    }
}

fn canonical_peer(peer: std::net::SocketAddr) -> std::net::SocketAddr {
    std::net::SocketAddr::new(peer.ip().to_canonical(), peer.port())
}

fn remaining_header_time(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

async fn ready_for_http(stream: &TcpStream, duration: Duration) -> bool {
    let mut first_byte = [0; 1];
    matches!(
        timeout(duration, stream.peek(&mut first_byte)).await,
        Ok(Ok(1))
    )
}

async fn drain(connections: &mut JoinSet<()>, state: &AppState, duration: Duration) {
    let finished = timeout(duration, async {
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                debug!(error = %error, "Connection task ended during shutdown");
            }
        }
        state.wait_for_tunnels().await;
    })
    .await;
    if finished.is_err() {
        warn!("Shutdown drain deadline reached; closing remaining connections and tunnels");
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
}

#[cfg(unix)]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>>> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    })
}

#[cfg(not(unix))]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>>> {
    Ok(tokio::signal::ctrl_c())
}

#[cfg(test)]
mod tests {
    use std::{io, time::Duration};

    use super::accept_retry_delay;

    #[test]
    fn accept_retry_delay_skips_connection_specific_errors() {
        for kind in [io::ErrorKind::ConnectionAborted, io::ErrorKind::Interrupted] {
            assert_eq!(accept_retry_delay(&io::Error::from(kind)), None);
        }
        assert_eq!(
            accept_retry_delay(&io::Error::from(io::ErrorKind::OutOfMemory)),
            Some(Duration::from_millis(100))
        );
        assert_eq!(
            accept_retry_delay(&io::Error::from_raw_os_error(24)),
            Some(Duration::from_millis(100))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_is_registered_before_the_future_is_polled() {
        let shutdown = super::shutdown_signal().expect("register SIGTERM");
        let status = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .expect("raise SIGTERM");
        assert!(status.success());
        tokio::time::timeout(Duration::from_secs(1), shutdown)
            .await
            .expect("SIGTERM future did not resolve")
            .expect("shutdown failed");
    }
}
