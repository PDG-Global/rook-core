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
    fs::File,
    io::{self, BufReader},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::danger::ClientCertVerifier,
    server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier},
    sign::CertifiedKey,
};
use thiserror::Error;
use tracing::{info, warn};
use x509_parser::{
    der_parser::der::{DerObjectContent, parse_der},
    extensions::GeneralName,
    parse_x509_certificate,
};

use crate::config::SiteConfig;

#[derive(Debug, Error)]
pub enum CertificateError {
    #[error("site {site} has no configured hosts")]
    NoHosts { site: usize },
    #[error("site {site} has an empty TLS host name")]
    EmptyHost { site: usize },
    #[error("TLS host {host:?} is configured for both site {first_site} and site {site}")]
    DuplicateHost {
        host: String,
        first_site: usize,
        site: usize,
    },
    #[error("site {site} ({host}) has no TLS certificate path configured")]
    MissingCertificate { site: usize, host: String },
    #[error("site {site} ({host}) has no TLS private key path configured")]
    MissingPrivateKey { site: usize, host: String },
    #[error("could not open TLS certificate chain {path}: {source}")]
    ReadCertificate {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("could not parse TLS certificate chain {path}: {source}")]
    ParseCertificate {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("TLS certificate chain {path} contains no certificates")]
    EmptyCertificateChain { path: PathBuf },
    #[error("could not parse leaf TLS certificate {path}: {message}")]
    ParseLeafCertificate { path: PathBuf, message: String },
    #[error(
        "TLS leaf certificate {path} is not currently valid (not_before={not_before}, not_after={not_after})"
    )]
    CertificateNotCurrentlyValid {
        path: PathBuf,
        not_before: String,
        not_after: String,
    },
    #[error("TLS certificate {path} does not cover configured host(s) {hosts:?}")]
    CertificateHostsMismatch { path: PathBuf, hosts: Vec<String> },
    #[error("could not open TLS private key {path}: {source}")]
    ReadPrivateKey {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("could not inspect TLS private key {path}: {source}")]
    PrivateKeyMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "TLS private key {path} has insecure permissions {mode:#o}; remove all group and other permissions"
    )]
    InsecureKeyPermissions { path: PathBuf, mode: u32 },
    #[error("could not parse TLS private key {path}: {source}")]
    ParsePrivateKey {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("TLS private key file {path} contains no PKCS8, RSA, or EC private key")]
    NoPrivateKey { path: PathBuf },
    #[error("could not decode RSA private key {path}: {message}")]
    InvalidRsaKey { path: PathBuf, message: String },
    #[error("RSA private key {path} is only {bits} bits; at least 2048 bits are required")]
    WeakRsaKey { path: PathBuf, bits: usize },
    #[error("TLS private key {path} is not supported by the rustls ring provider: {source}")]
    UnsupportedPrivateKey {
        path: PathBuf,
        #[source]
        source: rustls::Error,
    },
    #[error(
        "TLS certificate {certificate_path} and private key {key_path} are not a valid matching pair: {source}"
    )]
    InvalidKeyPair {
        certificate_path: PathBuf,
        key_path: PathBuf,
        #[source]
        source: rustls::Error,
    },
    #[error("could not construct the TLS server configuration: {0}")]
    ServerConfig(#[source] rustls::Error),
    #[error("could not open the client CA file {path}: {source}")]
    ReadClientCa {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("could not parse the client CA file {path}: {message}")]
    ParseClientCa { path: PathBuf, message: String },
    #[error("client CA file {path} contains no certificates")]
    EmptyClientCa { path: PathBuf },
    #[error("could not build the client-certificate verifier for {path}: {message}")]
    ClientVerifier { path: PathBuf, message: String },
}

pub fn acme_certificate_paths(site: &SiteConfig) -> Option<(PathBuf, PathBuf)> {
    let host = site.hosts.first()?;
    let directory = site.acme.as_ref()?.state_dir.join(host).join("current");
    Some((directory.join("cert.pem"), directory.join("key.pem")))
}

/// Load the CA (or CAs) that sign accepted client certificates and
/// build the verifier. The file must contain at least one certificate;
/// verification itself (chain to these roots, expiry, signatures) is
/// webpki's, exactly as rustls' own client-auth support does it.
fn ca_file_stamp(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

fn build_client_verifier(path: &Path) -> Result<Arc<dyn ClientCertVerifier>, CertificateError> {
    let file = File::open(path).map_err(|source| CertificateError::ReadClientCa {
        path: path.to_path_buf(),
        source,
    })?;
    // Strict: a malformed block in the bundle must fail the load, not
    // silently narrow the accepted CAs.
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(BufReader::new(file))
        .collect::<Result<_, _>>()
        .map_err(|error| CertificateError::ParseClientCa {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
    if certs.is_empty() {
        return Err(CertificateError::EmptyClientCa {
            path: path.to_path_buf(),
        });
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|error| CertificateError::ClientVerifier {
                path: path.to_path_buf(),
                message: error.to_string(),
            })?;
    }
    WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|error| CertificateError::ClientVerifier {
            path: path.to_path_buf(),
            message: error.to_string(),
        })
}

#[derive(Debug)]
struct CertificatePaths {
    certificate: PathBuf,
    key: PathBuf,
}

#[derive(Debug, Default)]
struct CertificateErrorState(Mutex<Option<String>>);

impl CertificateErrorState {
    fn note(&self, error: String) -> bool {
        let mut last_error = match self.0.lock() {
            Ok(last_error) => last_error,
            Err(poisoned) => poisoned.into_inner(),
        };
        if last_error.as_deref() == Some(error.as_str()) {
            return false;
        }
        *last_error = Some(error);
        true
    }

    fn clear(&self) -> bool {
        let mut last_error = match self.0.lock() {
            Ok(last_error) => last_error,
            Err(poisoned) => poisoned.into_inner(),
        };
        last_error.take().is_some()
    }
}

#[derive(Debug)]
struct CertificateSource {
    site: usize,
    hosts: Vec<String>,
    supplied: Option<CertificatePaths>,
    acme: Option<CertificatePaths>,
    error_state: CertificateErrorState,
}

/// One site's client-certificate requirement. The CA file is re-read
/// on reload and the site's server configuration rebuilt (and swapped
/// in atomically), mirroring how server certificates reload.
#[derive(Debug)]
struct ClientCertSource {
    site: usize,
    hosts: Vec<String>,
    path: PathBuf,
    /// A content stamp of the CA file at the last successful load;
    /// reload skips the rebuild when it has not changed (rebuilding
    /// every tick would log noise and drop the TLS session cache).
    /// Contents, not mtime: a rewrite that preserves the modification
    /// time (cp -p, rsync -t, touch -r) must still be picked up.
    ca_file_stamp: Mutex<Option<Vec<u8>>>,
    /// Warn once per distinct reload error, INFO on recovery.
    error_state: CertificateErrorState,
}

#[derive(Debug)]
pub struct CertificateStore {
    certificates: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    sources: Vec<CertificateSource>,
    client_sources: Vec<ClientCertSource>,
    /// Per-host TLS server configuration for hosts that require a
    /// client certificate; rebuilt per site on CA reload. Filled by
    /// `init_client_configs` (which learns the TLS version policy).
    client_configs: RwLock<HashMap<String, Arc<ServerConfig>>>,
    allow_tls12: std::sync::atomic::AtomicBool,
}

impl CertificateStore {
    pub fn load(sites: &[SiteConfig]) -> Result<Arc<Self>, CertificateError> {
        Self::load_with_mode(sites, false)
    }

    pub fn load_strict(sites: &[SiteConfig]) -> Result<Arc<Self>, CertificateError> {
        Self::load_with_mode(sites, true)
    }

    fn load_with_mode(sites: &[SiteConfig], strict: bool) -> Result<Arc<Self>, CertificateError> {
        let mut certificates = HashMap::new();
        let mut host_sites = HashMap::new();
        let mut sources = Vec::with_capacity(sites.len());
        let mut client_sources = Vec::new();

        for (site_index, site) in sites.iter().enumerate() {
            let Some(first_host) = site.hosts.first() else {
                return Err(CertificateError::NoHosts { site: site_index });
            };
            let supplied =
                if site.tls_cert.is_some() || site.tls_key.is_some() {
                    let certificate = site.tls_cert.clone().ok_or_else(|| {
                        CertificateError::MissingCertificate {
                            site: site_index,
                            host: first_host.clone(),
                        }
                    })?;
                    let key = site.tls_key.clone().ok_or_else(|| {
                        CertificateError::MissingPrivateKey {
                            site: site_index,
                            host: first_host.clone(),
                        }
                    })?;
                    Some(CertificatePaths { certificate, key })
                } else {
                    None
                };
            let acme = acme_certificate_paths(site)
                .map(|(certificate, key)| CertificatePaths { certificate, key });
            if supplied.is_none() && acme.is_none() {
                return Err(CertificateError::MissingCertificate {
                    site: site_index,
                    host: first_host.clone(),
                });
            }
            let mut source = CertificateSource {
                site: site_index,
                hosts: Vec::with_capacity(site.hosts.len()),
                supplied,
                acme,
                error_state: CertificateErrorState::default(),
            };
            let certified_key = match load_source_certificate(&source, &site.hosts) {
                Ok(key) => key.map(Arc::new),
                Err(error) if !strict => {
                    warn!(
                        site = site_index,
                        %error,
                        "TLS certificate loading failed; leaving the site's hosts without a certificate"
                    );
                    None
                }
                Err(error) => return Err(error),
            };

            for host in &site.hosts {
                let host = normalize_host(host);
                if host.is_empty() {
                    return Err(CertificateError::EmptyHost { site: site_index });
                }
                if let Some(&first_site) = host_sites.get(&host) {
                    return Err(CertificateError::DuplicateHost {
                        host,
                        first_site,
                        site: site_index,
                    });
                }
                host_sites.insert(host.clone(), site_index);
                if let Some(certified_key) = &certified_key {
                    certificates.insert(host.clone(), Arc::clone(certified_key));
                }
                source.hosts.push(host);
            }

            sources.push(source);
        }

        // Per-site client-certificate requirements. The CA file must
        // parse now (config check fails otherwise); a reload later
        // keeps the last good verifier on error, like certificates.
        for (site_index, site) in sites.iter().enumerate() {
            if !site.require_client_certificate {
                continue;
            }
            let path = site
                .client_ca_file
                .clone()
                .expect("require_client_certificate implies client_ca_file (config validation)");
            // Parse the file now so `--check` catches a bad CA file.
            let _ = build_client_verifier(&path)?;
            client_sources.push(ClientCertSource {
                site: site_index,
                hosts: site.hosts.iter().map(|h| normalize_host(h)).collect(),
                ca_file_stamp: Mutex::new(ca_file_stamp(&path)),
                error_state: CertificateErrorState::default(),
                path,
            });
        }
        Ok(Arc::new(Self {
            certificates: RwLock::new(certificates),
            sources,
            client_sources,
            client_configs: RwLock::new(HashMap::new()),
            allow_tls12: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// Client-side TLS config for one upstream's authority (#17):
    /// webpki's public roots plus ONLY the ca_file roots this upstream
    /// references — a private CA trusted for upstream A must not mint
    /// certificates upstream B accepts. Chain + hostname verification
    /// is rustls's default and is not configurable; there is no
    /// insecure mode. TLS 1.3 only unless the route opted into 1.2
    /// (rustls's 1.2 suites are ECDHE+AEAD). ALPN offers http/1.1 only:
    /// the upstream client speaks no h2 today.
    pub fn upstream_client_config(
        tls: &crate::config::UpstreamTlsConfig,
    ) -> Result<Arc<rustls::ClientConfig>, CertificateError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca_file) = &tls.ca_file {
            let file = std::fs::File::open(ca_file).map_err(|source| {
                CertificateError::ReadCertificate {
                    path: ca_file.clone(),
                    source,
                }
            })?;
            let mut added = 0_usize;
            for cert in CertificateDer::pem_reader_iter(std::io::BufReader::new(file)) {
                let cert = cert.map_err(|error| CertificateError::ReadCertificate {
                    path: ca_file.clone(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
                })?;
                roots
                    .add(cert)
                    .map_err(|error| CertificateError::ReadCertificate {
                        path: ca_file.clone(),
                        source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
                    })?;
                added += 1;
            }
            if added == 0 {
                return Err(CertificateError::ReadCertificate {
                    path: ca_file.clone(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "no certificates in file",
                    ),
                });
            }
        }
        let versions: &[&rustls::SupportedProtocolVersion] = if tls.tls12 {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13]
        };
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(versions)
        .map_err(CertificateError::ServerConfig)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }

    fn server_config_with(
        self: &Arc<Self>,
        allow_tls12: bool,
        client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    ) -> Result<Arc<ServerConfig>, CertificateError> {
        let versions: &[&rustls::SupportedProtocolVersion] = if allow_tls12 {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13]
        };
        let builder =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(versions)
                .map_err(CertificateError::ServerConfig)?;
        let mut config = match client_verifier {
            Some(verifier) => builder
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(self.clone()),
            None => builder
                .with_no_client_auth()
                .with_cert_resolver(self.clone()),
        };
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }

    pub fn server_config(
        self: &Arc<Self>,
        allow_tls12: bool,
    ) -> Result<Arc<ServerConfig>, CertificateError> {
        self.server_config_with(allow_tls12, None)
    }

    /// Build the per-host client-auth server configurations once
    /// (allow_tls12 is remembered for reloads).
    pub fn init_client_configs(
        self: &Arc<Self>,
        allow_tls12: bool,
    ) -> Result<(), CertificateError> {
        self.allow_tls12
            .store(allow_tls12, std::sync::atomic::Ordering::Relaxed);
        let configs = self.build_client_configs()?;
        let mut client_configs = match self.client_configs.write() {
            Ok(configs) => configs,
            Err(poisoned) => poisoned.into_inner(),
        };
        *client_configs = configs;
        Ok(())
    }

    fn build_client_configs(
        self: &Arc<Self>,
    ) -> Result<HashMap<String, Arc<ServerConfig>>, CertificateError> {
        let mut per_host = HashMap::new();
        for source in &self.client_sources {
            let config = self.build_client_config(source)?;
            for host in &source.hosts {
                per_host.insert(host.clone(), Arc::clone(&config));
            }
        }
        Ok(per_host)
    }

    fn build_client_config(
        self: &Arc<Self>,
        source: &ClientCertSource,
    ) -> Result<Arc<ServerConfig>, CertificateError> {
        let allow_tls12 = self.allow_tls12.load(std::sync::atomic::Ordering::Relaxed);
        let verifier = build_client_verifier(&source.path)?;
        self.server_config_with(allow_tls12, Some(verifier))
    }

    /// The client-auth configuration for a server name, if that host
    /// requires a client certificate.
    pub fn client_auth_config(&self, server_name: &str) -> Option<Arc<ServerConfig>> {
        let client_configs = match self.client_configs.read() {
            Ok(configs) => configs,
            Err(poisoned) => poisoned.into_inner(),
        };
        client_configs.get(&normalize_host(server_name)).cloned()
    }

    pub fn reload(self: &Arc<Self>) {
        for source in &self.sources {
            let certified_key = match load_source_certificate(source, &source.hosts) {
                Ok(Some(key)) => Arc::new(key),
                Ok(None) => continue,
                Err(error) => {
                    warn!(
                        site = source.site,
                        %error,
                        "TLS certificate reload failed; keeping the last valid certificate"
                    );
                    continue;
                }
            };

            let mut certificates = match self.certificates.write() {
                Ok(certificates) => certificates,
                Err(poisoned) => poisoned.into_inner(),
            };
            for host in &source.hosts {
                certificates.insert(host.clone(), Arc::clone(&certified_key));
            }
        }
        for source in &self.client_sources {
            let stamp = ca_file_stamp(&source.path);
            {
                let last = match source.ca_file_stamp.lock() {
                    Ok(last) => last,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if *last == stamp {
                    // Clear here too: a reload after a transient read
                    // error recovers when the unchanged stamp proves
                    // the served bytes are the good ones; without this
                    // the error state (and its warning) would persist
                    // until the file changed.
                    drop(last);
                    if source.error_state.clear() {
                        info!(
                            site = source.site,
                            "client CA file recovered; the served configuration is unchanged"
                        );
                    }
                    continue;
                }
            }
            match self.build_client_config(source) {
                Ok(config) => {
                    let mut client_configs = match self.client_configs.write() {
                        Ok(configs) => configs,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    for host in &source.hosts {
                        client_configs.insert(host.clone(), Arc::clone(&config));
                    }
                    let mut last = match source.ca_file_stamp.lock() {
                        Ok(last) => last,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    *last = stamp;
                    if source.error_state.clear() {
                        info!(
                            site = source.site,
                            "client CA file recovered; using the reloaded verifier"
                        );
                    }
                    info!(site = source.site, "client CA file reloaded");
                }
                Err(error) => {
                    if source.error_state.note(error.to_string()) {
                        warn!(
                            site = source.site,
                            %error,
                            "client CA file reload failed; keeping the last valid configuration"
                        );
                    }
                }
            }
        }
    }
}

impl ResolvesServerCert for CertificateStore {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = normalize_host(client_hello.server_name()?);
        let certificates = match self.certificates.read() {
            Ok(certificates) => certificates,
            Err(poisoned) => poisoned.into_inner(),
        };
        certificates
            .get(&host)
            .or_else(|| crate::config::wildcard_key(&host).and_then(|key| certificates.get(&key)))
            .cloned()
    }
}

fn normalize_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

pub fn validate_certificate_pair(
    certificate_path: &Path,
    key_path: &Path,
    hosts: &[String],
) -> Result<(), CertificateError> {
    load_certified_key(certificate_path, key_path, hosts).map(|_| ())
}

fn load_source_certificate(
    source: &CertificateSource,
    hosts: &[String],
) -> Result<Option<CertifiedKey>, CertificateError> {
    if let Some(paths) = &source.acme {
        match load_certified_key(&paths.certificate, &paths.key, hosts) {
            Ok(key) => {
                source.error_state.clear();
                return Ok(Some(key));
            }
            Err(error) => {
                if source.error_state.note(error.to_string()) {
                    warn!(
                        site = source.site,
                        certificate = %paths.certificate.display(),
                        private_key = %paths.key.display(),
                        %error,
                        "ACME certificate is missing or invalid; using the supplied certificate if configured"
                    );
                }
            }
        }
    }

    match &source.supplied {
        Some(paths) => load_certified_key(&paths.certificate, &paths.key, hosts).map(Some),
        None => Ok(None),
    }
}

fn load_certified_key(
    certificate_path: &Path,
    key_path: &Path,
    hosts: &[String],
) -> Result<CertifiedKey, CertificateError> {
    let certificate_file =
        File::open(certificate_path).map_err(|source| CertificateError::ReadCertificate {
            path: certificate_path.to_path_buf(),
            source,
        })?;
    let certificates = CertificateDer::pem_reader_iter(BufReader::new(certificate_file))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| CertificateError::ParseCertificate {
            path: certificate_path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, error),
        })?;
    if certificates.is_empty() {
        return Err(CertificateError::EmptyCertificateChain {
            path: certificate_path.to_path_buf(),
        });
    }
    let certificates = trim_roots_from_chain(certificates, certificate_path);
    validate_certificate_validity(&certificates[0], certificate_path)?;
    validate_certificate_hosts(&certificates[0], certificate_path, hosts)?;

    let private_key = read_private_key(key_path)?;
    validate_private_key_strength(&private_key, key_path)?;
    let signing_key =
        rustls::crypto::ring::sign::any_supported_type(&private_key).map_err(|source| {
            CertificateError::UnsupportedPrivateKey {
                path: key_path.to_path_buf(),
                source,
            }
        })?;
    let certified_key = CertifiedKey::new(certificates, signing_key);
    certified_key
        .keys_match()
        .map_err(|source| CertificateError::InvalidKeyPair {
            certificate_path: certificate_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
            source,
        })?;
    Ok(certified_key)
}

fn validate_certificate_validity(
    certificate: &CertificateDer<'_>,
    path: &Path,
) -> Result<(), CertificateError> {
    let (_, parsed) = parse_x509_certificate(certificate.as_ref()).map_err(|error| {
        CertificateError::ParseLeafCertificate {
            path: path.to_path_buf(),
            message: error.to_string(),
        }
    })?;
    let validity = parsed.validity();
    let not_before = validity.not_before.timestamp();
    let not_after = validity.not_after.timestamp();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        });
    if !certificate_valid_at(not_before, not_after, now) {
        return Err(CertificateError::CertificateNotCurrentlyValid {
            path: path.to_path_buf(),
            not_before: validity.not_before.to_string(),
            not_after: validity.not_after.to_string(),
        });
    }
    Ok(())
}

fn validate_certificate_hosts(
    certificate: &CertificateDer<'_>,
    path: &Path,
    hosts: &[String],
) -> Result<(), CertificateError> {
    let (_, parsed) = parse_x509_certificate(certificate.as_ref()).map_err(|error| {
        CertificateError::ParseLeafCertificate {
            path: path.to_path_buf(),
            message: error.to_string(),
        }
    })?;
    let san = parsed
        .subject_alternative_name()
        .map_err(|_| CertificateError::CertificateHostsMismatch {
            path: path.to_path_buf(),
            hosts: hosts.to_vec(),
        })?
        .ok_or(CertificateError::CertificateHostsMismatch {
            path: path.to_path_buf(),
            hosts: hosts.to_vec(),
        })?;
    let uncovered: Vec<String> = hosts
        .iter()
        .filter(|host| {
            !san.value.general_names.iter().any(|name| match name {
                GeneralName::DNSName(pattern) => dns_name_matches(pattern, host),
                GeneralName::IPAddress(bytes) => ip_name_matches(bytes, host),
                _ => false,
            })
        })
        .cloned()
        .collect();
    if uncovered.is_empty() {
        Ok(())
    } else {
        Err(CertificateError::CertificateHostsMismatch {
            path: path.to_path_buf(),
            hosts: uncovered,
        })
    }
}

fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let pattern = normalize_host(pattern);
    let host = normalize_host(host);
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some((first, rest)) = host.split_once('.') else {
            return false;
        };
        !first.is_empty() && rest == suffix
    } else {
        pattern == host
    }
}

fn ip_name_matches(bytes: &[u8], host: &str) -> bool {
    let Ok(host) = host.parse::<IpAddr>() else {
        return false;
    };
    match host {
        IpAddr::V4(expected) => <[u8; 4]>::try_from(bytes).ok() == Some(expected.octets()),
        IpAddr::V6(expected) => <[u8; 16]>::try_from(bytes).ok() == Some(expected.octets()),
    }
}

fn certificate_valid_at(not_before: i64, not_after: i64, now: i64) -> bool {
    not_before <= now && now <= not_after
}

/// Serve the leaf and its intermediates only. A self-signed root in the
/// chain is dead weight on every handshake — a client that needs it
/// already has it in its trust store, and one that does not will not
/// trust it from us. The leaf itself is always kept, even self-signed:
/// a supplied self-signed certificate is a legitimate single-cert
/// chain. An unparseable entry is kept too — trimming only removes
/// what it can positively identify, and a later validation pass owns
/// rejecting bad input.
///
/// A cross-signed root (issuer != subject, but the key is a trust
/// anchor elsewhere) is indistinguishable from an ordinary intermediate
/// without a trust store, so it stays; that is the chain shape ACME
/// servers send on purpose.
fn trim_roots_from_chain(
    certificates: Vec<CertificateDer<'static>>,
    path: &Path,
) -> Vec<CertificateDer<'static>> {
    let before = certificates.len();
    let trimmed = certificates
        .into_iter()
        .enumerate()
        .filter(|(index, certificate)| {
            *index == 0
                || parse_x509_certificate(certificate.as_ref())
                    .map(|(_, parsed)| parsed.issuer().as_raw() != parsed.subject().as_raw())
                    .unwrap_or(true)
        })
        .map(|(_, certificate)| certificate)
        .collect::<Vec<_>>();
    if trimmed.len() < before {
        tracing::info!(
            certificate = %path.display(),
            dropped = before - trimmed.len(),
            "trimmed self-signed root certificates from the served chain"
        );
    }
    trimmed
}

fn read_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, CertificateError> {
    let file = File::open(path).map_err(|source| CertificateError::ReadPrivateKey {
        path: path.to_path_buf(),
        source,
    })?;
    check_key_permissions(&file, path)?;
    PrivateKeyDer::from_pem_reader(BufReader::new(file)).map_err(|error| match error {
        rustls::pki_types::pem::Error::NoItemsFound => CertificateError::NoPrivateKey {
            path: path.to_path_buf(),
        },
        error => CertificateError::ParsePrivateKey {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, error),
        },
    })
}

#[cfg(unix)]
fn check_key_permissions(file: &File, path: &Path) -> Result<(), CertificateError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = file
        .metadata()
        .map_err(|source| CertificateError::PrivateKeyMetadata {
            path: path.to_path_buf(),
            source,
        })?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(CertificateError::InsecureKeyPermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_permissions(_file: &File, _path: &Path) -> Result<(), CertificateError> {
    Ok(())
}

fn validate_private_key_strength(
    key: &PrivateKeyDer<'_>,
    path: &Path,
) -> Result<(), CertificateError> {
    let bits = match key {
        PrivateKeyDer::Pkcs1(key) => {
            Some(rsa_modulus_bits(key.secret_pkcs1_der()).ok_or_else(|| {
                CertificateError::InvalidRsaKey {
                    path: path.to_path_buf(),
                    message: "could not parse the RSA private key".to_owned(),
                }
            })?)
        }
        PrivateKeyDer::Pkcs8(key) => rsa_modulus_bits(key.secret_pkcs8_der()),
        _ => None,
    };
    if let Some(bits) = bits {
        validate_rsa_strength(bits, path)?;
    }
    Ok(())
}

fn validate_rsa_strength(bits: usize, path: &Path) -> Result<(), CertificateError> {
    if bits < 2048 {
        return Err(CertificateError::WeakRsaKey {
            path: path.to_path_buf(),
            bits,
        });
    }
    Ok(())
}

fn rsa_modulus_bits(der: &[u8]) -> Option<usize> {
    let (_, object) = parse_der(der).ok()?;
    let DerObjectContent::Sequence(items) = object.content else {
        return None;
    };
    if let Some(DerObjectContent::Integer(modulus)) = items.get(1).map(|item| &item.content) {
        return unsigned_integer_bits(modulus);
    }
    if let Some(DerObjectContent::OctetString(nested)) = items.get(2).map(|item| &item.content) {
        return rsa_modulus_bits(nested);
    }
    None
}

fn unsigned_integer_bits(mut bytes: &[u8]) -> Option<usize> {
    while bytes.first() == Some(&0) {
        bytes = &bytes[1..];
    }
    let first = *bytes.first()?;
    Some((bytes.len() - 1) * 8 + (8 - first.leading_zeros() as usize))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const TEST_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\n\
MIIDFTCCAf2gAwIBAgIUIM7M/LmYo1zh9SCphXlS+IAX/OwwDQYJKoZIhvcNAQEL\n\
BQAwFjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wHhcNMjYxMTAxMjAyNzIyWhcNMzYx\n\
MDI5MjAyNzIyWjAWMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCCASIwDQYJKoZIhvcN\n\
AQEBBQADggEPADCCAQoCggEBANp24jE8vHwK8rWQahDmDmrsK3XXgh4qDOxOpXef\n\
1fjF1YURTJTSwbXeDOnlToWnDG/PJhED9SCtB8fFPRo764MF55Q58R5rlbmv1LVQ\n\
G6UnOliNNhW7+ZFg6Z2KVCi5ym619bMbsPQLnaJsL4fD7HScWoByh0vBb/nMENDm\n\
PTxQLsYAy1fYAWhCnehtblD593Wc8u+14x0T2qD+mQkpMLu9YqMc6wUcWaaiHvMX\n\
gcwvV9I8nc0Uh6uJ/QVspF4yEN0MJPq6Hnh7fqUw/agLowAViz9FY9He62DfYt1p\n\
g+bEtyHC7McTK/QqGRztIzWS42R9qkjzvv/6lidKJgMrL2sCAwEAAaNbMFkwHQYD\n\
VR0OBBYEFGs6Q8f6HjMLEGcaFTwI5gTYKx3GMA8GA1UdEwEB/wQFMAMBAf8wJwYD\n\
VR0RBCAwHoILZXhhbXBsZS5jb22CD2FwaS5leGFtcGxlLmNvbTANBgkqhkiG9w0B\n\
AQsFAAOCAQEATpUi0+IQhSbpr7hBYssNPF+HrTygklTUKivczJ9R2f9iyRCpJPvL\n\
YpWIfzMTQBCLkn2F2Gvx5XaPkpsCsspQEg3k9ogC38qoEH444qFU9mh6OD0u/vf6\n\
zvcDe8jKEd6Dmp9uNMpXBhoCoOTaG7aDPAAzZj5zc6mJ3lWY+mNwoOHVicxW5y9h\n\
aRjDlQ//42ZfLZ3yLPHfncr4BbGvDnioWUuSfMaVu08aoNblee4yTnsIH74fMVOB\n\
MCdlkT8qcFCjXO7aZfVaLNUeLozWW25FKxk3HhohWLAOHznBYvysuc8dptne+MfF\n\
ivpnyPJUO3zTJr4+WaSr+WQ4geg+8ogUIQ==\n\
-----END CERTIFICATE-----\n";
    const TEST_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\n\
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDaduIxPLx8CvK1\n\
kGoQ5g5q7Ct114IeKgzsTqV3n9X4xdWFEUyU0sG13gzp5U6FpwxvzyYRA/UgrQfH\n\
xT0aO+uDBeeUOfEea5W5r9S1UBulJzpYjTYVu/mRYOmdilQoucputfWzG7D0C52i\n\
bC+Hw+x0nFqAcodLwW/5zBDQ5j08UC7GAMtX2AFoQp3obW5Q+fd1nPLvteMdE9qg\n\
/pkJKTC7vWKjHOsFHFmmoh7zF4HML1fSPJ3NFIerif0FbKReMhDdDCT6uh54e36l\n\
MP2oC6MAFYs/RWPR3utg32LdaYPmxLchwuzHEyv0Khkc7SM1kuNkfapI877/+pYn\n\
SiYDKy9rAgMBAAECggEAKsBjCVGibP/TeVZ2ezIaFjB7XMc8rlx6RPArD1rXC6Tj\n\
YPP+sY0A3W9Dxa3bDOqg02yNPX0xxiA2SpC9oVmif/Ry2h3wooxZM4pGLOktT8d6\n\
coPH1r7/WsTFUtAUIhghlkLDfzZnDYsMYRGcx4u+xR8n0sUW1utW12Jo1AiKaTfH\n\
L6Rlk/ybR/JgoUSC0B2JNVHgkOl/ZDrUBnXcY74K8YmvJW6A8xp+WuX3gLlBe2/e\n\
pMtdpWl1LWZIL4+sxO+sd0flv7/zDEGwLQT1oWN5MiZLh29EoCRUrDmV2J/NJ++8\n\
33fo4SnS2BNpsdEkdZrZTDUKqJ/pxUP8Tsh+hUHOSQKBgQDuZaWgW2hwNbP1mcW5\n\
9sZRugq9SISCtIGr3xiErb/TmcKt94pRdP7yFVYr3PBf+kjvdj+Cw1f8Q5spZqzX\n\
Z2AnzuFDhQDDVSAP2bEDN3Yiz2HBqROWi2NVRb1T623vM0yze25IqGT1jtvi3HDo\n\
l53JbDhGqtg87++DE2bwbYkOzQKBgQDqmHR0QVuFXpkbAqQHsnFCtYBTqKD4+dfI\n\
F5f5ngNKGSn6z5bdKKXopcpLdcp4DsEPGbKuols5DLjM6pV6CK0dO/2g5J0OKhG/\n\
gM2X/DBySPHz1GCMoiUE5gL6SAqs/7O4sSdh7XuIBLBnnGOXcNbh5fCoRSty8thc\n\
stIyS8BHFwKBgElWacJP/GvwiWD3ojUYLmA77EvYgDM5Vl7KLd+7F7T/qz0bVqjC\n\
Zh+Q4sZxnFzaQQ+xf845S9rl7ViqJmfJfHIimXfM9bQhftCBdov3xtbklz0dR1Jb\n\
pP45iwnC9jnMvT7FrOKbMxu7i/dZOz7CTZ8GNLXAnu74HOVk1ZkHCU/NAoGAYCiT\n\
e1+a0wUefsrLT3heInjhG+l/6e4G+7ZoDeIt+P5tjafvb8GMl9r1G48xqZpqmfTv\n\
n9Nezvie+yegk3/g7Z28bWmn0rl9wuBZ5VVyyjWKL2a7GIoR4Hsjd1F2Rskc8rRy\n\
rxo3y14YrK+Wxulyuu+UgHSxxZEzDHQj4ofYTYsCgYAyWRF3OEqyslNhJh8v0myp\n\
/fW+GCoZvn5SRNqLgGUKrh/QYBtqC4eJxPeC9ctSa1y0Pg+qFdnvjlWqUX3KGjfk\n\
PBU0gcD3kQT2VvHSYVcBmgMTfj5wcNOajJLtTQfhA5bdHDnZ2u5586JTMyuM7va5\n\
43UPfow6ExGEf5hjYwyadA==\n\
-----END PRIVATE KEY-----\n";

    const CHAIN_LEAF: &str = "-----BEGIN CERTIFICATE-----\n\
MIIC4TCCAcmgAwIBAgIUU4Fzdkfus0apFnnm7xzrBfl8NJ4wDQYJKoZIhvcNAQEL\n\
BQAwITEfMB0GA1UEAwwWUm9vayBUZXN0IEludGVybWVkaWF0ZTAgFw0yNjExMTIw\n\
MTAwMDVaGA8yMTI2MTAxOTAxMDAwNVowIDEeMBwGA1UEAwwVY2hhaW50ZXN0LmV4\n\
YW1wbGUuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAywM2OvH8\n\
R1ccYOgcDZBVigeyuMzjtwBTrhnmzCTZcrLnvQU7J4lsXKuNiMPgm1H9SF59R7Er\n\
wkWGZYh0K/+UgxE+KYhSECcY+k7HXK55dAo5tqF2NHlfyVemaJ0PoOCJJ7k5j0/u\n\
84gLg7j8Ge9+80XucdGrwcht6l2jdSZfpOxHCi30DQSHBXW9Vngq/gIKrN2s/MHa\n\
cmnRrJ0F8pXOPZayomazeIHCrYDF3Okn9A7EPEqAf8ENyjziU4D5B8V4mvMoZy/t\n\
GbbTsKqen1s/KbLMrH0NL0tLJfOTVdfW/981Mk31cYWkw4gvlfo6hOrIQv6xVjv4\n\
k4Fmqdfz18y7RQIDAQABoxAwDjAMBgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUA\n\
A4IBAQBpAZYjRoz5ESZJqNXPw52Pm73VRgca7eBO7w5JXAq1SZ0aFOOMg7yNZJ4G\n\
Xc52EyMUjnVqgxa3l3nIy2AaALCL3MnuuLj5alZhWftXeWA3Nq7KAvJD5hDDtfyC\n\
RyEmQvE015nKpHJVTHubVJEAcZvoMdDmxfuZsukU98r4rtyGGvnAyowmYT5rkqcX\n\
yEl8LqHg1UCcU+r/YJ+z/5mhgzt6ZM68Q5lG0y9WzxIyf7qnchNBe3Umf1H51Qym\n\
+KlR2L6XBbXxhfqEw/0E7vEkzVHPYVs2pdyKpDV39yP4doGCXUBTGj0UmytPtbge\n\
Z+EJnjXa/IzFnvjcicMxmH2OIFZ9\n\
-----END CERTIFICATE-----\n";

    const CHAIN_INTERMEDIATE: &str = "-----BEGIN CERTIFICATE-----\n\
MIIC4DCCAcigAwIBAgIUfgLuj2bvohFslKhuBd81UKUOykkwDQYJKoZIhvcNAQEL\n\
BQAwGTEXMBUGA1UEAwwOUm9vayBUZXN0IFJvb3QwIBcNMjYxMTEyMDEwMDA1WhgP\n\
MjEyNjEwMTkwMTAwMDVaMCExHzAdBgNVBAMMFlJvb2sgVGVzdCBJbnRlcm1lZGlh\n\
dGUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCpX8bZN4ClEiH/zSne\n\
6RvXxxMJR6Cns3cGUnUDD7yA1Ce4cdupMmuAuWsa+dUbzXEaRcowlmYwbxW26IJR\n\
6j7s+U1OORucCbUDr27fI85+36tMoiInI54rjRj0TfnJiHEFMeeJP80OEKzNoPmZ\n\
krj4Vx3RaJGzol0kIu5LGlOwH1T3caNL37ehv0CvVlcYrj/JD6iMS32Z6EF9QqhA\n\
P8W4w0k+D+kFGIzE4bvqA55ct2/gPXbc3FBCfFOdi5zPWe/+YJbNeguBB60iick4\n\
QBtZ7o6ZQRb9eF9iQaMbyZ+H1aoI6V7ldblyzCE0nBtrsrzN5gqK8Gos/RrDa1i4\n\
nV+BAgMBAAGjFjAUMBIGA1UdEwEB/wQIMAYBAf8CAQAwDQYJKoZIhvcNAQELBQAD\n\
ggEBAF3wadyNB1+UXFXc6S8kvYlnukcOMS9T1lyQRJBa3frWBwm/jJXO5dJeSZSB\n\
fhZVMNQuxQiwp41da3N0JHtLookW3h53bu/lCxu7LPWGJw8VY4+ExiLWbwYdNQIW\n\
pjulMS243zduYMpAsQM5uTlXWiuvVSm02sXcWRHQ3dqztQZaXlsg+GA9J6XtycxJ\n\
R9Pjef+EdnOcTQIMOzCpbSnHcnpW17SoBqb2Jicn6yHp596/05RaKC4Eph429Zpt\n\
XDqugme2d5/xhtZj69D8iPu47R92PP3VP06JzJzLmBH9OaXdh1RGU/H/ZRulSCIv\n\
pkrwDc4432W0Z11eEtlBMZ/aO2g=\n\
-----END CERTIFICATE-----\n";

    const CHAIN_ROOT: &str = "-----BEGIN CERTIFICATE-----\n\
MIIC9DCCAdygAwIBAgIUG+Cqm9PWDbRJ4rlq146TyGPa7JswDQYJKoZIhvcNAQEL\n\
BQAwGTEXMBUGA1UEAwwOUm9vayBUZXN0IFJvb3QwIBcNMjYxMTEyMDEwMDA1WhgP\n\
MjEyNjEwMTkwMTAwMDVaMBkxFzAVBgNVBAMMDlJvb2sgVGVzdCBSb290MIIBIjAN\n\
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx+98y4oirHkZ5DqbyiU3TYTA4XCc\n\
6METbUed3PiTcqy/95tQ0aoWignhX9Cf8w51dhhghw8gp90/VU11pbf6e4QuZbgf\n\
+RiNAIGOfLBXoxyLV2tVPmP1MrwXgYmdHwoAZs4irmH2iLm/dltMB5+Szu2y5Y3v\n\
feCof7fdeYxc4xzmypk4WxcJm+s3BGPlB/aYJ610VYikbkTNF+ctOKl9fBY4tzwZ\n\
cwcWqKP7BiY0fiPfVSNSc+rZ718J0BHeRhU5/a0emlZ3O0UAfktVlveKIlzDjlys\n\
IEZOmQH26RK5mLrjOMwsSeAofnHS6HdufQaCUSrwWimc75zZHR2Y6WEKmQIDAQAB\n\
ozIwMDAdBgNVHQ4EFgQUb6nwHFOFh8D4khrWouYxLZLhcJYwDwYDVR0TAQH/BAUw\n\
AwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAfJ7sMBxJb9ilnIjG5Inx6ZQlRVlC7OGe\n\
eQn7k5vNQc1Niidfaz6qeiOCt3oZSUhh+sZ3cCVdTB7o7HwHI6ckg+8KkI8VCM+c\n\
DBjZmYiaZHiNI0iWqWjPXdFA871GSR37jHKvK6q4butLRzFxsrB9L1/r9dm2ees7\n\
q9eABmG7aMFTtkkJV7moeoKeWdCB8Kd7JPMleEKt68zEJ8PAk7mIPhdd7rz2/oHK\n\
oCtLdx6DM1XU6V1MDgxgGkLtAvuHyabFuPRKI2kLeXcRg+Qv3qrBIXoAYQEY+U1a\n\
xVF7VNGrZOpnRdROeSEmIpSW2yrOOPc/TD+/+7ZlnT7n0iW8g4O81Q==\n\
-----END CERTIFICATE-----\n";

    const CHAIN_LEAF_KEY: &str = "-----BEGIN PRIVATE KEY-----\n\
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDLAzY68fxHVxxg\n\
6BwNkFWKB7K4zOO3AFOuGebMJNlysue9BTsniWxcq42Iw+CbUf1IXn1HsSvCRYZl\n\
iHQr/5SDET4piFIQJxj6Tsdcrnl0Cjm2oXY0eV/JV6ZonQ+g4IknuTmPT+7ziAuD\n\
uPwZ737zRe5x0avByG3qXaN1Jl+k7EcKLfQNBIcFdb1WeCr+Agqs3az8wdpyadGs\n\
nQXylc49lrKiZrN4gcKtgMXc6Sf0DsQ8SoB/wQ3KPOJTgPkHxXia8yhnL+0ZttOw\n\
qp6fWz8pssysfQ0vS0sl85NV19b/3zUyTfVxhaTDiC+V+jqE6shC/rFWO/iTgWap\n\
1/PXzLtFAgMBAAECggEAE9nHTHm7dZ1YtsgTcCcYGiRZDzVnoc4MIKbDONx0j8Db\n\
JJI1n87R8/jJYOFoXb+lYNVuchtqoDcsplJyq5e05aECv0xnW9F64YTg/RjJYvWa\n\
AZflp0lj+pvRt4J+E/jIqIP10yPZhWIc4B8vNXkD5JVGtMXwAcWPq95GnK6pJQbR\n\
taw5bP7AohkOjAvV7Cbd6TCQMjxQeim8bes0hXATTttLH2NkhfUySpEbLCXu3uhg\n\
gPKe+q/gsFmf0diJr8EeVcKkReZyWjHdP6ssZ8tlWL786oaNaat1SHGurJm5ZyRg\n\
+sDqFpEI7zqDsLg+qr4+WRgkmNunHVfieeRzEsuJeQKBgQD8eBFJHgqnBvh02BR1\n\
Md2eBpkmYnMZxXMyZJmUVfPm+0QmFjkisQdk7vA5CH7dmfXUdbD0AYBwqN81z4lz\n\
85VJnG7y2iDcEbNwG5zTwHSHOmrrjBUlBhvSwDdogSKh2diz0lBfAJW31kd/Oe1F\n\
iPEV4QvTpNxQeaf5p4C+YRisyQKBgQDN2hJlolFY2rKrJwRN6/1aLlfiqYHyuNbr\n\
W2cwB9mxDToSRyV4MmbAYv8tjWmZvvesTL3swbsrt6jeww0e5h2LRSV1wa6mlTZq\n\
XLg4RV36pyub/sKxO5jL4jnXL/lo2OTBBxHHKLxAh0lC12TrCZ8R6nupeFtu5RZd\n\
TuzHBCqknQKBgQDbxUT+ygjp1raHN+WvEuZg/ktoz4B0aZ3auxm5t4ymgAmVwfig\n\
i0vtf9VbQFr3WmNVO9H6xifhag9Lz0pOxjYpKuSlwF2kVEBIEbFV3w1Q/fg+7OUn\n\
Iocr0SkqbmcQTwtFlYli+aZarkv0ox85TXjX29woszUZVJ11RGtczjbliQKBgQCx\n\
Ije2cShitz4LfPV9P9aw5TQG/Smu/VMjD3IJqJewfNs9oy8g8O3uGsHOJuN5wxRI\n\
lXjQ5Bv1kIKlvV3q+sTtdMC5RcLN4ZQDjmmPMlGeQH+MKnrKG6htuOtgug16JTki\n\
yLyJjgn/1Oo7tDFI9uyEdCuZNtIm6MaH4ERrNLClGQKBgQCw5Qxw7IoCy/KtMsP/\n\
CtOTYcG5mzawO0lF7MHyRiCeLp6+7JVgrHsYZbqxe20sb8V+TXsOk6x+g2JLQk/3\n\
0BzxmFB48rFcn56fOwzLNHwl9BtbSLnnKzYzU1urLuz6pt/UVVuCDw/rj9TfqN1L\n\
D0gQNmyHayjWoyvGpiGtQMHrGw==\n\
-----END PRIVATE KEY-----\n";

    fn write_pair(directory: &Path, name: &str, certificate: &str) -> (PathBuf, PathBuf) {
        let certificate_path = directory.join(format!("{name}-cert.pem"));
        let key_path = directory.join(format!("{name}-key.pem"));
        fs::write(&certificate_path, certificate).unwrap();
        fs::write(&key_path, TEST_PRIVATE_KEY).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        (certificate_path, key_path)
    }

    fn supplied_site(host: &str, paths: &(PathBuf, PathBuf)) -> SiteConfig {
        SiteConfig {
            acme: None,
            hosts: vec![host.to_owned()],
            root: None,
            tls_cert: Some(paths.0.clone()),
            tls_key: Some(paths.1.clone()),
            client_ca_file: None,
            require_client_certificate: false,
            routes: vec![],
            strikes: crate::config::StrikeRulesConfig::default(),
            preserve_upstream_headers: vec![],
            deny: Vec::new(),
        }
    }

    #[test]
    fn invalid_supplied_site_is_nonfatal_and_isolated_unless_strict() {
        let directory = tempfile::tempdir().unwrap();
        let bad = supplied_site(
            "bad.example.com",
            &write_pair(directory.path(), "bad", "invalid certificate"),
        );
        let good = supplied_site(
            "example.com",
            &write_pair(directory.path(), "good", TEST_CERTIFICATE),
        );
        let sites = [bad, good];

        let store = CertificateStore::load(&sites).unwrap();
        let certificates = store.certificates.read().unwrap();
        assert!(!certificates.contains_key("bad.example.com"));
        assert!(certificates.contains_key("example.com"));
        assert_eq!(certificates.len(), 1);
        drop(certificates);

        let error = CertificateStore::load_strict(&sites).unwrap_err();
        assert!(matches!(
            error,
            CertificateError::EmptyCertificateChain { .. }
        ));
    }

    #[test]
    fn derives_current_acme_paths_and_handles_invalid_bootstrap() {
        let directory = tempfile::tempdir().unwrap();
        let mut site = SiteConfig {
            acme: Some(crate::config::AcmeConfig {
                contact: String::new(),
                directory_url: String::new(),
                state_dir: directory.path().to_path_buf(),
                trusted_root: PathBuf::new(),
                renew_before_days: 30,
                challenge: crate::config::AcmeChallenge::Http01,
                dns: None,
            }),
            hosts: vec!["example.com".to_owned()],
            root: None,
            tls_cert: None,
            tls_key: None,
            client_ca_file: None,
            require_client_certificate: false,
            strikes: crate::config::StrikeRulesConfig::default(),
            routes: vec![],
            preserve_upstream_headers: vec![],
            deny: Vec::new(),
        };
        let certificate_path = directory.path().join("example.com/current/cert.pem");
        let key_path = directory.path().join("example.com/current/key.pem");
        assert_eq!(
            acme_certificate_paths(&site),
            Some((certificate_path.clone(), key_path.clone()))
        );

        let store = CertificateStore::load(std::slice::from_ref(&site)).unwrap();
        assert!(store.certificates.read().unwrap().is_empty());
        assert_eq!(store.sources.len(), 1);
        assert_eq!(store.sources[0].hosts, ["example.com"]);
        assert!(store.sources[0].supplied.is_none());
        let acme = store.sources[0].acme.as_ref().unwrap();
        assert_eq!(acme.certificate, certificate_path);
        assert_eq!(acme.key, key_path);

        fs::create_dir_all(certificate_path.parent().unwrap()).unwrap();
        fs::write(&certificate_path, "invalid ACME certificate").unwrap();
        fs::write(&key_path, "invalid ACME key").unwrap();
        assert!(validate_certificate_pair(&certificate_path, &key_path, &site.hosts).is_err());
        let store = CertificateStore::load(std::slice::from_ref(&site)).unwrap();
        assert!(store.certificates.read().unwrap().is_empty());

        site.tls_cert = Some(directory.path().join("supplied-cert.pem"));
        site.tls_key = Some(directory.path().join("supplied-key.pem"));
        let store = CertificateStore::load(std::slice::from_ref(&site)).unwrap();
        assert!(store.certificates.read().unwrap().is_empty());
        let error = CertificateStore::load_strict(&[site]).unwrap_err();
        assert!(
            matches!(error, CertificateError::ReadCertificate { ref source, .. } if source.kind() == io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn rejects_weak_pkcs1_and_pkcs8_rsa_keys() {
        fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
            let mut encoded = vec![tag, contents.len() as u8];
            encoded.extend_from_slice(contents);
            encoded
        }

        let pkcs1 = der(0x30, &[der(0x02, &[0]), der(0x02, &[0x80; 8])].concat());
        let pkcs8 = der(
            0x30,
            &[der(0x02, &[0]), der(0x30, &[]), der(0x04, &pkcs1)].concat(),
        );
        let path = Path::new("generated-test-key.pem");
        for encoded in [
            PrivateKeyDer::Pkcs1(pkcs1.into()),
            PrivateKeyDer::Pkcs8(pkcs8.into()),
        ] {
            let error = validate_private_key_strength(&encoded, path).unwrap_err();
            assert!(
                matches!(error, CertificateError::WeakRsaKey { bits, .. } if bits < 2048),
                "{error}"
            );
            assert!(error.to_string().contains("at least 2048 bits"));
        }
    }

    #[test]
    fn invalid_key_error_identifies_the_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("invalid-key.pem");
        fs::write(&path, "not a PEM private key").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let error = read_private_key(&path).unwrap_err();
        assert!(matches!(error, CertificateError::NoPrivateKey { .. }));
        assert!(error.to_string().contains(&path.display().to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_and_other_key_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key.pem");
        fs::write(&path, "test key").unwrap();
        let file = File::open(&path).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_key_permissions(&file, &path).is_ok());

        for mode in [0o601, 0o610, 0o640, 0o644, 0o666] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let error = check_key_permissions(&file, &path).unwrap_err();
            assert!(
                matches!(error, CertificateError::InsecureKeyPermissions { .. }),
                "mode {mode:o}: {error}"
            );
        }
    }

    #[test]
    fn logs_only_changed_acme_errors_until_success() {
        let state = CertificateErrorState::default();
        assert!(state.note("missing certificate".to_owned()));
        assert!(!state.note("missing certificate".to_owned()));
        assert!(state.note("expired certificate".to_owned()));
        assert!(!state.note("expired certificate".to_owned()));
        state.clear();
        assert!(state.note("expired certificate".to_owned()));
    }

    #[test]
    fn checks_certificate_validity_boundaries() {
        assert!(!certificate_valid_at(101, 200, 100));
        assert!(certificate_valid_at(101, 200, 101));
        assert!(certificate_valid_at(101, 200, 150));
        assert!(certificate_valid_at(101, 200, 200));
        assert!(!certificate_valid_at(101, 200, 201));
    }

    #[test]
    fn normalizes_ascii_case_and_exactly_one_trailing_dot() {
        assert_eq!(normalize_host("ExAmPlE.CoM."), "example.com");
        assert_eq!(normalize_host("EXAMPLE.COM"), "example.com");
        assert_eq!(normalize_host("example.com.."), "example.com.");
    }

    #[test]
    fn served_chain_drops_self_signed_roots_but_keeps_the_leaf() {
        let directory = tempfile::tempdir().unwrap();
        let chain = format!("{CHAIN_LEAF}{CHAIN_INTERMEDIATE}{CHAIN_ROOT}");
        let certificate_path = directory.path().join("chain.pem");
        let key_path = directory.path().join("chain.key");
        fs::write(&certificate_path, chain).unwrap();
        fs::write(&key_path, CHAIN_LEAF_KEY).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut reader = BufReader::new(File::open(&certificate_path).unwrap());
        let certificates = CertificateDer::pem_reader_iter(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            trim_roots_from_chain(certificates, &certificate_path).len(),
            2
        );

        let error = load_certified_key(
            &certificate_path,
            &key_path,
            &["chaintest.example.com".to_owned()],
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CertificateError::CertificateHostsMismatch { .. }
        ));

        // A self-signed leaf on its own is a legitimate single-cert
        // chain and must survive.
        let (solo_cert, solo_key) = write_pair(directory.path(), "solo", TEST_CERTIFICATE);
        let solo = load_certified_key(&solo_cert, &solo_key, &["example.com".to_owned()]).unwrap();
        assert_eq!(solo.cert.len(), 1);
    }

    #[test]
    fn supplied_certificates_must_cover_every_configured_host() {
        let directory = tempfile::tempdir().unwrap();
        let paths = write_pair(directory.path(), "site", TEST_CERTIFICATE);
        let site = supplied_site("other.example.org", &paths);
        let error = CertificateStore::load_strict(std::slice::from_ref(&site)).unwrap_err();
        assert!(matches!(
            error,
            CertificateError::CertificateHostsMismatch { ref hosts, .. }
                if hosts == &["other.example.org".to_owned()]
        ));
        let store = CertificateStore::load(std::slice::from_ref(&site)).unwrap();
        assert!(store.certificates.read().unwrap().is_empty());

        assert!(dns_name_matches("*.example.com", "www.example.com"));
        assert!(dns_name_matches("*.example.com", "www.example.com."));
        assert!(!dns_name_matches("*.example.com", "example.com"));
        assert!(!dns_name_matches("*.example.com", "deep.www.example.com"));
        assert!(dns_name_matches("api.example.com", "api.example.com"));
        assert!(!dns_name_matches("api.example.com", "other.example.com"));
        assert!(ip_name_matches(&[127, 0, 0, 1], "127.0.0.1"));
        assert!(ip_name_matches(&[0; 16], "::"));
        assert!(!ip_name_matches(&[127, 0, 0, 1], "127.0.0.2"));
        assert!(!ip_name_matches(&[127, 0, 0, 1], "example.com"));
    }

    #[test]
    fn client_ca_reload_recovers_when_original_bytes_are_restored() {
        let directory = tempfile::tempdir().unwrap();
        let ca_path = directory.path().join("ca.pem");
        let good_bytes = CHAIN_ROOT;
        std::fs::write(&ca_path, good_bytes).unwrap();
        let (cert_path, key_path) = write_pair(directory.path(), "site", TEST_CERTIFICATE);
        let mut site = supplied_site("example.com", &(cert_path, key_path));
        site.client_ca_file = Some(ca_path.clone());
        site.require_client_certificate = true;
        let store = CertificateStore::load(&[site]).unwrap();
        assert!(!store.client_sources[0].error_state.clear());

        // Corrupt the CA: the reload attempt fails and the error state
        // is set (the last good verifier keeps serving).
        std::fs::write(
            &ca_path,
            "-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        Arc::clone(&store).reload();
        assert!(
            store.client_sources[0].error_state.clear(),
            "the corrupt reload sets the error state"
        );
        // Re-set it (the clear above consumed it) so the recovery path
        // has something to clear.
        store.client_sources[0]
            .error_state
            .note("synthetic".to_string());

        // Restore the ORIGINAL bytes: the content stamp matches the
        // last good load, so the reload takes the unchanged path —
        // which must still clear the error state.
        std::fs::write(&ca_path, good_bytes).unwrap();
        Arc::clone(&store).reload();
        assert!(
            !store.client_sources[0].error_state.clear(),
            "restoring the good bytes recovers the error state even on the unchanged path"
        );
    }

    #[test]
    fn malformed_client_ca_block_fails_the_load() {
        let directory = tempfile::tempdir().unwrap();
        let ca_path = directory.path().join("ca.pem");
        std::fs::write(
            &ca_path,
            "-----BEGIN CERTIFICATE-----\nnot-pem\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let error = build_client_verifier(&ca_path).unwrap_err();
        assert!(matches!(error, CertificateError::ParseClientCa { .. }));
    }
}
