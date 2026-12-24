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

//! DNS-01 challenge providers.
//!
//! The ACME flow only knows the `DnsProvider` seam: present a TXT
//! record, hold the handle, delete it on every outcome. Cloudflare is
//! the first provider; tests drive the same seam against a local mock.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;

use crate::config::AcmeDnsConfig;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Presented records carry this comment, and the sweep deletes only
/// records carrying it — nothing a foreign client or an operator put
/// at the name is touched.
const RECORD_TAG: &str = "rook-acme";

/// The sweep deletes only tagged records OLDER than this, so a record
/// another run or node presented moments ago survives.
const SWEEP_MIN_AGE: Duration = Duration::from_secs(600);

/// A presented TXT record, held for deletion once the CA has checked.
pub struct PresentedTxt {
    pub(crate) zone_id: String,
    pub(crate) record_id: String,
}

impl fmt::Debug for PresentedTxt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentedTxt")
            .field("record_id", &self.record_id)
            .finish_non_exhaustive()
    }
}

/// A DNS provider able to prove domain control for ACME DNS-01.
///
/// Boxed futures keep the trait object-safe: the issuance flow holds
/// `Arc<dyn DnsProvider>` so tests can drive it with a mock.
pub trait DnsProvider: Send + Sync {
    fn present<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<PresentedTxt, anyhow::Error>> + Send + 'a>>;
    fn cleanup<'a>(
        &'a self,
        record: PresentedTxt,
    ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'a>>;
    /// Delete every TXT record at `name` — the safety net for deletes
    /// cut off at shutdown or refused earlier. Runs before presenting.
    fn sweep<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'a>>;
}

/// Cloudflare DNS-01 provider (v4 API, bearer token).
pub struct CloudflareDns {
    token: String,
    base_url: String,
    client: HyperClient<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<Bytes>,
    >,
}

impl fmt::Debug for CloudflareDns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the token.
        f.debug_struct("CloudflareDns")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct ApiEnvelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct ApiError {
    message: String,
}

#[derive(Deserialize)]
struct Zone {
    id: String,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    modified_on: Option<String>,
}

impl CloudflareDns {
    pub fn new(config: &AcmeDnsConfig) -> Result<Self, anyhow::Error> {
        let mut roots = RootCertStore::empty();
        match &config.ca_file {
            Some(path) => {
                let file = std::fs::File::open(path).with_context(|| {
                    format!("could not open DNS provider CA file {}", path.display())
                })?;
                let certificates = CertificateDer::pem_reader_iter(std::io::BufReader::new(file))
                    .collect::<Result<Vec<_>, _>>()
                    .with_context(|| {
                        format!("could not parse DNS provider CA file {}", path.display())
                    })?;
                for certificate in certificates {
                    roots.add(certificate).context("invalid CA certificate")?;
                }
                if roots.is_empty() {
                    bail!("no PEM certificates in {}", path.display());
                }
            }
            None => {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
        }
        let tls =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .context("could not configure TLS for the DNS provider")?
                .with_root_certificates(roots)
                .with_no_client_auth();
        // https_or_http: the config validator only lets plain HTTP
        // through for loopback mocks.
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        let client = HyperClient::builder(TokioExecutor::new()).build(connector);
        Ok(Self {
            token: config.api_token.clone(),
            base_url: config.base_url.trim_end_matches('/').to_owned(),
            client,
        })
    }

    async fn call<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        url: &str,
        body: Option<Bytes>,
    ) -> Result<T, anyhow::Error> {
        let mut builder = Request::builder()
            .method(method)
            .uri(url)
            .header(AUTHORIZATION, format!("Bearer {}", self.token));
        if body.is_some() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        let request = builder
            .body(Full::new(body.unwrap_or_default()))
            .context("could not build DNS provider request")?;
        let response = tokio::time::timeout(REQUEST_TIMEOUT, self.client.request(request))
            .await
            .context("DNS provider request timed out")?
            .context("DNS provider request failed")?;
        let status = response.status();
        // Cap the response: a hostile or broken API endpoint must not
        // fill memory with a "response body".
        const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
        let body = tokio::time::timeout(
            REQUEST_TIMEOUT,
            Limited::new(response.into_body(), MAX_RESPONSE_BYTES).collect(),
        )
        .await
        .context("DNS provider response timed out")?
        .map_err(|error| anyhow!("could not read DNS provider response: {error}"))?
        .to_bytes();
        let envelope: ApiEnvelope<T> = serde_json::from_slice(&body)
            .with_context(|| format!("could not parse DNS provider response ({status})"))?;
        if !envelope.success {
            let messages = envelope
                .errors
                .into_iter()
                .map(|error| error.message)
                .collect::<Vec<_>>()
                .join(", ");
            bail!("DNS provider API error ({status}): {messages}");
        }
        envelope
            .result
            .ok_or_else(|| anyhow!("DNS provider response had no result ({status})"))
    }

    /// Find the zone owning `name` by walking its labels from most to
    /// least specific — the API answers only for registered zones.
    async fn find_zone(&self, name: &str) -> Result<String, anyhow::Error> {
        let labels: Vec<&str> = name.split('.').collect();
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels[start..].join(".");
            let zones: Vec<Zone> = self
                .call(
                    Method::GET,
                    &format!("{}/zones?name={candidate}", self.base_url),
                    None,
                )
                .await?;
            if let Some(zone) = zones.into_iter().next() {
                return Ok(checked_id(zone.id, "zone")?);
            }
        }
        Err(anyhow!("no Cloudflare zone found for {name}"))
    }
}

/// API-returned ids go into request paths; anything but alphanumeric
/// (Cloudflare's own shape) is refused rather than interpolated.
fn checked_id(id: String, kind: &str) -> Result<String, anyhow::Error> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("DNS provider returned an unusable {kind} id");
    }
    Ok(id)
}

impl DnsProvider for CloudflareDns {
    fn present<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<PresentedTxt, anyhow::Error>> + Send + 'a>> {
        Box::pin(async move {
            // The challenge label itself is not part of the zone walk.
            let zone_id = self
                .find_zone(name.strip_prefix("_acme-challenge.").unwrap_or(name))
                .await?;
            let body = serde_json::json!({
                "type": "TXT",
                "name": name,
                "content": value,
                "ttl": 60,
                "comment": RECORD_TAG,
            });
            let record: Record = self
                .call(
                    Method::POST,
                    &format!("{}/zones/{zone_id}/dns_records", self.base_url),
                    Some(serde_json::to_vec(&body)?.into()),
                )
                .await?;
            Ok(PresentedTxt {
                zone_id,
                record_id: checked_id(record.id, "record")?,
            })
        })
    }

    fn cleanup<'a>(
        &'a self,
        record: PresentedTxt,
    ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'a>> {
        Box::pin(async move {
            let _: serde_json::Value = self
                .call(
                    Method::DELETE,
                    &format!(
                        "{}/zones/{}/dns_records/{}",
                        self.base_url, record.zone_id, record.record_id
                    ),
                    None,
                )
                .await?;
            Ok(())
        })
    }

    fn sweep<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send + 'a>> {
        Box::pin(async move {
            let zone_id = self
                .find_zone(name.strip_prefix("_acme-challenge.").unwrap_or(name))
                .await?;
            let records: Vec<Record> = self
                .call(
                    Method::GET,
                    &format!(
                        "{}/zones/{zone_id}/dns_records?type=TXT&name={name}",
                        self.base_url
                    ),
                    None,
                )
                .await?;
            let cutoff = time::OffsetDateTime::now_utc() - SWEEP_MIN_AGE;
            for record in records {
                // Only our own records, and only ones old enough that
                // no in-flight run can still be using them. Anything
                // unreadable is kept — deleting is the irreversible
                // direction.
                if record.comment.as_deref() != Some(RECORD_TAG) {
                    continue;
                }
                let stale = record
                    .modified_on
                    .as_deref()
                    .and_then(|stamp| {
                        time::OffsetDateTime::parse(
                            stamp,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .ok()
                    })
                    .is_some_and(|modified| modified < cutoff);
                if !stale {
                    continue;
                }
                let record_id = checked_id(record.id, "record")?;
                let _: serde_json::Value = self
                    .call(
                        Method::DELETE,
                        &format!("{}/zones/{zone_id}/dns_records/{record_id}", self.base_url),
                        None,
                    )
                    .await?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// A scripted mock of the Cloudflare v4 API: captures requests,
    /// answers from canned shapes, asserts the bearer token. Blocking
    /// std IO on its own thread; the async provider drives it over
    /// loopback HTTP (the config validator's mock allowance).
    struct MockApi {
        addr: std::net::SocketAddr,
        seen: Arc<Mutex<Vec<String>>>,
        _thread: std::thread::JoinHandle<()>,
    }

    impl MockApi {
        fn start() -> Self {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let seen2 = Arc::clone(&seen);
            let thread = std::thread::spawn(move || {
                while let Ok((mut stream, _)) = listener.accept() {
                    let seen = Arc::clone(&seen2);
                    std::thread::spawn(move || {
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut request_line = String::new();
                        if reader.read_line(&mut request_line).is_err() {
                            return;
                        }
                        let mut content_length = 0usize;
                        let mut auth = String::new();
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).is_err() {
                                return;
                            }
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                break;
                            }
                            let lower = trimmed.to_ascii_lowercase();
                            if let Some(value) = lower.strip_prefix("content-length:") {
                                content_length = value.trim().parse().unwrap();
                            }
                            if lower.starts_with("authorization:") {
                                auth = trimmed["authorization:".len()..].trim().to_owned();
                            }
                        }
                        assert_eq!(auth, "Bearer test-token", "bearer token must reach the API");
                        let mut body = vec![0; content_length];
                        reader.read_exact(&mut body).unwrap();
                        seen.lock().unwrap().push(format!(
                            "{} {}",
                            request_line.trim(),
                            String::from_utf8_lossy(&body)
                        ));
                        let mut parts = request_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let response = if method == "GET" && path.contains("/dns_records?") {
                            let now = time::OffsetDateTime::now_utc();
                            let fresh = now
                                .format(&time::format_description::well_known::Rfc3339)
                                .unwrap();
                            let old_stamp = (now - time::Duration::hours(1))
                                .format(&time::format_description::well_known::Rfc3339)
                                .unwrap();
                            format!(
                                r#"{{"success":true,"errors":[],"result":[{{"id":"stale1","comment":"rook-acme","modified_on":"{old_stamp}"}},{{"id":"fresh1","comment":"rook-acme","modified_on":"{fresh}"}},{{"id":"foreign1","modified_on":"{old_stamp}"}}]}}"#
                            )
                            .leak()
                        } else if method == "GET" && path.starts_with("/zones?name=") {
                            let name = path.trim_start_matches("/zones?name=");
                            if name == "example.com" {
                                r#"{"success":true,"errors":[],"result":[{"id":"zone1"}]}"#
                            } else {
                                r#"{"success":true,"errors":[],"result":[]}"#
                            }
                        } else if method == "POST" {
                            r#"{"success":true,"errors":[],"result":{"id":"rec1"}}"#
                        } else {
                            r#"{"success":true,"errors":[],"result":{}}"#
                        };
                        let out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            response.len(),
                            response
                        );
                        let _ = stream.write_all(out.as_bytes());
                    });
                }
            });
            Self {
                addr,
                seen,
                _thread: thread,
            }
        }
    }

    fn config(base_url: &str) -> AcmeDnsConfig {
        AcmeDnsConfig {
            api_token: "test-token".to_owned(),
            base_url: base_url.to_owned(),
            ca_file: None,
        }
    }

    #[tokio::test]
    async fn present_walks_labels_to_the_zone_and_creates_a_txt() {
        let mock = MockApi::start();
        let provider = CloudflareDns::new(&config(&format!("http://{}", mock.addr))).unwrap();
        let record = provider
            .present("_acme-challenge.www.example.com", "digest-value")
            .await
            .unwrap();
        assert_eq!(record.zone_id, "zone1");
        assert_eq!(record.record_id, "rec1");
        let seen = mock.seen.lock().unwrap().clone();
        // Label walk: www.example.com (miss), then example.com (hit).
        assert_eq!(seen[0], "GET /zones?name=www.example.com HTTP/1.1 ");
        assert_eq!(seen[1], "GET /zones?name=example.com HTTP/1.1 ");
        assert!(
            seen[2].starts_with("POST /zones/zone1/dns_records HTTP/1.1"),
            "{:?}",
            seen[2]
        );
        let body: serde_json::Value =
            serde_json::from_str(seen[2].split(" HTTP/1.1 ").nth(1).unwrap()).unwrap();
        assert_eq!(body["type"], "TXT");
        assert_eq!(body["name"], "_acme-challenge.www.example.com");
        assert_eq!(body["content"], "digest-value");
        assert_eq!(body["comment"], "rook-acme");
    }

    #[tokio::test]
    async fn cleanup_deletes_the_record_by_id() {
        let mock = MockApi::start();
        let provider = CloudflareDns::new(&config(&format!("http://{}", mock.addr))).unwrap();
        provider
            .cleanup(PresentedTxt {
                zone_id: "zone1".to_owned(),
                record_id: "rec1".to_owned(),
            })
            .await
            .unwrap();
        let seen = mock.seen.lock().unwrap().clone();
        assert_eq!(seen[0], "DELETE /zones/zone1/dns_records/rec1 HTTP/1.1 ");
    }

    #[tokio::test]
    async fn sweep_lists_and_deletes_every_stale_record() {
        let mock = MockApi::start();
        let provider = CloudflareDns::new(&config(&format!("http://{}", mock.addr))).unwrap();
        provider.sweep("_acme-challenge.example.com").await.unwrap();
        let seen = mock.seen.lock().unwrap().clone();
        assert_eq!(seen[0], "GET /zones?name=example.com HTTP/1.1 ");
        assert_eq!(
            seen[1],
            "GET /zones/zone1/dns_records?type=TXT&name=_acme-challenge.example.com HTTP/1.1 "
        );
        // Only the tagged, old record is deleted — a fresh one from an
        // in-flight run and a foreign record are left alone.
        assert_eq!(seen[2], "DELETE /zones/zone1/dns_records/stale1 HTTP/1.1 ");
        assert_eq!(
            seen.len(),
            3,
            "no fresh or foreign record may be deleted: {seen:?}"
        );
    }

    #[tokio::test]
    async fn no_zone_is_an_error() {
        let mock = MockApi::start();
        let provider = CloudflareDns::new(&config(&format!("http://{}", mock.addr))).unwrap();
        let error = provider
            .present("_acme-challenge.other.test", "value")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no Cloudflare zone"), "{error}");
    }
}
