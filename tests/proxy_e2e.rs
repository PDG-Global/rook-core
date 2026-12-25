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
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[cfg(unix)]
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rookd::{
    config::Config,
    proxy::{AppState, RequestScheme},
    server,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

const IO_TIMEOUT: Duration = Duration::from_secs(2);
const TLS13_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
const WEBSOCKET_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WEBSOCKET_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const CLIENT_BYTES: &[u8] = b"client-to-upstream";
const UPSTREAM_BYTES: &[u8] = b"upstream-to-client";

struct TaskGuard(JoinHandle<()>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct StalledBody {
    sent: bool,
}

impl hyper::body::Body for StalledBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if self.sent {
            return std::task::Poll::Pending;
        }
        self.sent = true;
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(
            b"abc",
        )))))
    }

    fn is_end_stream(&self) -> bool {
        false
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let mut hint = hyper::body::SizeHint::new();
        hint.set_exact(1_000_000);
        hint
    }
}

struct RookServer {
    addr: SocketAddr,
    _task: TaskGuard,
}

#[derive(Debug)]
struct RequestHead {
    request_line: String,
    headers: Vec<(String, String)>,
}

impl RequestHead {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    raw_head: String,
    leftover: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

async fn free_addr() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    listener.local_addr().unwrap()
}

fn rook_config(
    addr: SocketAddr,
    upstreams: &[SocketAddr],
    server_settings: &str,
    route_settings: &str,
) -> String {
    rook_config_site(addr, upstreams, server_settings, "", route_settings)
}

fn rook_config_site(
    addr: SocketAddr,
    upstreams: &[SocketAddr],
    server_settings: &str,
    site_settings: &str,
    route_settings: &str,
) -> String {
    let upstreams = upstreams
        .iter()
        .map(|addr| format!("\"http://{addr}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let header_read_timeout = if server_settings.contains("header_read_timeout") {
        ""
    } else {
        "header_read_timeout = 1\n"
    };
    let idle_timeout = if server_settings.contains("idle_timeout") {
        ""
    } else {
        "idle_timeout = 1\n"
    };
    let request_timeout = if server_settings.contains("request_timeout") {
        ""
    } else {
        "request_timeout = 2\n"
    };
    format!(
        r#"
[server]
listen = "{addr}"
{header_read_timeout}{request_timeout}upstream_connect_timeout = 1
{idle_timeout}websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1
{server_settings}

[[sites]]
hosts = ["example.com"]
{site_settings}

[[sites.routes]]
prefix = "/"
upstreams = [{upstreams}]
{route_settings}
"#
    )
}

async fn spawn_rook(
    upstreams: &[SocketAddr],
    server_settings: &str,
    route_settings: &str,
) -> RookServer {
    spawn_rook_site(upstreams, server_settings, "", route_settings).await
}

async fn spawn_rook_site(
    upstreams: &[SocketAddr],
    server_settings: &str,
    site_settings: &str,
    route_settings: &str,
) -> RookServer {
    for _ in 0..5 {
        let addr = free_addr().await;
        let input = rook_config_site(
            addr,
            upstreams,
            server_settings,
            site_settings,
            route_settings,
        );
        let config = Config::parse(&input).unwrap();
        let task = tokio::spawn(async move {
            server::run(
                config,
                std::path::PathBuf::from("rookd.toml"),
                String::new(),
            )
            .await
            .unwrap();
        });
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            if task.is_finished() {
                let _ = task.await;
                break;
            }
            if let Ok(Ok(stream)) =
                timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
            {
                drop(stream);
                sleep(Duration::from_millis(10)).await;
                if task.is_finished() {
                    let _ = task.await;
                    break;
                }
                return RookServer {
                    addr,
                    _task: TaskGuard(task),
                };
            }
            if Instant::now() >= deadline {
                task.abort();
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    }
    panic!("Rook could not bind a free loopback port after five attempts");
}

struct TestCertificate {
    _directory: tempfile::TempDir,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    certificate: CertificateDer<'static>,
}

impl TestCertificate {
    fn generate(host: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("certificate.pem");
        let key_path = directory.path().join("key.pem");
        let output = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "1", "-nodes", "-subj",
            ])
            .arg(format!("/CN={host}"))
            .arg("-addext")
            .arg(format!("subjectAltName=DNS:{host}"))
            .arg("-addext")
            .arg("basicConstraints=critical,CA:FALSE")
            .arg("-keyout")
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let certificate = CertificateDer::from_pem_file(&cert_path).unwrap();
        Self {
            _directory: directory,
            cert_path,
            key_path,
            certificate,
        }
    }

    fn generate_expired(host: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("certificate.pem");
        let key_path = directory.path().join("key.pem");
        let csr_path = directory.path().join("request.csr");
        let output = std::process::Command::new("openssl")
            .args([
                "req", "-new", "-newkey", "rsa:2048", "-sha256", "-nodes", "-subj",
            ])
            .arg(format!("/CN={host}"))
            .arg("-addext")
            .arg(format!("subjectAltName=DNS:{host}"))
            .arg("-keyout")
            .arg(&key_path)
            .arg("-out")
            .arg(&csr_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl CSR failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let new_certs = directory.path().join("newcerts");
        std::fs::create_dir(&new_certs).unwrap();
        let index = directory.path().join("index.txt");
        let serial = directory.path().join("serial");
        std::fs::write(&index, "").unwrap();
        std::fs::write(&serial, "01\n").unwrap();
        let ca_config = directory.path().join("ca.cnf");
        std::fs::write(
            &ca_config,
            format!(
                "[ ca ]\ndefault_ca = testca\n[ testca ]\ndatabase = {}\nnew_certs_dir = {}\nserial = {}\ndefault_md = sha256\ncopy_extensions = copy\npolicy = policy\n[ policy ]\ncommonName = supplied\n",
                index.display(),
                new_certs.display(),
                serial.display()
            ),
        )
        .unwrap();
        let output = std::process::Command::new("openssl")
            .args(["ca", "-selfsign", "-keyfile"])
            .arg(&key_path)
            .arg("-in")
            .arg(&csr_path)
            .arg("-out")
            .arg(&cert_path)
            .args([
                "-startdate",
                "20200101000000Z",
                "-enddate",
                "20210101000000Z",
                "-config",
            ])
            .arg(&ca_config)
            .arg("-batch")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl expired certificate failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let certificate = CertificateDer::from_pem_file(&cert_path).unwrap();
        Self {
            _directory: directory,
            cert_path,
            key_path,
            certificate,
        }
    }
}

fn tls_client_config(
    certificates: &[&TestCertificate],
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots.add(certificate.certificate.clone()).unwrap();
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

async fn connect_tls(
    addr: SocketAddr,
    host: &str,
    config: Arc<ClientConfig>,
) -> std::io::Result<TlsStream<TcpStream>> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let stream = TcpStream::connect(addr).await?;
    TlsConnector::from(config)
        .connect(server_name, stream)
        .await
}

async fn send_tls_http1(
    addr: SocketAddr,
    host: &str,
    config: Arc<ClientConfig>,
    request: &str,
) -> HttpResponse {
    let mut stream = timeout(IO_TIMEOUT, connect_tls(addr, host, config))
        .await
        .expect("TLS handshake timed out")
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    read_response(&mut stream).await
}

fn peer_certificate(stream: &TlsStream<TcpStream>) -> Vec<u8> {
    stream
        .get_ref()
        .1
        .peer_certificates()
        .unwrap()
        .first()
        .unwrap()
        .as_ref()
        .to_vec()
}

async fn read_h2_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut header = [0; 9];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    if length > 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP/2 frame exceeded test limit",
        ));
    }
    let stream_id = u32::from_be_bytes([header[5] & 0x7f, header[6], header[7], header[8]]);
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    Ok((header[3], header[4], stream_id, payload))
}

async fn write_h2_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let length = payload.len() as u32;
    let header = [
        ((length >> 16) & 0xff) as u8,
        ((length >> 8) & 0xff) as u8,
        (length & 0xff) as u8,
        frame_type,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ];
    stream.write_all(&header).await?;
    stream.write_all(payload).await
}

async fn drive_h2_until_close<S>(stream: &mut S) -> usize
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut pings = 0;
    loop {
        let frame = match timeout(Duration::from_secs(3), read_h2_frame(stream)).await {
            Ok(Ok(frame)) => frame,
            Ok(Err(_)) => break,
            Err(_) => panic!("HTTP/2 connection did not close at its idle deadline"),
        };
        match frame {
            (6, 0, 0, payload) => {
                pings += 1;
                if write_h2_frame(stream, 6, 1, 0, &payload).await.is_err() {
                    break;
                }
            }
            (4, 0, 0, _) if write_h2_frame(stream, 4, 1, 0, &[]).await.is_err() => {
                break;
            }
            _ => {}
        }
    }
    pings
}

struct HttpsRook {
    http_addr: SocketAddr,
    https_addr: SocketAddr,
    _task: TaskGuard,
}

async fn spawn_https_rook(
    upstream: SocketAddr,
    certificate: &TestCertificate,
    server_settings: &str,
) -> HttpsRook {
    spawn_https_rook_site(upstream, certificate, server_settings, "").await
}

async fn spawn_https_rook_site(
    upstream: SocketAddr,
    certificate: &TestCertificate,
    server_settings: &str,
    site_settings: &str,
) -> HttpsRook {
    spawn_https_rook_hosts(
        upstream,
        certificate,
        server_settings,
        site_settings,
        "example.com",
    )
    .await
}

/// spawn_https_rook_site with a caller-chosen hosts list (single
/// entry), for wildcard-site tests.
async fn spawn_https_rook_hosts(
    upstream: SocketAddr,
    certificate: &TestCertificate,
    server_settings: &str,
    site_settings: &str,
    hosts: &str,
) -> HttpsRook {
    let http_addr = free_addr().await;
    let https_addr = free_addr().await;
    let settings = format!("https_listen = \"{https_addr}\"\n{server_settings}");
    let input = rook_config_site(http_addr, &[upstream], &settings, "", "").replace(
        "hosts = [\"example.com\"]",
        &format!(
            "hosts = [\"{hosts}\"]\ntls_cert = \"{}\"\ntls_key = \"{}\"\n{site_settings}",
            certificate.cert_path.display(),
            certificate.key_path.display()
        ),
    );
    let config = Config::parse(&input).unwrap();
    let task = tokio::spawn(async move {
        server::run(
            config,
            std::path::PathBuf::from("rookd.toml"),
            String::new(),
        )
        .await
        .unwrap();
    });
    for addr in [http_addr, https_addr] {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            assert!(
                !task.is_finished(),
                "Rook exited before listening on {addr}"
            );
            if let Ok(Ok(stream)) =
                timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
            {
                drop(stream);
                break;
            }
            assert!(Instant::now() < deadline, "Rook did not listen on {addr}");
            sleep(Duration::from_millis(10)).await;
        }
    }
    HttpsRook {
        http_addr,
        https_addr,
        _task: TaskGuard(task),
    }
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> (Vec<u8>, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = position + 4;
            let leftover = bytes.split_off(end);
            return (bytes, leftover);
        }
        let read = timeout(IO_TIMEOUT, stream.read(&mut buffer))
            .await
            .expect("timed out reading HTTP headers")
            .unwrap();
        assert!(read > 0, "connection closed before HTTP headers completed");
        bytes.extend_from_slice(&buffer[..read]);
        assert!(bytes.len() <= 64 * 1024, "HTTP headers exceeded test limit");
    }
}

fn parse_headers(head: &str) -> Vec<(String, String)> {
    head.split("\r\n")
        .skip(1)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect()
}

async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> HttpResponse {
    let (head, mut leftover) = read_head(stream).await;
    let raw_head = String::from_utf8(head).unwrap();
    let status = raw_head
        .split("\r\n")
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = parse_headers(&raw_head);
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .map(|(_, value)| value.parse::<usize>().unwrap())
        .unwrap_or(0);
    let mut body = Vec::new();
    if leftover.len() >= content_length {
        body.extend_from_slice(&leftover[..content_length]);
        leftover.drain(..content_length);
    } else {
        let buffered = leftover.len();
        body.append(&mut leftover);
        body.resize(content_length, 0);
        timeout(IO_TIMEOUT, stream.read_exact(&mut body[buffered..]))
            .await
            .expect("timed out reading HTTP body")
            .unwrap();
    }
    HttpResponse {
        status,
        headers,
        body,
        raw_head,
        leftover,
    }
}

/// Reads a response with a `Transfer-Encoding: chunked` body and
/// returns the decoded payload. Mirrors `read_response` for the
/// framing the staging failure used.
async fn read_chunked_response<S: AsyncRead + Unpin>(stream: &mut S) -> HttpResponse {
    let (head, leftover) = read_head(stream).await;
    let raw_head = String::from_utf8(head).unwrap();
    let status = raw_head
        .split("\r\n")
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = parse_headers(&raw_head);
    let body = decode_chunked_body(stream, leftover).await;
    HttpResponse {
        status,
        headers,
        body,
        raw_head,
        leftover: Vec::new(),
    }
}

/// Decodes a chunked body from a stream and already-buffered bytes.
async fn decode_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut leftover: Vec<u8>,
) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        // One chunk-size line, then the chunk and its CRLF.
        while !leftover.windows(2).any(|w| w == b"\r\n") {
            let mut byte = [0u8; 1];
            let n = timeout(IO_TIMEOUT, stream.read(&mut byte))
                .await
                .expect("timed out reading chunk size")
                .unwrap();
            assert!(n > 0, "connection closed before the chunked body finished");
            leftover.push(byte[0]);
        }
        let line_end = leftover.windows(2).position(|w| w == b"\r\n").unwrap();
        let size_line = String::from_utf8(leftover[..line_end].to_vec()).unwrap();
        leftover.drain(..line_end + 2);
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap();
        if size == 0 {
            break;
        }
        while leftover.len() < size + 2 {
            let mut buf = [0u8; 4096];
            let n = timeout(IO_TIMEOUT, stream.read(&mut buf))
                .await
                .expect("timed out reading chunk data")
                .unwrap();
            assert!(n > 0, "connection closed before the chunked body finished");
            leftover.extend_from_slice(&buf[..n]);
        }
        body.extend_from_slice(&leftover[..size]);
        leftover.drain(..size + 2);
    }
    body
}

/// Reads the request body on the mock side, tolerating both
/// Content-Length and chunked framing (pumped uploads arrive
/// chunked: the pump strips Content-Length so the body may legally
/// end at an early upstream answer).
async fn read_request_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    raw_head: &str,
    leftover: Vec<u8>,
) -> Vec<u8> {
    let headers = parse_headers(raw_head);
    let chunked = headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.contains("chunked"));
    if chunked {
        return decode_chunked_body(stream, leftover).await;
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .map(|(_, value)| value.parse::<usize>().unwrap())
        .unwrap_or(0);
    let mut body = leftover;
    let buffered = body.len().min(content_length);
    body.truncate(buffered);
    if buffered < content_length {
        body.resize(content_length, 0);
        timeout(IO_TIMEOUT, stream.read_exact(&mut body[buffered..]))
            .await
            .expect("timed out reading request body")
            .unwrap();
    }
    body
}

async fn send_bytes(addr: SocketAddr, request: &[u8]) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    read_response(&mut stream).await
}

async fn send_request(addr: SocketAddr, request: &str) -> HttpResponse {
    send_bytes(addr, request.as_bytes()).await
}

fn parse_request(head: Vec<u8>) -> RequestHead {
    let head = String::from_utf8(head).unwrap();
    RequestHead {
        request_line: head.split("\r\n").next().unwrap().to_owned(),
        headers: parse_headers(&head),
    }
}

async fn spawn_capture_upstream(
    response: String,
) -> (SocketAddr, oneshot::Receiver<RequestHead>, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (request_tx, request_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (head, _) = read_head(&mut stream).await;
        request_tx.send(parse_request(head)).unwrap();
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    (addr, request_rx, TaskGuard(task))
}

async fn spawn_identity_upstream(identity: &'static str) -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_head(&mut stream).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Upstream: {identity}\r\nConnection: close\r\n\r\n{identity}",
                identity.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (addr, TaskGuard(task))
}

async fn spawn_recording_upstream() -> (SocketAddr, mpsc::UnboundedReceiver<RequestHead>, TaskGuard)
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (request_tx, request_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (head, _) = read_head(&mut stream).await;
            request_tx.send(parse_request(head)).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        }
    });
    (addr, request_rx, TaskGuard(task))
}

async fn spawn_websocket_hold_upstream() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    connections.spawn(async move {
                        let _ = read_head(&mut stream).await;
                        let response = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {WEBSOCKET_ACCEPT}\r\n\r\n"
                        );
                        stream.write_all(response.as_bytes()).await.unwrap();
                        let mut buffer = [0; 1024];
                        while let Ok(read) = stream.read(&mut buffer).await {
                            if read == 0 {
                                break;
                            }
                        }
                    });
                }
                completed = connections.join_next(), if !connections.is_empty() => {
                    completed.unwrap().unwrap();
                }
            }
        }
    });
    (addr, TaskGuard(task))
}

async fn open_websocket(addr: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(websocket_request("/held").as_bytes())
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(response.status, 101, "{}", response.raw_head);
    stream
}

async fn assert_connection_closed<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut byte = [0; 1];
    match timeout(IO_TIMEOUT, stream.read(&mut byte)).await {
        Ok(Ok(0)) => {}
        Ok(Ok(read)) => panic!("connection returned {read} bytes instead of closing"),
        Ok(Err(error))
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ) => {}
        Ok(Err(error)) => panic!("unexpected error while waiting for close: {error}"),
        Err(_) => panic!("connection remained open"),
    }
}

async fn spawn_stalled_response_upstream() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
            .await
            .unwrap();
        sleep(Duration::from_secs(5)).await;
    });
    (addr, TaskGuard(task))
}

async fn spawn_upload_upstream() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (head, leftover) = read_head(&mut stream).await;
        let body =
            read_request_body(&mut stream, &String::from_utf8(head).unwrap(), leftover).await;
        assert_eq!(body, b"abcdefghijkl");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    (addr, TaskGuard(task))
}

async fn spawn_never_responding_upstream() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (head, leftover) = read_head(&mut stream).await;
        let body =
            read_request_body(&mut stream, &String::from_utf8(head).unwrap(), leftover).await;
        assert_eq!(body, b"test");
        sleep(Duration::from_secs(5)).await;
    });
    (addr, TaskGuard(task))
}

async fn spawn_stalled_large_upload_upstream() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let (_head, leftover) = read_head(&mut first).await;
        // The client stalls mid-body, so collect whatever arrives
        // within a bound rather than reading to completion (the
        // framing may be Content-Length or chunked).
        let mut body = leftover;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let mut buf = [0u8; 1024];
            match timeout_at(deadline, first.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    body.extend_from_slice(&buf[..n]);
                    if body.windows(3).any(|w| w == b"abc") {
                        break;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
        assert!(
            body.windows(3).any(|w| w == b"abc"),
            "mock never received the partial body"
        );
        tokio::spawn(async move {
            sleep(Duration::from_secs(5)).await;
            drop(first);
        });

        let (mut second, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut second).await;
        second
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    (addr, TaskGuard(task))
}

async fn send_tls_http1_upload(addr: SocketAddr, config: Arc<ClientConfig>) -> HttpResponse {
    let mut stream = timeout(IO_TIMEOUT, connect_tls(addr, "example.com", config))
        .await
        .unwrap()
        .unwrap();
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12\r\n\r\n")
        .await
        .unwrap();
    for chunk in [b"abc".as_slice(), b"def", b"ghi", b"jkl"] {
        sleep(Duration::from_millis(400)).await;
        stream.write_all(chunk).await.unwrap();
    }
    read_response(&mut stream).await
}

#[cfg(unix)]
struct ChildRook {
    addr: SocketAddr,
    child: Child,
    logs: mpsc::UnboundedReceiver<String>,
    _config_dir: tempfile::TempDir,
}

#[cfg(unix)]
impl Drop for ChildRook {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
async fn spawn_rook_child(upstream: SocketAddr, low_fd_limit: bool) -> ChildRook {
    let addr = free_addr().await;
    let config_dir = tempfile::tempdir().unwrap();
    let config_path = config_dir.path().join("rookd.toml");
    // Under the low fd limit the default config's worst-case budget
    // (4096 + 1024 + listeners) far exceeds 90% of 24 and would refuse
    // to start — which is the budget check doing its job. This test
    // exists for the runtime EMFILE path, so its config passes the
    // check (12 + 4 + 1 = 17 <= 21) while the runtime table still
    // fills: baseline ~11 descriptors plus 12 client connections
    // exceeds 24 before the cap engages.
    let settings = if low_fd_limit {
        "max_connections = 12\nmax_connections_per_upstream = 4\nupstream_pool_idle = 2\n"
    } else {
        ""
    };
    std::fs::write(&config_path, rook_config(addr, &[upstream], settings, "")).unwrap();
    let binary = env!("CARGO_BIN_EXE_rookd");
    let mut command = if low_fd_limit {
        let descriptors = (3..=9)
            .map(|fd| format!("exec {fd}</dev/null\n"))
            .collect::<String>();
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(format!(
                "ulimit -n 24 || exit 1\n{descriptors}exec \"$0\" --config \"$1\""
            ))
            .arg(binary)
            .arg(&config_path);
        command
    } else {
        let mut command = Command::new(binary);
        command.arg("--config").arg(&config_path);
        command
    };
    command
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (log_tx, logs) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = log_tx.send(line);
        }
    });
    ChildRook {
        addr,
        child,
        logs,
        _config_dir: config_dir,
    }
}

#[cfg(unix)]
async fn wait_for_child_log(child: &mut ChildRook, expected: &str) {
    // Generous ceiling: on loaded/slow CI hosts a child under fd pressure
    // can take many seconds to emit the expected line. The wait returns as
    // soon as the line appears, so a healthy host pays nothing.
    timeout(Duration::from_secs(15), async {
        while let Some(line) = child.logs.recv().await {
            if line.contains(expected) {
                return;
            }
        }
        panic!("child log stream ended before {expected:?}");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for child log {expected:?}"));
}

#[cfg(unix)]
async fn wait_for_child_exit(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "child did not exit after signal");
        sleep(Duration::from_millis(10)).await;
    }
}

fn assert_error_response(response: &HttpResponse, status: u16, upstream: SocketAddr) {
    assert_eq!(response.status, status, "{}", response.raw_head);
    assert!(response.body.is_empty(), "error exposed a response body");
    assert!(response.header("x-upstream").is_none());
    let exposed = format!(
        "{}{}",
        response.raw_head,
        String::from_utf8_lossy(&response.body)
    );
    assert!(
        !exposed.contains(&upstream.to_string()),
        "error exposed upstream address: {exposed}"
    );
    assert!(
        !exposed.to_ascii_lowercase().contains("upstream"),
        "error exposed upstream details: {exposed}"
    );
}

fn websocket_request(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {WEBSOCKET_KEY}\r\n\r\n"
    )
}

enum WebSocketBehavior {
    Tunnel,
    Reject,
    InvalidAccept,
}

async fn spawn_websocket_upstream(
    behavior: WebSocketBehavior,
) -> (SocketAddr, oneshot::Receiver<RequestHead>, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (request_tx, request_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (head, _) = read_head(&mut stream).await;
        request_tx.send(parse_request(head)).unwrap();
        match behavior {
            WebSocketBehavior::Tunnel => {
                let response = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {WEBSOCKET_ACCEPT}\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                let mut received = vec![0; CLIENT_BYTES.len()];
                timeout(IO_TIMEOUT, stream.read_exact(&mut received))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(received, CLIENT_BYTES);
                stream.write_all(UPSTREAM_BYTES).await.unwrap();
            }
            WebSocketBehavior::Reject => {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nX-Upstream: rejected\r\nConnection: close\r\n\r\nnot-a-ws",
                    )
                    .await
                    .unwrap();
            }
            WebSocketBehavior::InvalidAccept => {
                stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: invalid\r\n\r\nRAW-TUNNEL-LEAK",
                    )
                    .await
                    .unwrap();
            }
        }
    });
    (addr, request_rx, TaskGuard(task))
}

#[tokio::test]
async fn forwards_normalized_path_original_query_host_and_direct_client_ip() {
    let (upstream, request_rx, _upstream_task) = spawn_capture_upstream(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned(),
    )
    .await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let response = send_request(
        rook.addr,
        "GET /%61dmin?next=%2f&letter=%61&&= HTTP/1.1\r\nHost: Example.COM\r\nX-Real-IP: 203.0.113.1:1234\r\nX-Forwarded-For: 198.51.100.2:5678\r\nX-Forwarded-Proto: https\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");

    let request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
    assert_eq!(
        request.request_line,
        "GET /admin?next=%2f&letter=%61&&= HTTP/1.1"
    );
    assert_eq!(request.header_values("host"), ["Example.COM"]);
    assert_eq!(request.header_values("x-real-ip"), ["127.0.0.1"]);
    assert_eq!(request.header_values("x-forwarded-for"), ["127.0.0.1"]);
    assert_eq!(request.header_values("x-forwarded-proto"), ["http"]);
}

#[tokio::test]
async fn strips_upstream_disclosure_headers_by_default() {
    let (upstream, _request_rx, _upstream_task) = spawn_capture_upstream(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nServer: SimpleHTTP/0.6 Python/3.12.15\r\nX-Powered-By: PHP/8.1\r\nX-Upstream: kept\r\nConnection: close\r\n\r\nok".to_owned(),
    )
    .await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let response = send_request(rook.addr, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
    assert_eq!(response.header("server"), None);
    assert_eq!(response.header("x-powered-by"), None);
    // An ordinary upstream header is not disclosure: it survives.
    assert_eq!(response.header("x-upstream"), Some("kept"));
}

#[tokio::test]
async fn preserve_upstream_headers_keeps_only_the_named_headers() {
    let (upstream, _request_rx, _upstream_task) = spawn_capture_upstream(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nServer: my-app/1.0\r\nX-Powered-By: PHP/8.1\r\nConnection: close\r\n\r\nok".to_owned(),
    )
    .await;
    let rook = spawn_rook_site(
        &[upstream],
        "",
        "preserve_upstream_headers = [\"server\"]",
        "",
    )
    .await;
    let response = send_request(rook.addr, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    assert_eq!(response.status, 200);
    assert_eq!(response.header("server"), Some("my-app/1.0"));
    // The opt-out names headers one by one: x-powered-by still strips.
    assert_eq!(response.header("x-powered-by"), None);
}

#[tokio::test]
async fn round_robins_across_two_upstream_identities() {
    let (first, _first_task) = spawn_identity_upstream("first").await;
    let (second, _second_task) = spawn_identity_upstream("second").await;
    let rook = spawn_rook(&[first, second], "", "").await;

    for expected in ["first", "second", "first", "second"] {
        let response = send_request(
            rook.addr,
            "GET /balance HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, expected.as_bytes());
        assert_eq!(response.header("x-upstream"), Some(expected));
    }
}

#[tokio::test]
async fn rejects_unknown_repeated_and_mismatched_hosts_without_upstream_details() {
    let (upstream, _upstream_task) = spawn_identity_upstream("hidden").await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let cases = [
        ("GET / HTTP/1.1\r\nHost: unknown.example\r\n\r\n", 404),
        (
            "GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n",
            400,
        ),
        (
            "GET http://other.example/admin HTTP/1.1\r\nHost: example.com\r\n\r\n",
            400,
        ),
    ];

    for (request, status) in cases {
        let response = send_request(rook.addr, request).await;
        assert_error_response(&response, status, upstream);
    }
}

#[tokio::test]
async fn rejects_empty_labels_and_star_hosts() {
    let (upstream, _upstream_task) = spawn_identity_upstream("hidden").await;
    let rook = spawn_rook(&[upstream], "", "").await;
    // Names that must never reach routing — with a wildcard site they
    // would resolve to the wildcard entry.
    for host in [".example.com", "example..com", "*"] {
        let response = send_request(
            rook.addr,
            &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
        .await;
        assert_error_response(&response, 400, upstream);
    }
    // The FQDN trailing dot is the one punctuation form that stays
    // legal — it names the same host.
    let response = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com.\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200, "{}", response.raw_head);
}

#[tokio::test]
async fn rejects_unsafe_paths_without_upstream_details() {
    let (upstream, _upstream_task) = spawn_identity_upstream("hidden").await;
    let rook = spawn_rook(&[upstream], "", "").await;

    for path in [
        "/%2fadmin",
        "/safe/../admin",
        "/safe/%2e%2e/admin",
        "/public/..;/admin",
        "/public/..%3B/admin",
        "/public/..%3b/admin",
        "/admin//x",
    ] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let response = send_request(rook.addr, &request).await;
        assert_error_response(&response, 400, upstream);
    }
}

#[tokio::test]
async fn raw_semicolon_path_parameter_still_routes() {
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;

    let response = send_request(
        rook.addr,
        "GET /public/foo;jsessionid=abc123 HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    let request = timeout(IO_TIMEOUT, request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        request.request_line,
        "GET /public/foo;jsessionid=abc123 HTTP/1.1"
    );
}

#[tokio::test]
async fn route_rate_limit_returns_429() {
    let (upstream, _upstream_task) = spawn_identity_upstream("limited").await;
    let rook = spawn_rook(
        &[upstream],
        "",
        "requests_per_second = 1\nrequest_burst = 1",
    )
    .await;
    let request = "GET /limited HTTP/1.1\r\nHost: example.com\r\n\r\n";

    let first = send_request(rook.addr, request).await;
    assert_eq!(first.status, 200);
    let second = send_request(rook.addr, request).await;
    assert_error_response(&second, 429, upstream);
}

#[tokio::test]
async fn content_length_above_configured_max_returns_413() {
    let (upstream, _request_rx, _upstream_task) =
        spawn_capture_upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()).await;
    let rook = spawn_rook(&[upstream], "max_request_body_bytes = 4", "").await;
    let response = send_request(
        rook.addr,
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n12345",
    )
    .await;
    assert_error_response(&response, 413, upstream);
}

#[tokio::test]
async fn chunked_body_above_configured_max_returns_413() {
    // The Content-Length variant above pins the declared-size check;
    // this pins the streamed path: the cap trips mid-upload inside the
    // Limited body, and the client still gets 413, never a 502.
    let (upstream, _request_rx, _upstream_task) =
        spawn_capture_upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()).await;
    let rook = spawn_rook(&[upstream], "max_request_body_bytes = 4", "").await;
    let response = send_request(
        rook.addr,
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n",
    )
    .await;
    assert_error_response(&response, 413, upstream);
}

#[tokio::test]
async fn unreachable_upstream_returns_503_without_upstream_details() {
    let upstream = free_addr().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let response = send_request(
        rook.addr,
        "GET /unavailable HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    // Connect refusal is overload-shaped: 503 + Retry-After (the
    // header is pinned in upstream_connect_refusal_is_503_with_retry_after).
    assert_error_response(&response, 503, upstream);
}

#[tokio::test]
async fn websocket_valid_upgrade_tunnels_raw_bytes_bidirectionally() {
    let (upstream, request_rx, _upstream_task) =
        spawn_websocket_upstream(WebSocketBehavior::Tunnel).await;
    let rook = spawn_rook(&[upstream], "", "websocket = true").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream
        .write_all(websocket_request("/socket?mode=raw").as_bytes())
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(response.status, 101, "{}", response.raw_head);
    assert_eq!(
        response.header("sec-websocket-accept"),
        Some(WEBSOCKET_ACCEPT)
    );
    assert!(response.leftover.is_empty());

    let request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
    assert_eq!(request.request_line, "GET /socket?mode=raw HTTP/1.1");
    assert_eq!(request.header_values("sec-websocket-key"), [WEBSOCKET_KEY]);

    stream.write_all(CLIENT_BYTES).await.unwrap();
    let mut received = vec![0; UPSTREAM_BYTES.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut received))
        .await
        .expect("timed out reading tunneled upstream bytes")
        .unwrap();
    assert_eq!(received, UPSTREAM_BYTES);
}

#[tokio::test]
async fn websocket_rejected_upgrade_is_returned_as_normal_http() {
    let (upstream, request_rx, _upstream_task) =
        spawn_websocket_upstream(WebSocketBehavior::Reject).await;
    let rook = spawn_rook(&[upstream], "", "websocket = true").await;
    let response = send_request(rook.addr, &websocket_request("/socket")).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.header("x-upstream"), Some("rejected"));
    assert_eq!(response.body, b"not-a-ws");

    let request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
    assert_eq!(request.header_values("sec-websocket-key"), [WEBSOCKET_KEY]);
}

#[tokio::test]
async fn websocket_invalid_accept_returns_502_and_never_tunnels() {
    let (upstream, _request_rx, _upstream_task) =
        spawn_websocket_upstream(WebSocketBehavior::InvalidAccept).await;
    let rook = spawn_rook(&[upstream], "", "websocket = true").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream
        .write_all(websocket_request("/socket").as_bytes())
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_error_response(&response, 502, upstream);
    assert!(response.leftover.is_empty());

    let mut extra = [0; 32];
    match timeout(Duration::from_millis(150), stream.read(&mut extra)).await {
        Ok(Ok(0)) | Err(_) => {}
        Ok(Ok(read)) => panic!("invalid upgrade tunneled raw bytes: {:?}", &extra[..read]),
        Ok(Err(error)) => panic!("unexpected socket error: {error}"),
    }
}

#[tokio::test]
async fn connection_headers_cannot_remove_host_and_forwarding_spoofs_are_stripped() {
    let (upstream, request_rx, _upstream_task) = spawn_capture_upstream(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned(),
    )
    .await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let response = send_request(
        rook.addr,
        "GET /headers HTTP/1.1\r\nHost: Example.COM\r\nConnection: host, x-remove-me\r\nConnection: keep-alive\r\nX-Remove-Me: remove\r\nX-Forwarded-Host: attacker.example\r\nForwarded: for=192.0.2.1;host=attacker.example\r\nTrue-Client-IP: 192.0.2.2\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);

    let request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
    assert_eq!(request.header_values("host"), ["Example.COM"]);
    assert!(request.header_values("x-remove-me").is_empty());
    for name in ["x-forwarded-host", "forwarded", "true-client-ip"] {
        assert!(
            request.header_values(name).is_empty(),
            "{name} reached the upstream"
        );
    }
    assert_eq!(request.header_values("x-real-ip"), ["127.0.0.1"]);

    let response = send_request(
        rook.addr,
        "GET /headers HTTP/1.1\r\nHost: example.com\r\nX_Underscore: rejected\r\n\r\n",
    )
    .await;
    assert_error_response(&response, 400, upstream);
}

#[tokio::test]
async fn h2c_upgrade_and_http2_prior_knowledge_are_refused_before_upstream() {
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;

    let upgrade = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
    )
    .await;
    assert_error_response(&upgrade, 400, upstream);

    let mut prior_knowledge = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    prior_knowledge.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream.write_all(&prior_knowledge).await.unwrap();
    let mut reply = [0; 256];
    match timeout(IO_TIMEOUT, stream.read(&mut reply))
        .await
        .expect("HTTP/2 prior knowledge was not refused")
    {
        Ok(0) => {}
        Ok(read) => {
            let response = String::from_utf8_lossy(&reply[..read]);
            let status = response
                .split_whitespace()
                .nth(1)
                .and_then(|status| status.parse::<u16>().ok());
            assert!(
                matches!(status, Some(400 | 505)),
                "unexpected HTTP/2 prior-knowledge response: {response:?}"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("unexpected prior-knowledge read error: {error}"),
    }
    assert!(
        request_rx.try_recv().is_err(),
        "an h2c request reached the upstream"
    );
}

#[tokio::test]
async fn open_websocket_counts_toward_max_connections_per_ip() {
    let (upstream, _upstream_task) = spawn_websocket_hold_upstream().await;
    let rook = spawn_rook(
        &[upstream],
        "max_connections_per_ip = 1",
        "websocket = true",
    )
    .await;
    sleep(Duration::from_millis(25)).await;
    let held = open_websocket(rook.addr).await;

    let mut second = TcpStream::connect(rook.addr).await.unwrap();
    second
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    assert_connection_closed(&mut second).await;
    drop(held);
}

#[tokio::test]
async fn open_websocket_counts_toward_max_connections_per_upstream() {
    let (upstream, _upstream_task) = spawn_websocket_hold_upstream().await;
    let rook = spawn_rook(
        &[upstream],
        "max_connections_per_upstream = 1",
        "websocket = true",
    )
    .await;
    let held = open_websocket(rook.addr).await;

    let response = send_request(rook.addr, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    assert_error_response(&response, 503, upstream);
    drop(held);
}

#[tokio::test]
async fn header_read_timeout_closes_silent_connection() {
    let upstream = free_addr().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    let started = Instant::now();
    assert_connection_closed(&mut stream).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(800),
        "silent connection closed too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1800),
        "header read timeout was not enforced: {elapsed:?}"
    );
}

#[tokio::test]
async fn header_deadline_is_shared_by_first_byte_and_header_read() {
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_rook(&[upstream], "header_read_timeout = 1", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    let started = Instant::now();
    sleep(Duration::from_millis(700)).await;
    stream.write_all(b"G").await.unwrap();
    sleep(Duration::from_millis(700)).await;
    let _ = stream
        .write_all(b"ET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await;
    assert_connection_closed(&mut stream).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(800),
        "connection closed before the overall deadline: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1800),
        "stages each received their own timeout: {elapsed:?}"
    );
    assert!(request_rx.try_recv().is_err());
}

#[tokio::test]
async fn header_deadline_is_shared_by_tls_and_header_read() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_https_rook(upstream, &certificate, "header_read_timeout = 1").await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let started = Instant::now();
    let stream = TcpStream::connect(rook.https_addr).await.unwrap();
    sleep(Duration::from_millis(700)).await;
    let server_name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
    let mut stream = TlsConnector::from(config)
        .connect(server_name, stream)
        .await
        .unwrap();
    sleep(Duration::from_millis(700)).await;
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await;
    assert_connection_closed(&mut stream).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(800),
        "connection closed before the overall deadline: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1800),
        "TLS and header stages each received their own timeout: {elapsed:?}"
    );
    assert!(request_rx.try_recv().is_err());
}

#[tokio::test]
async fn trusted_proxy_rejects_repeated_cf_and_combines_forwarded_for_safely() {
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_rook(
        &[upstream],
        "trusted_proxies = [\"127.0.0.0/8\"]\ncloudflare_ranges = [\"127.0.0.0/8\"]",
        "",
    )
    .await;

    let repeated_cf = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: 192.0.2.1\r\nCF-Connecting-IP: 192.0.2.2\r\n\r\n",
    )
    .await;
    assert_error_response(&repeated_cf, 400, upstream);
    assert!(request_rx.try_recv().is_err());

    let forwarded = send_request(
        rook.addr,
        "GET /forwarded HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: 198.51.100.1\r\nX-Forwarded-For: 203.0.113.2\r\n\r\n",
    )
    .await;
    assert_eq!(forwarded.status, 200);
    let request = timeout(IO_TIMEOUT, request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.header_values("x-real-ip"), ["203.0.113.2"]);
    assert_eq!(request.header_values("x-forwarded-for"), ["203.0.113.2"]);

    let mapped = send_request(
        rook.addr,
        "GET /mapped HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: ::ffff:192.0.2.10\r\n\r\n",
    )
    .await;
    assert_eq!(mapped.status, 200);
    let request = timeout(IO_TIMEOUT, request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.header_values("x-real-ip"), ["192.0.2.10"]);
    assert_eq!(request.header_values("x-forwarded-for"), ["192.0.2.10"]);
}

#[tokio::test]
async fn cloudflare_ranges_gate_cf_header_and_xff_still_walks() {
    // Case 1: CF header from a peer in cloudflare_ranges -> honoured.
    // (Peer is NOT in trusted_proxies: membership in the union suffices.)
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_rook(&[upstream], "cloudflare_ranges = [\"127.0.0.0/8\"]", "").await;
    let honoured = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: 192.0.2.1\r\n\r\n",
    )
    .await;
    assert_eq!(honoured.status, 200);
    let request = timeout(IO_TIMEOUT, request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.header_values("x-real-ip"), ["192.0.2.1"]);

    // Case 3 (same instance): no CF header, peer in CF ranges, XFF present
    // -> XFF walked, visitor IP returned; visitors don't collapse to the
    // edge address.
    let walked = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: 198.51.100.7\r\n\r\n",
    )
    .await;
    assert_eq!(walked.status, 200);
    let request = timeout(IO_TIMEOUT, request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.header_values("x-real-ip"), ["198.51.100.7"]);

    // Case 2: CF header from a trusted peer NOT in cloudflare_ranges ->
    // ignored without being parsed, peer IP used. Even a malformed value
    // must not turn the peer's legitimate traffic into 400s.
    let (upstream2, mut request_rx2, _upstream_task2) = spawn_recording_upstream().await;
    let rook2 = spawn_rook(&[upstream2], "trusted_proxies = [\"127.0.0.0/8\"]", "").await;
    let ignored = send_request(
        rook2.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: not-an-ip\r\n\r\n",
    )
    .await;
    assert_eq!(ignored.status, 200);
    let request = timeout(IO_TIMEOUT, request_rx2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.header_values("x-real-ip"), ["127.0.0.1"]);
}

#[tokio::test]
async fn response_body_idle_timeout_stops_stalled_upstream_response() {
    let (upstream, _upstream_task) = spawn_stalled_response_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    let started = Instant::now();
    stream
        .write_all(b"GET /stall HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let (head, mut body) = read_head(&mut stream).await;
    assert!(String::from_utf8(head).unwrap().starts_with("HTTP/1.1 200"));
    let mut buffer = [0; 32];
    loop {
        match timeout(Duration::from_secs(3), stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(read)) => body.extend_from_slice(&buffer[..read]),
            Err(_) => panic!("stalled response body did not time out"),
        }
    }
    let elapsed = started.elapsed();
    assert_eq!(body, b"abc");
    assert!(
        elapsed >= Duration::from_millis(800),
        "response body timed out too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(2200),
        "response body idle timeout was not enforced: {elapsed:?}"
    );
}

#[tokio::test]
async fn request_body_idle_timeout_aborts_stalled_upstream_request() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_inner = accepts.clone();
    let upstream_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            accepts_inner.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = read_head(&mut stream).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let _upstream_task = TaskGuard(upstream_task);
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    let started = Instant::now();
    stream
        .write_all(b"POST /stall HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nabc")
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_error_response(&response, 504, upstream);
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(800),
        "request body timed out too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(2200),
        "request body idle timeout was not enforced: {elapsed:?}"
    );
    // A small body is buffered before it goes upstream; a stalled one
    // never reaches the upstream at all, so no upstream slot is held.
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "the stalled buffered upload reached the upstream"
    );
    // The slot was never taken: a follow-up request succeeds.
    let after = send_bytes(
        rook.addr,
        b"GET /after HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(after.status, 200);
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_drains_and_exits_child_rookd() {
    let upstream = free_addr().await;
    let mut child = spawn_rook_child(upstream, false).await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;

    let status = Command::new("kill")
        .arg("-TERM")
        .arg(child.child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success(), "could not signal child rookd");
    let status = wait_for_child_exit(&mut child.child).await;
    assert!(status.success(), "rookd exited unsuccessfully: {status}");
    assert!(
        TcpStream::connect(child.addr).await.is_err(),
        "rookd still accepted connections after SIGTERM"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn child_recovers_from_accept_errors_under_low_fd_limit() {
    let (upstream, _upstream_task) = spawn_identity_upstream("recovered").await;
    let mut child = spawn_rook_child(upstream, true).await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;

    let mut held = Vec::new();
    for _ in 0..24 {
        if let Ok(Ok(mut stream)) =
            timeout(Duration::from_millis(200), TcpStream::connect(child.addr)).await
        {
            stream.write_all(b"G").await.unwrap();
            held.push(stream);
        }
    }
    assert!(
        held.len() >= 8,
        "could not create enough pending connections"
    );
    wait_for_child_log(&mut child, "HTTP accept failed; retrying").await;
    drop(held);

    // Poll until the child serves again: recovery means the accept loop
    // resumes once fds free up, which on a loaded host can take far longer
    // than the nominal sub-second path. The deadline is a ceiling for the
    // broken case only — the loop breaks on the first success.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let attempt = timeout(Duration::from_millis(250), async {
            let mut stream = TcpStream::connect(child.addr).await?;
            stream
                .write_all(b"GET /recovered HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await?;
            let mut response = [0; 256];
            let read = stream.read(&mut response).await?;
            Ok::<_, std::io::Error>(response[..read].to_vec())
        })
        .await;
        if let Ok(Ok(response)) = attempt
            && response.starts_with(b"HTTP/1.1 200")
        {
            assert!(response.windows(9).any(|window| window == b"recovered"));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "child did not serve a request after accept errors"
        );
        sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn silent_header_waiters_do_not_delay_a_normal_request() {
    let (upstream, _upstream_task) = spawn_identity_upstream("prompt").await;
    let rook = spawn_rook(&[upstream], "header_read_timeout = 2", "").await;
    let mut silent = Vec::new();
    for _ in 0..8 {
        silent.push(TcpStream::connect(rook.addr).await.unwrap());
    }
    sleep(Duration::from_millis(50)).await;

    let started = Instant::now();
    let response = timeout(
        Duration::from_millis(500),
        send_request(
            rook.addr,
            "GET /prompt HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ),
    )
    .await
    .expect("silent connections delayed a normal request");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"prompt");
    assert!(started.elapsed() < Duration::from_millis(500));
    drop(silent);
}

#[tokio::test]
async fn write_backpressure_disconnects_client_that_stops_reading() {
    const RESPONSE_LEN: usize = 16 * 1024 * 1024;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        stream
            .write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {RESPONSE_LEN}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let chunk = [b'x'; 16 * 1024];
        for _ in 0..RESPONSE_LEN / chunk.len() {
            stream.write_all(&chunk).await.unwrap();
        }
    });
    let _upstream_task = TaskGuard(upstream_task);
    let rook = spawn_rook(&[upstream], "idle_timeout = 2", "").await;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    let mut stream = socket.connect(rook.addr).await.unwrap();
    stream
        .write_all(b"GET /large HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let (head, leftover) = read_head(&mut stream).await;
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("content-length: {RESPONSE_LEN}")),
        "{head}"
    );

    let started = Instant::now();
    sleep(Duration::from_millis(2300)).await;
    let mut received = leftover.len();
    let mut buffer = [0; 64 * 1024];
    loop {
        match timeout(Duration::from_secs(1), stream.read(&mut buffer)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                received += read;
                assert!(
                    received < 4 * 1024 * 1024,
                    "response resumed instead of timing out after backpressure"
                );
            }
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
            Ok(Err(error)) => panic!("unexpected backpressure read error: {error}"),
            Err(_) => panic!("backpressured response was not disconnected"),
        }
    }
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn additional_client_and_forwarding_spoofs_are_stripped() {
    let (upstream, request_rx, _upstream_task) = spawn_capture_upstream(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned(),
    )
    .await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let response = send_request(
        rook.addr,
        "GET /headers HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-Port: 443\r\nX-Client-IP: 192.0.2.1\r\nX-Cluster-Client-IP: 192.0.2.2\r\nX-Host: attacker.example\r\nFront-End-Https: on\r\nX-Forwarded-Arbitrary: attacker\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);

    let request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
    for name in [
        "x-forwarded-port",
        "x-client-ip",
        "x-cluster-client-ip",
        "x-host",
        "front-end-https",
        "x-forwarded-arbitrary",
    ] {
        assert!(
            request.header_values(name).is_empty(),
            "{name} reached the upstream"
        );
    }
    assert_eq!(request.header_values("x-forwarded-for"), ["127.0.0.1"]);
    assert_eq!(request.header_values("x-forwarded-proto"), ["http"]);
}

#[tokio::test]
async fn streaming_response_holds_upstream_permit_until_body_completes() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let (release_tx, release_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut first).await;
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhe")
            .await
            .unwrap();
        release_rx.await.unwrap();
        first.write_all(b"llo").await.unwrap();
        drop(first);

        let (mut second, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut second).await;
        second
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let _upstream_task = TaskGuard(upstream_task);
    let rook = spawn_rook(&[upstream], "max_connections_per_upstream = 1", "").await;
    let mut first = TcpStream::connect(rook.addr).await.unwrap();
    first
        .write_all(b"GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let (head, leftover) = read_head(&mut first).await;
    assert!(String::from_utf8(head).unwrap().starts_with("HTTP/1.1 200"));

    let limited = send_request(
        rook.addr,
        "GET /limited HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_error_response(&limited, 503, upstream);

    release_tx.send(()).unwrap();
    let buffered = leftover.len();
    let mut body = leftover;
    body.resize(5, 0);
    timeout(IO_TIMEOUT, first.read_exact(&mut body[buffered..]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body, b"hello");

    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let response = send_request(
            rook.addr,
            "GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;
        if response.status == 200 {
            assert_eq!(response.body, b"ok");
            break;
        }
        assert_error_response(&response, 503, upstream);
        assert!(
            Instant::now() < deadline,
            "upstream permit was not released"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn https_http1_sets_forwarded_proto_and_hsts_only_on_tls() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_https_rook(upstream, &certificate, "").await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);

    let response = send_tls_http1(
        rook.https_addr,
        "example.com",
        config,
        "GET /secure HTTP/1.1\r\nHost: Example.COM\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    let hsts = response
        .headers
        .iter()
        .filter(|(name, _)| name == "strict-transport-security")
        .collect::<Vec<_>>();
    assert_eq!(hsts.len(), 1);
    assert_eq!(hsts[0].1, "max-age=31536000");
    let request = timeout(IO_TIMEOUT, request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.header_values("host"), ["Example.COM"]);
    assert_eq!(request.header_values("x-forwarded-proto"), ["https"]);

    let plain = send_request(
        rook.http_addr,
        "GET /plain HTTP/1.1\r\nHost: Example.COM\r\n\r\n",
    )
    .await;
    assert_eq!(plain.status, 308);
    assert_eq!(
        plain.header("location"),
        Some(format!("https://example.com:{}/plain", rook.https_addr.port()).as_str())
    );
    assert!(plain.header("strict-transport-security").is_none());
    assert!(
        request_rx.try_recv().is_err(),
        "plain HTTP redirect reached the upstream"
    );
}

#[tokio::test]
async fn sni_host_mismatch_is_421_and_unknown_sni_has_no_certificate() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_identity_upstream("unused").await;
    let rook = spawn_https_rook(upstream, &certificate, "").await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);

    let mismatch = send_tls_http1(
        rook.https_addr,
        "example.com",
        Arc::clone(&config),
        "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n",
    )
    .await;
    assert_eq!(mismatch.status, 421);
    assert!(mismatch.body.is_empty());

    let unknown = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "unknown.example", config),
    )
    .await
    .expect("unknown-SNI handshake timed out");
    assert!(
        unknown.is_err(),
        "unknown SNI received a default certificate"
    );
}

#[tokio::test]
async fn tls13_is_default_and_tls12_requires_explicit_opt_in() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_identity_upstream("tls").await;
    let rook = spawn_https_rook(upstream, &certificate, "").await;
    let tls13 = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let mut stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", tls13),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_response(&mut stream).await.status, 200);

    let tls12 = tls_client_config(&[&certificate], TLS12_VERSIONS, &[b"http/1.1"]);
    let refused = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", Arc::clone(&tls12)),
    )
    .await
    .expect("TLS 1.2 handshake timed out");
    assert!(refused.is_err(), "TLS 1.2 succeeded without opt-in");
    drop(rook);

    let rook = spawn_https_rook(upstream, &certificate, "allow_tls12 = true").await;
    let mut stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", tls12),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_response(&mut stream).await.status, 200);
}

#[tokio::test]
async fn https_http2_preserves_authority_and_does_not_duplicate_upstream_hsts() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, request_rx, _upstream_task) = spawn_capture_upstream(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nStrict-Transport-Security: max-age=123\r\nConnection: close\r\n\r\nok"
            .to_owned(),
    )
    .await;
    let rook = spawn_https_rook(upstream, &certificate, "").await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"h2"]);
    let stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut sender, connection) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let connection_task = tokio::spawn(async move {
        connection.await.unwrap();
    });
    let _connection_task = TaskGuard(connection_task);

    let request = hyper::Request::builder()
        .method("GET")
        .uri("https://Example.COM/h2")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.version(), http::Version::HTTP_2);
    let hsts = response
        .headers()
        .get_all("strict-transport-security")
        .iter()
        .collect::<Vec<_>>();
    assert_eq!(hsts.len(), 1);
    assert_eq!(hsts[0], "max-age=123");
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        Bytes::from_static(b"ok")
    );
    let request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
    assert_eq!(request.header_values("host"), ["Example.COM"]);
    assert_eq!(request.header_values("x-forwarded-proto"), ["https"]);
}

#[tokio::test]
async fn certificate_hot_reload_switches_and_failed_reload_keeps_valid_certificate() {
    let first = TestCertificate::generate("example.com");
    let second = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_identity_upstream("unused").await;
    let rook = spawn_https_rook(upstream, &first, "").await;
    let config = tls_client_config(&[&first, &second], TLS13_VERSIONS, &[b"http/1.1"]);
    let stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", Arc::clone(&config)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(peer_certificate(&stream), first.certificate.as_ref());
    drop(stream);

    let new_cert = first._directory.path().join("new-certificate.pem");
    let new_key = first._directory.path().join("new-key.pem");
    std::fs::copy(&second.cert_path, &new_cert).unwrap();
    std::fs::copy(&second.key_path, &new_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::rename(&new_cert, &first.cert_path).unwrap();
    std::fs::rename(&new_key, &first.key_path).unwrap();

    let deadline = Instant::now() + Duration::from_secs(7);
    loop {
        if let Ok(Ok(stream)) = timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", Arc::clone(&config)),
        )
        .await
            && peer_certificate(&stream) == second.certificate.as_ref()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "certificate did not switch after the reload interval"
        );
        sleep(Duration::from_millis(50)).await;
    }

    std::fs::write(&first.cert_path, "not a PEM certificate").unwrap();
    sleep(Duration::from_millis(2200)).await;
    let stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(peer_certificate(&stream), second.certificate.as_ref());
}

#[tokio::test]
async fn acme_http01_challenge_is_served_before_plain_http_redirect() {
    let certificate = TestCertificate::generate("example.com");
    let http_addr = free_addr().await;
    let https_addr = free_addr().await;
    let upstream = free_addr().await;
    let settings = format!("https_listen = \"{https_addr}\"");
    let input = rook_config(http_addr, &[upstream], &settings, "").replace(
        "hosts = [\"example.com\"]",
        &format!(
            "hosts = [\"example.com\"]\ntls_cert = \"{}\"\ntls_key = \"{}\"",
            certificate.cert_path.display(),
            certificate.key_path.display()
        ),
    );
    let state = AppState::new(
        Config::parse(&input).unwrap(),
        None,
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
    )
    .unwrap();
    assert!(state.acme_challenges.insert(
        "Example.COM",
        "test-token",
        "test-key-authorization".to_owned()
    ));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let service = hyper::service::service_fn(move |mut request| {
            request.extensions_mut().insert(RequestScheme::Http);
            Arc::clone(&service_state).handle(peer, request)
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    });
    let _task = TaskGuard(task);

    let response = send_request(
        addr,
        "GET /.well-known/acme-challenge/test-token HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"test-key-authorization");
    assert!(response.header("location").is_none());
    assert!(response.header("strict-transport-security").is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn check_rejects_bad_supplied_certificates_without_side_effects() {
    use std::os::unix::fs::PermissionsExt;

    let missing = TestCertificate::generate("example.com");
    std::fs::remove_file(&missing.cert_path).unwrap();
    let insecure = TestCertificate::generate("example.com");
    std::fs::set_permissions(&insecure.key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let acme_root = TestCertificate::generate("acme-root.example");
    let directory = tempfile::tempdir().unwrap();
    let blocklist = directory.path().join("blocklist.txt");
    std::fs::write(&blocklist, "").unwrap();
    let acme_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let acme_addr = acme_listener.local_addr().unwrap();
    let http_addr = free_addr().await;
    let https_addr = free_addr().await;

    for (index, (certificate, expected_error)) in [
        (missing, "could not open TLS certificate chain"),
        (insecure, "insecure permissions"),
    ]
    .into_iter()
    .enumerate()
    {
        let config_path = directory.path().join(format!("invalid-{index}.toml"));
        let settings = format!(
            "https_listen = \"{https_addr}\"\nblocklist_file = \"{}\"",
            blocklist.display()
        );
        let acme = format!(
            "[sites.acme]\ncontact = \"mailto:admin@example.com\"\ndirectory_url = \"https://{acme_addr}/directory\"\nstate_dir = \"{}/acme-{index}\"\ntrusted_root = \"{}\"\n[[sites.routes]]",
            directory.path().display(),
            acme_root.cert_path.display()
        );
        let input = rook_config(http_addr, &[http_addr], &settings, "")
            .replace(
                "hosts = [\"example.com\"]",
                &format!(
                    "hosts = [\"example.com\"]\ntls_cert = \"{}\"\ntls_key = \"{}\"",
                    certificate.cert_path.display(),
                    certificate.key_path.display()
                ),
            )
            .replace("[[sites.routes]]", &acme);
        std::fs::write(&config_path, input).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_rookd"))
            .arg("--config")
            .arg(&config_path)
            .arg("--check")
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "--check accepted invalid certificate material"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected_error),
            "expected {expected_error:?}, got {stderr}"
        );
        assert!(
            TcpStream::connect(http_addr).await.is_err(),
            "--check opened the HTTP listener"
        );
        assert!(
            TcpStream::connect(https_addr).await.is_err(),
            "--check opened the HTTPS listener"
        );
    }
    assert!(
        timeout(Duration::from_millis(100), acme_listener.accept())
            .await
            .is_err(),
        "--check contacted the ACME directory"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn check_accepts_shipped_example_configuration() {
    let output = Command::new(env!("CARGO_BIN_EXE_rookd"))
        .arg("--config")
        .arg("rookd.example.toml")
        .arg("--check")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "--check rejected rookd.example.toml: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Configuration is valid:"));
}

#[tokio::test]
async fn h2_zero_window_client_cannot_hold_upstream_slot_after_idle_timeout() {
    let certificate = TestCertificate::generate("example.com");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let (request_tx, request_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut first).await;
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16777216\r\n\r\n")
            .await
            .unwrap();
        request_tx.send(()).unwrap();
        let chunk = [b'x'; 16 * 1024];
        for _ in 0..1024 {
            if first.write_all(&chunk).await.is_err() {
                break;
            }
        }
        drop(first);

        let (mut second, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut second).await;
        second
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let _upstream_task = TaskGuard(upstream_task);
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 1\nmax_connections_per_upstream = 1",
    )
    .await;
    let h2_config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"h2"]);
    let http1_config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let mut stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", h2_config),
    )
    .await
    .unwrap()
    .unwrap();
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    write_h2_frame(&mut stream, 4, 0, 0, &[0, 4, 0, 0, 0, 0])
        .await
        .unwrap();
    let headers = [
        0x82, 0x87, 0x84, 0x01, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o',
        b'm',
    ];
    write_h2_frame(&mut stream, 1, 5, 1, &headers)
        .await
        .unwrap();
    let started = Instant::now();
    let h2_task = tokio::spawn(async move {
        let mut stream = stream;
        drive_h2_until_close(&mut stream).await
    });
    timeout(IO_TIMEOUT, request_rx)
        .await
        .expect("HTTP/2 request did not reach the upstream")
        .unwrap();

    let limited = send_tls_http1(
        rook.https_addr,
        "example.com",
        Arc::clone(&http1_config),
        "GET /limited HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(limited.status, 503);
    let pings = timeout(Duration::from_secs(3), h2_task)
        .await
        .unwrap()
        .unwrap();
    assert!(pings > 0, "server did not exercise HTTP/2 keepalive");
    assert!(started.elapsed() >= Duration::from_millis(700));
    assert!(started.elapsed() < Duration::from_millis(2500));

    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let response = send_tls_http1(
            rook.https_addr,
            "example.com",
            Arc::clone(&http1_config),
            "GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;
        if response.status == 200 {
            assert_eq!(response.body, b"ok");
            break;
        }
        assert_eq!(response.status, 503);
        assert!(Instant::now() < deadline, "upstream slot stayed exhausted");
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn idle_h2_connection_closes_even_when_client_answers_pings() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_identity_upstream("unused").await;
    let rook = spawn_https_rook(upstream, &certificate, "idle_timeout = 1").await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"h2"]);
    let mut stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    write_h2_frame(&mut stream, 4, 0, 0, &[]).await.unwrap();
    let started = Instant::now();
    let pings = drive_h2_until_close(&mut stream).await;
    assert!(pings > 0, "server did not exercise HTTP/2 keepalive");
    assert!(started.elapsed() >= Duration::from_millis(700));
    assert!(started.elapsed() < Duration::from_millis(2500));
}

#[tokio::test]
async fn silent_post_handshake_clients_close_for_both_alpns() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_identity_upstream("unused").await;
    let rook = spawn_https_rook(upstream, &certificate, "idle_timeout = 1").await;

    for alpn in [b"http/1.1".as_slice(), b"h2".as_slice()] {
        let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[alpn]);
        let mut stream = timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", config),
        )
        .await
        .unwrap()
        .unwrap();
        let started = Instant::now();
        assert_connection_closed(&mut stream).await;
        assert!(started.elapsed() >= Duration::from_millis(700));
        assert!(started.elapsed() < Duration::from_millis(1800));
    }
}

#[tokio::test]
async fn per_client_upstream_cap_preserves_capacity_for_other_clients() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let (release_tx, release_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut first).await;
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe")
            .await
            .unwrap();

        let (mut second, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut second).await;
        second
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        release_rx.await.unwrap();
        first.write_all(b"llo").await.unwrap();
    });
    let _upstream_task = TaskGuard(upstream_task);
    let rook = spawn_rook(
        &[upstream],
        "max_connections_per_upstream = 2\nmax_upstream_per_ip = 1\ntrusted_proxies = [\"127.0.0.0/8\"]\ncloudflare_ranges = [\"127.0.0.0/8\"]",
        "",
    )
    .await;
    let mut first = TcpStream::connect(rook.addr).await.unwrap();
    first
        .write_all(
            b"GET /stream HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: 192.0.2.1\r\n\r\n",
        )
        .await
        .unwrap();
    let (head, leftover) = read_head(&mut first).await;
    assert!(String::from_utf8(head).unwrap().starts_with("HTTP/1.1 200"));

    let same_client = send_request(
        rook.addr,
        "GET /same HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: 192.0.2.1\r\n\r\n",
    )
    .await;
    assert_error_response(&same_client, 503, upstream);
    let other_client = send_request(
        rook.addr,
        "GET /other HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: 192.0.2.2\r\n\r\n",
    )
    .await;
    assert_eq!(other_client.status, 200);
    assert_eq!(other_client.body, b"ok");

    release_tx.send(()).unwrap();
    let buffered = leftover.len();
    let mut body = leftover;
    body.resize(5, 0);
    first.read_exact(&mut body[buffered..]).await.unwrap();
    assert_eq!(body, b"hello");
}

#[tokio::test]
async fn h2_split_cookies_are_joined_for_http1_upstream() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, request_rx, _upstream_task) = spawn_capture_upstream(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned(),
    )
    .await;
    let rook = spawn_https_rook(upstream, &certificate, "").await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"h2"]);
    let stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let connection_task = tokio::spawn(async move {
        connection.await.unwrap();
    });
    let _connection_task = TaskGuard(connection_task);
    let request = hyper::Request::builder()
        .method("GET")
        .uri("https://example.com/cookies")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(Empty::<Bytes>::new())
        .unwrap();

    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        Bytes::from_static(b"ok")
    );
    let request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
    assert_eq!(request.header_values("cookie"), ["a=1; b=2"]);
}

#[tokio::test]
async fn progressing_tls_http1_upload_exceeds_idle_timeout() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_upload_upstream().await;
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 1\nrequest_timeout = 3",
    )
    .await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let response = send_tls_http1_upload(rook.https_addr, config).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
}

#[tokio::test]
async fn progressing_tls_http2_upload_exceeds_idle_timeout() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_upload_upstream().await;
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 1\nrequest_timeout = 3",
    )
    .await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"h2"]);
    let mut stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    write_h2_frame(&mut stream, 4, 0, 0, &[]).await.unwrap();
    let headers = [
        0x83, 0x87, 0x84, 0x01, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o',
        b'm', 0x0f, 0x0d, 0x02, b'1', b'2',
    ];
    write_h2_frame(&mut stream, 1, 4, 1, &headers)
        .await
        .unwrap();

    for (index, chunk) in [b"abc".as_slice(), b"def", b"ghi", b"jkl"]
        .into_iter()
        .enumerate()
    {
        sleep(Duration::from_millis(400)).await;
        let flags = if index == 3 { 1 } else { 0 };
        write_h2_frame(&mut stream, 0, flags, 1, chunk)
            .await
            .unwrap();
        if index == 3 {
            continue;
        }
        loop {
            match timeout(Duration::from_millis(5), read_h2_frame(&mut stream)).await {
                Ok(Ok((6, 0, 0, payload))) => {
                    write_h2_frame(&mut stream, 6, 1, 0, &payload)
                        .await
                        .unwrap();
                }
                Ok(Ok((4, 0, 0, _))) => {
                    write_h2_frame(&mut stream, 4, 1, 0, &[]).await.unwrap();
                }
                Ok(Ok(_)) => {}
                Ok(Err(error)) => panic!("HTTP/2 upload disconnected: {error}"),
                Err(_) => break,
            }
        }
    }

    let mut body = Vec::new();
    let mut saw_headers = false;
    loop {
        let frame = timeout(IO_TIMEOUT, read_h2_frame(&mut stream))
            .await
            .expect("HTTP/2 upload response timed out")
            .unwrap();
        match frame {
            (1, _, 1, payload) => {
                saw_headers = true;
                assert!(payload.contains(&0x88), "response was not HTTP 200");
            }
            (0, flags, 1, payload) => {
                body.extend_from_slice(&payload);
                if flags & 1 != 0 {
                    break;
                }
            }
            (6, 0, 0, payload) => {
                write_h2_frame(&mut stream, 6, 1, 0, &payload)
                    .await
                    .unwrap();
            }
            (4, 0, 0, _) => {
                write_h2_frame(&mut stream, 4, 1, 0, &[]).await.unwrap();
            }
            _ => {}
        }
    }
    assert!(saw_headers);
    assert_eq!(body, b"ok");
}

#[tokio::test]
async fn upstream_headers_may_exceed_idle_timeout_within_request_timeout() {
    let certificate = TestCertificate::generate("example.com");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        sleep(Duration::from_millis(1200)).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let _upstream_task = TaskGuard(upstream_task);
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 1\nrequest_timeout = 2",
    )
    .await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let response = send_tls_http1(
        rook.https_addr,
        "example.com",
        config,
        "GET /delayed HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
}

#[tokio::test]
async fn progressing_upload_may_exceed_response_header_deadline() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_upload_upstream().await;
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 1\nrequest_timeout = 1",
    )
    .await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let response = send_tls_http1_upload(rook.https_addr, config).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
}

#[cfg(unix)]
#[tokio::test]
async fn check_validates_acme_state_directory_without_modifying_paths() {
    use std::os::unix::fs::PermissionsExt;

    let certificate = TestCertificate::generate("example.com");
    let acme_root = TestCertificate::generate("acme-root.example");
    let directory = tempfile::tempdir().unwrap();
    let http_addr = free_addr().await;
    let https_addr = free_addr().await;
    let write_config = |name: &str, state_dir: &std::path::Path| {
        let config_path = directory.path().join(name);
        let settings = format!("https_listen = \"{https_addr}\"");
        let acme = format!(
            "[sites.acme]\ncontact = \"mailto:admin@example.com\"\ndirectory_url = \"https://127.0.0.1:9/directory\"\nstate_dir = \"{}\"\ntrusted_root = \"{}\"\n[[sites.routes]]",
            state_dir.display(),
            acme_root.cert_path.display()
        );
        let input = rook_config(http_addr, &[http_addr], &settings, "")
            .replace(
                "hosts = [\"example.com\"]",
                &format!(
                    "hosts = [\"example.com\"]\ntls_cert = \"{}\"\ntls_key = \"{}\"",
                    certificate.cert_path.display(),
                    certificate.key_path.display()
                ),
            )
            .replace("[[sites.routes]]", &acme);
        std::fs::write(&config_path, input).unwrap();
        config_path
    };

    let shared = directory.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    let config = write_config("shared.toml", &shared);
    let output = Command::new(env!("CARGO_BIN_EXE_rookd"))
        .arg("--config")
        .arg(config)
        .arg("--check")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("insecure permissions"));
    assert_eq!(
        std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
        0o755
    );

    let missing = directory.path().join("missing/nested-state");
    let config = write_config("missing.toml", &missing);
    let output = Command::new(env!("CARGO_BIN_EXE_rookd"))
        .arg("--config")
        .arg(config)
        .arg("--check")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "--check rejected a missing ACME state directory: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!missing.exists());
    assert!(!missing.parent().unwrap().exists());
}

#[tokio::test]
async fn complete_http1_post_times_out_waiting_for_response_headers() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_never_responding_upstream().await;
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 3\nrequest_timeout = 1",
    )
    .await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let mut stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    let started = Instant::now();
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\ntest")
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_error_response(&response, 504, upstream);
    assert!(started.elapsed() >= Duration::from_millis(700));
}

#[tokio::test]
async fn complete_http2_post_times_out_waiting_for_response_headers() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_never_responding_upstream().await;
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 3\nrequest_timeout = 1",
    )
    .await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"h2"]);
    let stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let _connection_task = TaskGuard(connection_task);
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://example.com/upload")
        .body(Full::new(Bytes::from_static(b"test")))
        .unwrap();
    let started = Instant::now();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 504);
    assert!(started.elapsed() >= Duration::from_millis(700));
}

#[tokio::test]
async fn stalled_http1_upload_times_out_and_releases_upstream_slot() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_stalled_large_upload_upstream().await;
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 1\nrequest_timeout = 5\nmax_connections_per_upstream = 1",
    )
    .await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let mut stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", Arc::clone(&config)),
    )
    .await
    .unwrap()
    .unwrap();
    let started = Instant::now();
    stream
        .write_all(
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1000000\r\n\r\nabc",
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_error_response(&response, 504, upstream);
    assert!(started.elapsed() >= Duration::from_millis(700));

    let response = send_tls_http1(
        rook.https_addr,
        "example.com",
        config,
        "GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
}

#[tokio::test]
async fn stalled_http2_upload_times_out_and_releases_upstream_slot() {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_stalled_large_upload_upstream().await;
    let rook = spawn_https_rook(
        upstream,
        &certificate,
        "idle_timeout = 1\nrequest_timeout = 5\nmax_connections_per_upstream = 1",
    )
    .await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"h2"]);
    let stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake::<_, _, StalledBody>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let _connection_task = TaskGuard(connection_task);
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://example.com/upload")
        .body(StalledBody { sent: false })
        .unwrap();
    let started = Instant::now();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 504);
    assert!(started.elapsed() >= Duration::from_millis(700));

    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let response = send_tls_http1(
        rook.https_addr,
        "example.com",
        config,
        "GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
}

#[cfg(unix)]
#[tokio::test]
async fn expired_supplied_certificates_are_nonfatal_at_startup_but_strict_for_check() {
    let expired = TestCertificate::generate_expired("expired.example");
    let recovery = TestCertificate::generate_expired("recovery.example");
    let good = TestCertificate::generate("good.example");
    let (upstream, _upstream_task) = spawn_identity_upstream("good").await;
    let directory = tempfile::tempdir().unwrap();
    let http_addr = free_addr().await;
    let https_addr = free_addr().await;
    let input = format!(
        r#"
[server]
listen = "{http_addr}"
https_listen = "{https_addr}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[[sites]]
hosts = ["expired.example"]
tls_cert = "{}"
tls_key = "{}"
[[sites.routes]]
prefix = "/"
upstreams = ["http://{upstream}"]

[[sites]]
hosts = ["recovery.example"]
tls_cert = "{}"
tls_key = "{}"
[sites.acme]
contact = "mailto:admin@example.com"
directory_url = "https://127.0.0.1:9/directory"
state_dir = "{}"
trusted_root = "{}"
[[sites.routes]]
prefix = "/"
upstreams = ["http://{upstream}"]

[[sites]]
hosts = ["good.example"]
tls_cert = "{}"
tls_key = "{}"
[[sites.routes]]
prefix = "/"
upstreams = ["http://{upstream}"]
"#,
        expired.cert_path.display(),
        expired.key_path.display(),
        recovery.cert_path.display(),
        recovery.key_path.display(),
        directory.path().join("acme-state").display(),
        good.cert_path.display(),
        good.cert_path.display(),
        good.key_path.display()
    );
    let config_path = directory.path().join("rookd.toml");
    std::fs::write(&config_path, &input).unwrap();
    let config = Config::parse(&input).unwrap();
    let task = tokio::spawn(async move {
        server::run(
            config,
            std::path::PathBuf::from("rookd.toml"),
            String::new(),
        )
        .await
        .unwrap();
    });
    let _task = TaskGuard(task);
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        if let Ok(Ok(stream)) =
            timeout(Duration::from_millis(50), TcpStream::connect(https_addr)).await
        {
            drop(stream);
            break;
        }
        assert!(Instant::now() < deadline, "HTTPS startup failed");
        sleep(Duration::from_millis(10)).await;
    }

    for host in ["expired.example", "recovery.example"] {
        let config = tls_client_config(&[&good], TLS13_VERSIONS, &[b"http/1.1"]);
        let result = timeout(IO_TIMEOUT, connect_tls(https_addr, host, config))
            .await
            .expect("expired-site handshake timed out");
        assert!(result.is_err(), "{host} unexpectedly completed a handshake");
    }
    let output = Command::new(env!("CARGO_BIN_EXE_rookd"))
        .arg("--config")
        .arg(config_path)
        .arg("--check")
        .output()
        .unwrap();
    assert!(!output.status.success(), "--check accepted an expired cert");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not currently valid"));

    let config = tls_client_config(&[&good], TLS13_VERSIONS, &[b"http/1.1"]);
    let response = send_tls_http1(
        https_addr,
        "good.example",
        config,
        "GET / HTTP/1.1\r\nHost: good.example\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"good");
}

#[tokio::test]
async fn rejects_ambiguous_second_request_on_keepalive_connection() {
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream
        .write_all(b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let first = read_response(&mut stream).await;
    assert_eq!(first.status, 200, "{}", first.raw_head);
    let forwarded = timeout(IO_TIMEOUT, request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(forwarded.request_line, "GET /first HTTP/1.1");

    stream
        .write_all(b"POST /second HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        .await
        .unwrap();
    let second = timeout(Duration::from_millis(500), read_response(&mut stream))
        .await
        .expect("ambiguous second request hung");
    assert_error_response(&second, 400, upstream);
    assert_connection_closed(&mut stream).await;
    assert!(
        request_rx.try_recv().is_err(),
        "ambiguous second request reached the upstream"
    );
}

#[tokio::test]
async fn ambiguous_raw_requests_never_reach_upstream() {
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let cases = [
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc".to_vec(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc".to_vec(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc".to_vec(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n".to_vec(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n".to_vec(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n".to_vec(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n".to_vec(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chu\r\n\tcked\r\n\r\n0\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\nHost: example.com\n\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Bad\x01Name: value\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Bad-Value: good\x01bad\r\n\r\n".to_vec(),
        b"GET http://other.example/admin HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n".to_vec(),
    ];

    let mut failures = Vec::new();
    for (index, request) in cases.into_iter().enumerate() {
        let response = timeout(Duration::from_millis(500), send_bytes(rook.addr, &request))
            .await
            .unwrap_or_else(|_| panic!("ambiguous request {index} hung"));
        if response.status != 400 {
            failures.push(format!("request {index} returned {}", response.status));
        }
        if let Ok(request) = request_rx.try_recv() {
            failures.push(format!(
                "request {index} reached upstream as {:?}",
                request.request_line
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[tokio::test]
async fn deterministic_malformed_path_fuzz_never_hangs_or_reaches_upstream() {
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let patterns = [
        "%2f", "%2F", "%5c", "%5C", "//", "/./", "/../", "%2e", "%2e%2e", "%00", "%0a", "%", "%0",
        "%GG", "\\",
    ];
    let mut state = 0x4d595df4d0f33173u64;
    for index in 0..300 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let pattern = patterns[state as usize % patterns.len()];
        let path = format!("/fuzz-{index}/{pattern}/tail");
        let request = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let response = timeout(
            Duration::from_millis(500),
            send_request(rook.addr, &request),
        )
        .await
        .unwrap_or_else(|_| panic!("malformed path {path:?} hung"));
        assert!(
            matches!(response.status, 400 | 404),
            "malformed path {path:?} returned {}",
            response.status
        );
        assert_error_response(&response, response.status, upstream);
        assert!(
            request_rx.try_recv().is_err(),
            "malformed path {path:?} reached the upstream"
        );
    }
}

#[test]
fn deterministic_malformed_config_fuzz_never_panics() {
    for index in 0..300 {
        let input = match index % 6 {
            0 => format!("[server\nlisten = {index}"),
            1 => format!(
                "[[sites]]\nhosts = [\"bad_host_{index}\"]\n[[sites.routes]]\nprefix = \"/\"\nupstreams = [\"http://127.0.0.1:9000\"]\n"
            ),
            2 => format!(
                "[[sites]]\nhosts = [\"example.com\"]\n[[sites.routes]]\nprefix = \"bad/{index}\"\nupstreams = [\"http://127.0.0.1:9000\"]\n"
            ),
            3 => format!(
                "[[sites]]\nhosts = [\"example.com\"]\n[[sites.routes]]\nprefix = \"/\"\nupstreams = [\"ftp://127.0.0.1:{index}\"]\n"
            ),
            4 => "[server]\nmax_connections = 0\n[[sites]]\nhosts = [\"example.com\"]\n[[sites.routes]]\nprefix = \"/\"\nupstreams = [\"http://127.0.0.1:9000\"]\n".to_string(),
            _ => format!(
                "[[sites]]\nhosts = [\"example.com\"]\n[[sites.routes]]\nprefix = \"/%GG{index}\"\nupstreams = [\"http://127.0.0.1:9000\"]\n"
            ),
        };
        assert!(
            Config::parse(&input).is_err(),
            "malformed config {index} was accepted: {input}"
        );
    }
}

#[tokio::test]
async fn unknown_host_strikes_ban_and_log_only_does_not() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    // Enforcing server-wide strikes: threshold 2, short ban.
    let rook = spawn_rook(
        &[upstream],
        "[server.strikes]\nenabled = true\nlog_only = false\nthreshold = 2\nwindow_secs = 60\nban_secs = 60\n",
        "",
    )
    .await;
    for _ in 0..2 {
        let r = send_request(
            rook.addr,
            "GET / HTTP/1.1\r\nHost: unknown.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 404);
    }
    // Third request from the banned client is refused before any work.
    let r = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn unknown_host_strikes_log_only_never_bans() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let rook = spawn_rook(
        &[upstream],
        "[server.strikes]\nenabled = true\nthreshold = 2\nwindow_secs = 60\nban_secs = 60\n",
        "",
    )
    .await;
    for _ in 0..5 {
        let r = send_request(
            rook.addr,
            "GET / HTTP/1.1\r\nHost: unknown.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 404);
    }
    // Past the threshold in log-only mode: the site still answers.
    let r = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 200);
}

#[tokio::test]
async fn trap_paths_strike_the_site_tracker() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let rook = spawn_rook(
        &[upstream],
        "",
        "\n[sites.strikes]\nenabled = true\nlog_only = false\nthreshold = 1\nwindow_secs = 60\nban_secs = 60\ntrap_paths = [\"/wp-admin\"]\n",
    )
    .await;
    // One touch of the trap path: 404 and a strike; threshold 1 bans.
    let r = send_request(
        rook.addr,
        "GET /wp-admin HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 404);
    // The next request to the site is refused.
    let r = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn strikes_key_on_the_verified_visitor_not_the_proxy() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    // The "Cloudflare range" here is loopback, so the test's direct peer
    // is trusted; visitors arrive via CF-Connecting-IP.
    let rook = spawn_rook(
        &[upstream],
        "cloudflare_ranges = [\"127.0.0.0/8\"]\n[server.strikes]\nenabled = true\nlog_only = false\nthreshold = 2\nwindow_secs = 60\nban_secs = 60\n",
        "",
    )
    .await;
    // Visitor 1.2.3.4 trips the unknown-host threshold.
    for _ in 0..2 {
        let r = send_request(
            rook.addr,
            "GET / HTTP/1.1\r\nHost: unknown.example\r\nCF-Connecting-IP: 1.2.3.4\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 404);
    }
    // Visitor 1.2.3.4 is now banned even on the real site.
    let r = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: 1.2.3.4\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 403);
    // Visitor 5.6.7.8 is unaffected — and the proxy itself was never
    // struck, or every visitor would be banned now.
    let r = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nCF-Connecting-IP: 5.6.7.8\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 200);
}

/// An upstream that keeps its side of the connection open, so the
/// pool has something to reuse: serves request after request on one
/// connection until the peer goes away.
async fn spawn_keepalive_upstream() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                loop {
                    let mut peek = [0u8; 1];
                    match stream.peek(&mut peek).await {
                        Ok(0) | Err(_) => return, // peer closed
                        Ok(_) => {}
                    }
                    let _ = read_head(&mut stream).await;
                    let body = b"ok";
                    let response =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                    if stream.write_all(body).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, TaskGuard(task))
}

/// A keep-alive upstream that also exposes its live connection count,
/// so tests can observe sockets closing without sending any request.
async fn spawn_counting_keepalive_upstream() -> (SocketAddr, Arc<AtomicUsize>, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let live = Arc::new(AtomicUsize::new(0));
    let live_task = Arc::clone(&live);
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let live_conn = Arc::clone(&live_task);
            tokio::spawn(async move {
                live_conn.fetch_add(1, Ordering::SeqCst);
                let _guard = LiveGuard(live_conn);
                loop {
                    let mut peek = [0u8; 1];
                    match stream.peek(&mut peek).await {
                        Ok(0) | Err(_) => return, // peer closed
                        Ok(_) => {}
                    }
                    let _ = read_head(&mut stream).await;
                    let body = b"ok";
                    let response =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                    if stream.write_all(body).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, live, TaskGuard(task))
}

struct LiveGuard(Arc<AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn pooled_connections_drain_without_traffic() {
    // Thomas's no-traffic drain test (2026-11-14): after load stops,
    // with NO further requests, the idle reaper must close pooled
    // upstream connections within the timeout. Harry's timing note:
    // the reaper ticks every max(timeout, 90ms), so an entry expiring
    // just after a tick waits for the next — wait past 2x. Red-proved:
    // without `.pool_timer(..)` the count never falls.
    let (upstream, live, _upstream_task) = spawn_counting_keepalive_upstream().await;
    let rook = spawn_rook(&[upstream], "upstream_pool_idle_timeout = 1\n", "").await;

    let r = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        live.load(Ordering::SeqCst),
        1,
        "request did not pool a connection"
    );

    // No traffic at all: only the background reaper can close it.
    sleep(Duration::from_secs(3)).await;
    assert_eq!(
        live.load(Ordering::SeqCst),
        0,
        "pooled connection still open 3s after a 1s idle timeout with no traffic"
    );
}

/// Upstream whose FIRST connection reads the request head and then drops
/// it unanswered — the "pooled connection was already dead" failure. Later
/// connections serve a normal 200. Counts requests so the test can prove
/// how many times the upstream actually saw the request.
async fn spawn_die_once_upstream() -> (SocketAddr, Arc<AtomicUsize>, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_task = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        let first = std::sync::atomic::AtomicBool::new(true);
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let die = first.swap(false, Ordering::SeqCst);
            let count = Arc::clone(&requests_task);
            tokio::spawn(async move {
                let _ = read_head(&mut stream).await;
                count.fetch_add(1, Ordering::SeqCst);
                if die {
                    // Drop the connection without answering: FIN after the
                    // head reads as an incomplete message to the client —
                    // the class a dead pooled connection produces.
                    return;
                }
                let body = b"ok";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });
    (addr, requests, TaskGuard(task))
}

#[tokio::test]
async fn get_is_retried_once_when_pooled_connection_dies() {
    // The race a real upstream produces at every keepalive timeout: the
    // pooled socket is dead, the request was safe to replay (GET, no
    // body), so the client must not see the failure. The upstream sees
    // the request twice — replaying a GET is safe.
    let (upstream, requests, _task) = spawn_die_once_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let response = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response.status, 200,
        "GET must survive the dead pooled connection"
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        2,
        "GET reaches the upstream on both attempts"
    );
}

#[tokio::test]
async fn post_is_never_retried_and_reaches_upstream_exactly_once() {
    // Same dead connection, but a replayed write is worse than a 502
    // (Thomas): the POST fails once, the client sees 502, and the
    // upstream saw the request exactly once.
    let (upstream, requests, _task) = spawn_die_once_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let response = send_request(
        rook.addr,
        "POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
    )
    .await;
    assert_eq!(response.status, 502, "POST must not be retried");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "POST reaches the upstream exactly once"
    );
}

/// Upstream that accepts, reads the head, and never answers.
async fn spawn_stall_upstream() -> (SocketAddr, Arc<AtomicUsize>, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_task = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let count = Arc::clone(&requests_task);
            tokio::spawn(async move {
                let _ = read_head(&mut stream).await;
                count.fetch_add(1, Ordering::SeqCst);
                // Never answer; hold the socket so the client waits.
                let mut buf = [0u8; 1];
                let _ = stream.read(&mut buf).await;
            });
        }
    });
    (addr, requests, TaskGuard(task))
}

#[tokio::test]
async fn a_timeout_is_never_retried() {
    // Harry's M2: a stalled upstream means the request may still be
    // worked on; retrying doubles the load on a struggling upstream.
    // The client sees the timeout (504), the upstream saw exactly one
    // attempt, and the retry counter did not move.
    let (upstream, requests, _task) = spawn_stall_upstream().await;
    let metrics = free_addr().await;
    let rook = spawn_rook(
        &[upstream],
        // request_timeout must sit below the harness's own 2s read
        // timeout, with margin for a loaded machine.
        &format!("request_timeout = 1\n\n[metrics]\nenabled = true\nlisten = \"{metrics}\"\n"),
        "",
    )
    .await;
    let retries_before = metric_value(metrics, "rook_upstream_retries_total").await;
    let response = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response.status, 504,
        "a stalled upstream reads as a timeout"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 1, "one attempt only");
    let retries_after = metric_value(metrics, "rook_upstream_retries_total").await;
    assert_eq!(retries_after, retries_before, "no retry on a timeout");
}

#[tokio::test]
async fn post_with_empty_body_is_not_retried() {
    // The e2e half of Harry's M1: an empty body must not make a POST
    // replayable. The unit tests pin the predicate; this pins the
    // wiring. The die-once upstream reads the head (one request seen),
    // drops the connection, and the client must get the 502 with the
    // retry counter unmoved.
    let (upstream, requests, _task) = spawn_die_once_upstream().await;
    let metrics = free_addr().await;
    let rook = spawn_rook(
        &[upstream],
        &format!("[metrics]\nenabled = true\nlisten = \"{metrics}\"\n"),
        "",
    )
    .await;
    let retries_before = metric_value(metrics, "rook_upstream_retries_total").await;
    let response = send_request(
        rook.addr,
        "POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response.status, 502,
        "an empty-bodied POST is still a write"
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "the POST was not replayed"
    );
    let retries_after = metric_value(metrics, "rook_upstream_retries_total").await;
    assert_eq!(retries_after, retries_before);
}

/// Scrape a counter off the metrics listener.
async fn metric_value(addr: SocketAddr, name: &str) -> u64 {
    let response = send_request(
        addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let body = String::from_utf8_lossy(&response.body).into_owned();
    body.lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|rest| rest.trim().parse().ok())
        .unwrap_or_else(|| panic!("metric {name} missing from {body}"))
}

#[tokio::test]
async fn steady_state_reuses_upstream_connections() {
    // Harry's churn test (saturation window 2026-11-13): at steady
    // state the pool must absorb the load — connections opened per
    // request far below 1% — and must stop growing when load stops.
    let (upstream, _upstream_task) = spawn_keepalive_upstream().await;
    let metrics = free_addr().await;
    let rook = spawn_rook(
        &[upstream],
        // The limiter is not the thing under test; the pool is.
        &format!("requests_per_second = 1000000\nrequest_burst = 1000000\n\n[metrics]\nenabled = true\nlisten = \"{metrics}\"\n"),
        "",
    )
    .await;

    // Warm the pool past the working set.
    for _ in 0..64 {
        let r = send_request(
            rook.addr,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 200);
    }
    let opened_before = metric_value(metrics, "rook_upstream_connections_opened_total").await;

    // Steady state: 2000 requests, 16 concurrent — inside the default
    // pool of 32, so almost no new upstream connections may open.
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let addr = rook.addr;
        tasks.spawn(async move {
            for _ in 0..125 {
                let r = send_request(
                    addr,
                    "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
                )
                .await;
                assert_eq!(r.status, 200);
            }
        });
    }
    while tasks.join_next().await.is_some() {}

    let opened_after = metric_value(metrics, "rook_upstream_connections_opened_total").await;
    let delta = opened_after - opened_before;
    assert!(
        delta * 100 < 2000,
        "steady state opened {delta} upstream connections for 2000 requests (limit 1%)"
    );

    // And once load stops the pool stops growing: two scrapes a second
    // apart see the same counter.
    sleep(Duration::from_secs(1)).await;
    let idle_a = metric_value(metrics, "rook_upstream_connections_opened_total").await;
    sleep(Duration::from_secs(1)).await;
    let idle_b = metric_value(metrics, "rook_upstream_connections_opened_total").await;
    assert_eq!(idle_a, idle_b, "pool kept opening connections while idle");
}

#[tokio::test]
async fn pooled_connections_expire_after_the_idle_timeout() {
    // Harry's two-assertion test (2026-11-13): the opened counter is
    // the only observable the client exposes, so a warm request must
    // NOT increment it and a post-timeout request MUST. Fails if the
    // timeout is absent (counter stays flat after the idle period) or
    // too short (warm request churns).
    let (upstream, _upstream_task) = spawn_keepalive_upstream().await;
    let metrics = free_addr().await;
    let rook = spawn_rook(
        &[upstream],
        &format!(
            "upstream_pool_idle_timeout = 2\n\n[metrics]\nenabled = true\nlisten = \"{metrics}\"\n"
        ),
        "",
    )
    .await;

    let warm = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(warm.status, 200);
    let opened_after_warm = metric_value(metrics, "rook_upstream_connections_opened_total").await;

    // Warm pool: the next request reuses the pooled connection.
    let warm2 = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(warm2.status, 200);
    let opened_warm_again = metric_value(metrics, "rook_upstream_connections_opened_total").await;
    assert_eq!(
        opened_warm_again, opened_after_warm,
        "warm request opened a new upstream connection"
    );

    // Past the idle timeout the pooled connection is gone, so the next
    // request must open exactly one.
    sleep(Duration::from_secs(4)).await;
    let cold = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(cold.status, 200);
    let opened_after_idle = metric_value(metrics, "rook_upstream_connections_opened_total").await;
    assert_eq!(
        opened_after_idle,
        opened_warm_again + 1,
        "post-timeout request did not open exactly one new upstream connection"
    );
}

#[tokio::test]
async fn upstream_connect_refusal_is_503_with_retry_after() {
    // A dead upstream refuses the connection: that is overload-shaped,
    // so the answer is 503 with Retry-After, not 502 (Thomas,
    // saturation window 2026-11-13).
    let dead = free_addr().await; // bound, then dropped: refuses connects
    let rook = spawn_rook(&[dead], "", "").await;
    let r = send_request(
        rook.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 503);
    assert_eq!(r.header("retry-after"), Some("1"));
}

#[tokio::test]
async fn trap_path_strikes_before_static_dispatch() {
    // A static site has no routes, so anything hanging off the route
    // lookup would never run for it. Strikes and trap paths must fire
    // BEFORE the static dispatch: one hit on the trap (threshold 1)
    // must ban the client even though the site serves files.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "hello").unwrap();
    for _ in 0..5 {
        let addr = free_addr().await;
        let input = format!(
            r#"
[server]
listen = "{addr}"

[[sites]]
hosts = ["example.com"]
root = "{root}"

[sites.strikes]
enabled = true
log_only = false
threshold = 1
window_secs = 60
ban_secs = 60
trap_paths = ["/wp-admin"]
"#,
            root = dir.path().display()
        );
        let config = Config::parse(&input).unwrap();
        let task = tokio::spawn(async move {
            server::run(
                config,
                std::path::PathBuf::from("rookd.toml"),
                String::new(),
            )
            .await
            .unwrap();
        });
        let deadline = Instant::now() + IO_TIMEOUT;
        let mut bound = false;
        while Instant::now() < deadline {
            if task.is_finished() {
                break;
            }
            if let Ok(Ok(stream)) =
                timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
            {
                drop(stream);
                sleep(Duration::from_millis(10)).await;
                bound = true;
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        if !bound {
            task.abort();
            continue;
        }
        let _server = RookServer {
            addr,
            _task: TaskGuard(task),
        };
        // The static site serves files...
        let ok = send_request(
            addr,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(ok.status, 200, "static site serves: {}", ok.raw_head);
        // ...the trap path answers 404 like any unknown static path...
        let trap = send_request(
            addr,
            "GET /wp-admin HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(trap.status, 404, "trap path: {}", trap.raw_head);
        // ...but the strike ran first: threshold 1 bans the client.
        let banned = send_request(
            addr,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(
            banned.status, 403,
            "trap strike must ban before static dispatch: {}",
            banned.raw_head
        );
        return;
    }
    panic!("Rook could not bind a free loopback port after five attempts");
}

/// An upstream that answers the moment the request head arrives and
/// closes without reading a byte of the body — an API gateway's
/// unauthenticated upload-endpoint shape (staging A/B, 2026-12-06).
async fn spawn_early_response_upstream(response: &'static str) -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = read_head(&mut stream).await;
                let _ = stream.write_all(response.as_bytes()).await;
                // Closing with the body unread sends a RST after the
                // response: the race the fix has to survive.
            });
        }
    });
    (addr, TaskGuard(task))
}

#[tokio::test]
async fn an_early_upstream_response_keeps_its_chunked_body_intact() {
    // The exact failure shape from staging: the upstream's reset lands
    // while the chunked body of its early answer is still unread, and
    // hyper used to discard it — the client got the 401 head with an
    // empty body, or a reset with no status. The connector wrapper
    // keeps hyper's connection alive past the reset, so the body
    // completes. On loopback a small body already survives the base
    // code — the red-on-base proof for this shape is the staging
    // matrix, where the reset wins the race against the decoder.
    let (upstream, _upstream_task) = spawn_early_response_upstream(
        "HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nc\r\nunauthorized\r\n0\r\n\r\n",
    )
    .await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 524288\r\n\r\n")
        .await
        .unwrap();
    // Part of the body, then silence: the upload is still open when
    // the upstream answers.
    stream.write_all(&[0u8; 4096]).await.unwrap();
    let response = timeout(Duration::from_secs(10), read_chunked_response(&mut stream))
        .await
        .expect("no response to a client still uploading");
    assert_eq!(response.status, 401, "head lost:\n{}", response.raw_head);
    assert_eq!(
        response.body, b"unauthorized",
        "response body did not survive the upstream's reset"
    );
}

/// An upstream that answers early but keeps reading: the upload is
/// cut off at the answer (deliberate, Go-transport semantics), and
/// the response still reaches the client intact.
#[tokio::test]
async fn an_early_answer_truncates_the_upload_deliberately() {
    let delivered = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let delivered_inner = delivered.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let delivered = delivered_inner.clone();
            tokio::spawn(async move {
                let _ = read_head(&mut stream).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nc\r\nunauthorized\r\n0\r\n\r\n",
                    )
                    .await;
                // Keep reading briefly like an upstream that answers
                // early but still drains: count what arrives.
                let mut buf = [0u8; 16384];
                let deadline = tokio::time::Instant::now() + Duration::from_millis(700);
                loop {
                    match timeout_at(deadline, stream.read(&mut buf)).await {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            delivered.fetch_add(n, Ordering::SeqCst);
                        }
                        Ok(Err(_)) => break,
                    }
                }
            });
        }
    });
    let _upstream_task = TaskGuard(task);
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    const BODY: usize = 1 << 20;
    stream
        .write_all(
            format!("POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {BODY}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    // Stream the body slowly in the background, so the upload is
    // definitively still in flight when the upstream answers.
    let (mut reader, mut writer) = stream.into_split();
    let write = tokio::spawn(async move {
        let mut sent = 0usize;
        let chunk = [0u8; 65536];
        let mut outcome = Ok(0usize);
        while sent < BODY {
            match writer.write_all(&chunk).await {
                Ok(()) => {
                    sent += chunk.len();
                    sleep(Duration::from_millis(40)).await;
                }
                Err(error) => {
                    outcome = Err(error);
                    break;
                }
            }
        }
        if outcome.is_ok() {
            outcome = Ok(sent);
        }
        outcome
    });
    let response = timeout(Duration::from_secs(15), read_chunked_response(&mut reader))
        .await
        .expect("no response during the upload");
    assert_eq!(response.status, 401, "head lost:\n{}", response.raw_head);
    assert_eq!(response.body, b"unauthorized");
    // The upload was cut off at the answer: strictly less than the
    // full body reached the upstream.
    let delivered = delivered.load(Ordering::SeqCst);
    assert!(
        delivered < BODY,
        "the whole upload reached an upstream that had already answered: {delivered} bytes"
    );
    let _ = write.await.unwrap();
}

/// After an early answer, the next request must open a fresh upstream
/// connection: a connection whose writes were suppressed is never
/// reused (a smuggling-class hazard if it were).
#[tokio::test]
async fn a_request_after_an_early_answer_opens_a_fresh_connection() {
    let accepts = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let accepts_inner = accepts.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            accepts_inner.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = read_head(&mut stream).await;
                // Answer early with the body unread, then close.
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });
    let _upstream_task = TaskGuard(task);
    let rook = spawn_rook(&[upstream], "", "").await;
    // First: the early answer during an upload.
    let mut upload = TcpStream::connect(rook.addr).await.unwrap();
    upload
        .write_all(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 524288\r\n\r\n")
        .await
        .unwrap();
    upload.write_all(&[0u8; 4096]).await.unwrap();
    let first = timeout(Duration::from_secs(10), read_response(&mut upload))
        .await
        .expect("no early response");
    assert_eq!(first.status, 401);
    // Second: a plain GET. If Rook pooled the suppressed connection
    // it would not dial again.
    let second = send_bytes(
        rook.addr,
        b"GET /ping HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    // The mock always answers 401; the dial count is the point.
    assert_eq!(second.status, 401);
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "the second request did not open a fresh upstream connection"
    );
}

#[tokio::test]
async fn an_early_upstream_response_reaches_an_http1_client_still_uploading() {
    // Before the body pump, the upstream's death tore the downstream
    // stream down with it: the client got a TCP reset instead of a
    // status. Now the response always goes out — the upstream's own
    // 401 when it wins the race against the reset, a well-formed 502
    // when it does not (Caddy's answer in the same spot).
    let (upstream, _upstream_task) = spawn_early_response_upstream(
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 524288\r\n\r\n")
        .await
        .unwrap();
    // Part of the body, then silence: the upload is still open when the
    // upstream answers. The drain grace lets the response come out
    // before the connection ends, so read well past the grace.
    stream.write_all(&[0u8; 4096]).await.unwrap();
    let response = timeout(Duration::from_secs(10), read_response(&mut stream))
        .await
        .expect("the response must arrive, grace or not");
    assert!(
        response.status == 401 || response.status == 502,
        "a status, never a reset: got {}",
        response.status
    );
}

#[tokio::test]
async fn an_early_upstream_response_reaches_an_http1_client_that_finished_uploading() {
    // The loopback shape of the staging test: a body small enough
    // to land in the drain grace finishes uploading, and the client
    // reads a clean status — 10/10, where the reset used to take most.
    // The body streams over ~1s so the upstream's early death lands
    // mid-upload: without the pump the proxy closes the connection
    // almost at once (hyper's one-shot drain cannot cover a body that
    // is still arriving), and the keep-alive assertion below goes red;
    // with the pump the drain completes inside the grace.
    let (upstream, _upstream_task) = spawn_early_response_upstream(
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 65536\r\n\r\n")
        .await
        .unwrap();
    for _ in 0..32 {
        stream.write_all(&[0u8; 2048]).await.unwrap();
        sleep(Duration::from_millis(30)).await;
    }
    let response = timeout(Duration::from_secs(10), read_response(&mut stream))
        .await
        .expect("the response must arrive once the body is drained");
    assert!(
        response.status == 401 || response.status == 502,
        "a status, never a reset: got {}",
        response.status
    );
    // The drained body leaves the connection reusable: a second request
    // on it gets its own answer, where the old code closed (or reset)
    // the socket under the client's feet.
    stream
        .write_all(b"GET /upload HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .expect("the connection survived the early response");
    let second = timeout(Duration::from_secs(10), read_response(&mut stream))
        .await
        .expect("the connection survived the early response");
    assert_eq!(second.status, 401);
}

/// A request body that yields one chunk and then stays open: the upload
/// is in flight when the upstream answers, which is the shape under
/// test.
struct HeldOpenBody {
    chunk: Option<Bytes>,
}

impl hyper::body::Body for HeldOpenBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        match self.chunk.take() {
            Some(chunk) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk)))),
            None => std::task::Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        false
    }
}

#[tokio::test]
async fn an_early_upstream_response_reaches_an_http2_client_still_uploading() {
    // The h2 half of the staging bug: the client got RST_STREAM
    // INTERNAL_ERROR with no status. RFC 9113 §8.1 wants the response
    // and then RST_STREAM(NO_ERROR); hyper's send_request must resolve
    // with a status, and the connection must stay usable after.
    let certificate = TestCertificate::generate("example.com");
    let (upstream, _upstream_task) = spawn_early_response_upstream(
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let rook = spawn_https_rook(upstream, &certificate, "").await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"h2"]);
    let stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake::<_, _, HeldOpenBody>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let _connection_task = TaskGuard(connection_task);

    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://example.com/upload")
        .body(HeldOpenBody {
            chunk: Some(Bytes::from_static(b"the start of a large upload")),
        })
        .unwrap();
    let response = timeout(Duration::from_secs(10), sender.send_request(request))
        .await
        .expect("the response must arrive")
        .expect("a stream reset with no status was the bug");
    assert!(
        response.status() == 401 || response.status() == 502,
        "a status, never a bare reset: got {}",
        response.status()
    );

    // The stream ended after the response, so the connection lives: a
    // second request over it gets its own answer.
    let second = hyper::Request::builder()
        .method("GET")
        .uri("https://example.com/upload")
        .body(HeldOpenBody { chunk: None })
        .unwrap();
    let second = timeout(Duration::from_secs(10), sender.send_request(second))
        .await
        .expect("the connection survived the early response")
        .expect("the connection survived the early response");
    assert_eq!(second.status(), 401);
}

#[tokio::test]
async fn an_early_upstream_response_does_not_rewrite_a_413() {
    // A body over the cap that the upstream also refuses early: the
    // 413 is the client's answer, not a 502 from the upstream's death
    // racing first — the pump records why the body ended.
    let (upstream, _upstream_task) = spawn_early_response_upstream(
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let rook = spawn_rook(&[upstream], "max_request_body_bytes = 1024", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream
        .write_all(
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .unwrap();
    stream.write_all(b"800\r\n").await.unwrap();
    stream.write_all(&[0u8; 2048]).await.unwrap();
    let response = timeout(Duration::from_secs(10), read_response(&mut stream))
        .await
        .expect("the 413 must arrive");
    assert_eq!(response.status, 413, "the cap, not the upstream's death");
}

/// (raw head, body) pairs captured by the head-capture mock.
type HeadCaptures = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A mock upstream that captures each request's raw head and body,
/// then answers 200.
async fn spawn_head_capture_upstream() -> (SocketAddr, TaskGuard, HeadCaptures) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captures: HeadCaptures = Arc::new(Mutex::new(Vec::new()));
    let captures_inner = captures.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let captures = captures_inner.clone();
            tokio::spawn(async move {
                let (head, leftover) = read_head(&mut stream).await;
                let raw = String::from_utf8(head).unwrap();
                let body = read_request_body(&mut stream, &raw, leftover).await;
                captures.lock().unwrap().push((raw.clone(), body));
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (addr, TaskGuard(task), captures)
}

#[tokio::test]
async fn a_small_buffered_post_keeps_its_content_length() {
    // Ruling (2026-12-06): a small fully-buffered body goes upstream
    // byte for byte as today — original Content-Length, no chunked
    // re-framing. Red if the pump's strip applies to it.
    let (upstream, _upstream_task, captures) = spawn_head_capture_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let response = send_bytes(
        rook.addr,
        b"POST /webhook HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 19\r\n\r\n{\"event\":\"created\"}",
    )
    .await;
    assert_eq!(response.status, 200);
    let captured = captures.lock().unwrap();
    let (head, body) = &captured[0];
    assert_eq!(body, b"{\"event\":\"created\"}");
    let lower = head.to_lowercase();
    assert!(
        lower.contains("content-length: 19"),
        "small buffered POST lost its Content-Length:\n{head}"
    );
    assert!(
        !lower.contains("transfer-encoding"),
        "small buffered POST was re-framed chunked:\n{head}"
    );
}

#[tokio::test]
async fn a_streamed_upload_goes_upstream_chunked() {
    // Bodies above the buffer threshold (or without an exact hint)
    // take the pump's chunked framing, so an early answer can legally
    // end the request.
    let (upstream, _upstream_task, captures) = spawn_head_capture_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    const BODY: usize = 128 * 1024;
    stream
        .write_all(
            format!("POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {BODY}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(&vec![7u8; BODY]).await.unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(response.status, 200);
    let captured = captures.lock().unwrap();
    let (head, body) = &captured[0];
    assert_eq!(body.len(), BODY);
    let lower = head.to_lowercase();
    assert!(
        lower.contains("transfer-encoding: chunked"),
        "streamed upload kept Content-Length:\n{head}"
    );
    assert!(
        !lower.contains("content-length"),
        "streamed upload kept Content-Length:\n{head}"
    );
}

#[tokio::test]
async fn a_streamed_get_keeps_its_body_chunked() {
    // hyper encodes a body with no exact size hint as zero-length for
    // GET/HEAD/CONNECT (`proto/h1/role.rs`), so without an explicit
    // Transfer-Encoding a large GET body (Elasticsearch-style) would
    // be silently dropped on the streamed path.
    let (upstream, _upstream_task, captures) = spawn_head_capture_upstream().await;
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    const BODY: usize = 128 * 1024;
    stream
        .write_all(
            format!("GET /search HTTP/1.1\r\nHost: example.com\r\nContent-Length: {BODY}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(&vec![7u8; BODY]).await.unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(200, response.status);
    let captured = captures.lock().unwrap();
    let (head, body) = &captured[0];
    assert_eq!(body.len(), BODY);
    let lower = head.to_lowercase();
    assert!(
        lower.contains("transfer-encoding: chunked"),
        "streamed GET lost its chunked framing:\n{head}"
    );
}

#[tokio::test]
async fn an_interim_continue_does_not_arm_the_wrapper() {
    // 100 Continue, then the full body, then 200: the interim head
    // must not arm the wrapper, the body must arrive complete, and
    // the final answer must reach the client.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let received_inner = received.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let received = received_inner.clone();
            tokio::spawn(async move {
                let (head, leftover) = read_head(&mut stream).await;
                let raw = String::from_utf8(head).unwrap();
                // Answer interim first, then read the body, then final.
                let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                let body = read_request_body(&mut stream, &raw, leftover).await;
                received.fetch_add(body.len(), Ordering::SeqCst);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let _upstream_task = TaskGuard(task);
    let rook = spawn_rook(&[upstream], "", "").await;
    let mut stream = TcpStream::connect(rook.addr).await.unwrap();
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 262144\r\n\r\n")
        .await
        .unwrap();
    let body = vec![9u8; 262144];
    stream.write_all(&body).await.unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
    assert_eq!(
        received.load(Ordering::SeqCst),
        262144,
        "the body did not arrive complete through the interim continue"
    );
}

/// The access log records one JSON line per served request — method,
/// host, query-free path, status — and NEVER fails a request: point the
/// log at a path that cannot be created, every entry is dropped, and
/// traffic still succeeds.
#[tokio::test]
async fn access_log_records_requests_and_never_fails_them() {
    let upstream = free_addr().await;
    let input = rook_config(free_addr().await, &[upstream], "", "");
    let mut config = Config::parse(&input).unwrap();

    async fn serve_once(state: &std::sync::Arc<AppState>) -> (std::net::SocketAddr, TaskGuard) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let service_state = std::sync::Arc::clone(state);
        let task = tokio::spawn(async move {
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                let service_state = std::sync::Arc::clone(&service_state);
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |mut request| {
                        request.extensions_mut().insert(RequestScheme::Http);
                        std::sync::Arc::clone(&service_state).handle(peer, request)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (addr, TaskGuard(task))
    }

    // Case 1: a real log file gets one JSON line per request, WITHOUT
    // the query string (secrets never land in the log).
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("access.log");
    config.access_log = rookd::config::AccessLogConfig {
        enabled: true,
        path: log_path.to_string_lossy().to_string(),
        rotate_bytes: 100 * 1024 * 1024,
        keep: 5,
        retain_days: 30,
        redact_prefixes: Vec::new(),
        redact_case_insensitive: false,
    };
    let (logger, writer) = rookd::access::start(
        config.access_log.clone(),
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
    );
    tokio::task::spawn_blocking(move || writer.shutdown(std::time::Duration::from_secs(5)));
    let state = AppState::new(
        config.clone(),
        Some(logger),
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
    )
    .unwrap();
    let (addr, _task1) = serve_once(&state).await;
    let response = send_request(
        addr,
        "GET /orders?id=42 HTTP/1.1\r\nHost: unknown-host.example\r\n\r\n",
    )
    .await;
    // Unknown host: 404 (recorded as a pre-site offence — exactly what
    // the audit needs).
    assert!(
        response.status == 404 || response.status == 403,
        "{}",
        response.status
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let line = std::fs::read_to_string(&log_path).unwrap();
    assert!(line.contains("\"method\":\"GET\""), "{line}");
    assert!(line.contains("\"path\":\"/orders\""), "{line}");
    assert!(line.contains("\"host\":\"unknown-host.example\""), "{line}");
    assert!(!line.contains("id=42"), "{line}");
    assert!(line.contains("\"status\":"), "{line}");

    // Case 2: the log path cannot be created — the request must STILL
    // succeed (a disk problem never fails traffic).
    let mut config2 = config.clone();
    config2.access_log.path = "/proc/nonexistent-dir/access.log".to_string();
    let (logger2, writer2) = rookd::access::start(
        config2.access_log.clone(),
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
    );
    tokio::task::spawn_blocking(move || writer2.shutdown(std::time::Duration::from_secs(5)));
    let state2 = AppState::new(
        config2,
        Some(logger2),
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
    )
    .unwrap();
    let (addr2, _task2) = serve_once(&state2).await;
    let response2 = send_request(
        addr2,
        "GET /orders HTTP/1.1\r\nHost: unknown-host.example\r\n\r\n",
    )
    .await;
    assert!(
        response2.status == 404 || response2.status == 403,
        "{}",
        response2.status
    );
}

/// A test CA that signs client certificates; its certificate file is
/// the site's `client_ca_file`.
struct TestClientCa {
    _directory: tempfile::TempDir,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
}

impl TestClientCa {
    fn generate() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("ca.pem");
        let key_path = directory.path().join("ca.key");
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=rook-test-ca",
            ])
            .arg("-addext")
            .arg("basicConstraints=critical,CA:TRUE")
            .arg("-keyout")
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl CA failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self {
            _directory: directory,
            cert_path,
            key_path,
        }
    }

    fn issue(&self, host: &str) -> TestCertificate {
        let csr = self.csr(host);
        let cert_path = self._directory.path().join(format!("{host}.pem"));
        let key_path = self._directory.path().join(format!("{host}.key"));
        std::fs::rename(self._directory.path().join("req.key"), &key_path).unwrap();
        let extensions = self._directory.path().join(format!("{host}.ext"));
        std::fs::write(
            &extensions,
            format!(
                "subjectAltName=DNS:{host}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n"
            ),
        )
        .unwrap();
        let output = std::process::Command::new("openssl")
            .args(["x509", "-req", "-in"])
            .arg(&csr)
            .arg("-CA")
            .arg(&self.cert_path)
            .arg("-CAkey")
            .arg(&self.key_path)
            .arg("-CAcreateserial")
            .args(["-days", "1", "-sha256", "-extfile"])
            .arg(&extensions)
            .arg("-out")
            .arg(&cert_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl signing failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        self.finish(cert_path, key_path)
    }

    fn issue_expired(&self, host: &str) -> TestCertificate {
        let csr = self.csr(host);
        let cert_path = self._directory.path().join(format!("expired-{host}.pem"));
        let key_path = self._directory.path().join(format!("expired-{host}.key"));
        std::fs::rename(self._directory.path().join("req.key"), &key_path).unwrap();
        let new_certs = self._directory.path().join(format!("newcerts-{host}"));
        std::fs::create_dir(&new_certs).unwrap();
        let index = self._directory.path().join(format!("index-{host}.txt"));
        let serial = self._directory.path().join(format!("serial-{host}.txt"));
        std::fs::write(&index, "").unwrap();
        std::fs::write(&serial, "01\n").unwrap();
        let ca_config = self._directory.path().join(format!("ca-{host}.cnf"));
        std::fs::write(
            &ca_config,
            format!(
                "[ ca ]\ndefault_ca = testca\n[ testca ]\ndatabase = {}\nnew_certs_dir = {}\nserial = {}\ndefault_md = sha256\ncopy_extensions = copy\npolicy = policy\n[ policy ]\ncommonName = supplied\n",
                index.display(),
                new_certs.display(),
                serial.display()
            ),
        )
        .unwrap();
        let output = std::process::Command::new("openssl")
            .args(["ca", "-cert"])
            .arg(&self.cert_path)
            .arg("-keyfile")
            .arg(&self.key_path)
            .arg("-in")
            .arg(&csr)
            .arg("-out")
            .arg(&cert_path)
            .args([
                "-startdate",
                "20200101000000Z",
                "-enddate",
                "20210101000000Z",
                "-config",
            ])
            .arg(&ca_config)
            .arg("-batch")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl expired certificate failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        self.finish(cert_path, key_path)
    }

    fn csr(&self, host: &str) -> std::path::PathBuf {
        let key_path = self._directory.path().join("req.key");
        let csr_path = self._directory.path().join("req.csr");
        let output = std::process::Command::new("openssl")
            .args([
                "req", "-new", "-newkey", "rsa:2048", "-sha256", "-nodes", "-subj",
            ])
            .arg(format!("/CN={host}"))
            .arg("-addext")
            .arg(format!("subjectAltName=DNS:{host}"))
            .arg("-keyout")
            .arg(&key_path)
            .arg("-out")
            .arg(&csr_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl CSR failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        csr_path
    }

    fn finish(
        &self,
        cert_path: std::path::PathBuf,
        key_path: std::path::PathBuf,
    ) -> TestCertificate {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let certificate = CertificateDer::from_pem_file(&cert_path).unwrap();
        // TestCertificate keeps its own TempDir alive; here the files
        // live under the CA's TempDir, so share it via the wrapper.
        TestCertificate {
            _directory: tempfile::tempdir().unwrap(),
            cert_path,
            key_path,
            certificate,
        }
    }
}

fn client_cert_settings(ca: &TestClientCa) -> String {
    format!(
        "require_client_certificate = true\nclient_ca_file = \"{}\"",
        ca.cert_path.display()
    )
}

fn tls_client_config_with_client_cert(
    certificates: &[&TestCertificate],
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
    client_certificate: &TestCertificate,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots.add(certificate.certificate.clone()).unwrap();
    }
    let key = PrivateKeyDer::from_pem_file(&client_certificate.key_path).unwrap();
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![client_certificate.certificate.clone()], key)
            .unwrap();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

async fn spawn_client_auth_rook(ca: &TestClientCa) -> (TestCertificate, HttpsRook, TaskGuard) {
    let certificate = TestCertificate::generate("example.com");
    let (upstream, upstream_task) = spawn_identity_upstream("ok").await;
    let rook = spawn_https_rook_site(upstream, &certificate, "", &client_cert_settings(ca)).await;
    (certificate, rook, upstream_task)
}

/// Connect and confirm the request is not served. TLS 1.3 completes
/// from the client's view before the server checks the client
/// certificate, so the refusal may surface either at the handshake or
/// as a dead connection when the request is attempted; what must NOT
/// happen is an HTTP response.
async fn assert_client_auth_refused(addr: SocketAddr, config: Arc<ClientConfig>) {
    let mut stream = match timeout(IO_TIMEOUT, connect_tls(addr, "example.com", config)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return,
        Err(_) => panic!("client-auth refusal check timed out at the handshake"),
    };
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await;
    let mut body = Vec::new();
    let read = timeout(IO_TIMEOUT, stream.read_to_end(&mut body)).await;
    match read {
        Ok(_) => assert!(
            !body.starts_with(b"HTTP/"),
            "the request must not be served to a refused client"
        ),
        Err(_) => panic!("client-auth refusal check: connection neither failed nor closed"),
    }
}

#[tokio::test]
async fn client_certificate_required_refuses_connections_without_one() {
    let ca = TestClientCa::generate();
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    assert_client_auth_refused(rook.https_addr, config).await;
}

#[tokio::test]
async fn client_certificate_from_a_wrong_ca_is_refused() {
    let ca = TestClientCa::generate();
    let wrong_ca = TestClientCa::generate();
    let wrong_client = wrong_ca.issue("example.com");
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    let config = tls_client_config_with_client_cert(
        &[&certificate],
        TLS13_VERSIONS,
        &[b"http/1.1"],
        &wrong_client,
    );
    assert_client_auth_refused(rook.https_addr, config).await;
}

#[tokio::test]
async fn expired_client_certificate_is_refused() {
    let ca = TestClientCa::generate();
    let client = ca.issue_expired("example.com");
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    let config = tls_client_config_with_client_cert(
        &[&certificate],
        TLS13_VERSIONS,
        &[b"http/1.1"],
        &client,
    );
    assert_client_auth_refused(rook.https_addr, config).await;
}

#[tokio::test]
async fn valid_client_certificate_serves_http1() {
    let ca = TestClientCa::generate();
    let client = ca.issue("example.com");
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    let config = tls_client_config_with_client_cert(
        &[&certificate],
        TLS13_VERSIONS,
        &[b"http/1.1"],
        &client,
    );
    let response = send_tls_http1(
        rook.https_addr,
        "example.com",
        config,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
}

#[tokio::test]
async fn valid_client_certificate_serves_http2() {
    let ca = TestClientCa::generate();
    let client = ca.issue("example.com");
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    let config =
        tls_client_config_with_client_cert(&[&certificate], TLS13_VERSIONS, &[b"h2"], &client);
    let stream = timeout(
        IO_TIMEOUT,
        connect_tls(rook.https_addr, "example.com", config),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let connection_task = tokio::spawn(async move {
        connection.await.unwrap();
    });
    let _connection_task = TaskGuard(connection_task);
    let request = hyper::Request::builder()
        .method("GET")
        .uri("https://example.com/")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn client_ca_file_hot_reloads_with_the_certificate() {
    let ca = TestClientCa::generate();
    let client = ca.issue("example.com");
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    // Sanity: the CA1 client works before the reload.
    let config = tls_client_config_with_client_cert(
        &[&certificate],
        TLS13_VERSIONS,
        &[b"http/1.1"],
        &client,
    );
    assert!(
        timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", config)
        )
        .await
        .unwrap()
        .is_ok()
    );

    // Replace the CA file in place; the store's reload loop picks it up.
    let new_ca = TestClientCa::generate();
    let new_client = new_ca.issue("example.com");
    std::fs::copy(&new_ca.cert_path, &ca.cert_path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let old_config = tls_client_config_with_client_cert(
            &[&certificate],
            TLS13_VERSIONS,
            &[b"http/1.1"],
            &client,
        );
        // TLS 1.3 completes from the client's view before the server
        // checks the certificate: a refused client still "connects",
        // but its request must not be served.
        let mut old_stream = match timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", old_config),
        )
        .await
        .unwrap()
        {
            Ok(stream) => stream,
            Err(_) => panic!("old client: handshake-level refusal is also acceptable"),
        };
        let _ = old_stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await;
        let mut old_body = Vec::new();
        let old_read = timeout(IO_TIMEOUT, old_stream.read_to_end(&mut old_body)).await;
        let old_refused = old_read.is_ok() && !old_body.starts_with(b"HTTP/");
        let new_config = tls_client_config_with_client_cert(
            &[&certificate],
            TLS13_VERSIONS,
            &[b"http/1.1"],
            &new_client,
        );
        let new_stream = timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", new_config),
        )
        .await
        .unwrap();
        if old_refused && new_stream.is_ok() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "client CA file did not take effect within 15s"
        );
        sleep(Duration::from_millis(200)).await;
    }
}

/// Request rook over TLS without SNI (an IP-literal URL means no
/// server name is sent) and return the status line curl prints.
/// Certificate verification is off (`-k`): the test exercises the
/// request-time rule, which runs after the handshake completes.
async fn curl_without_sni(addr: SocketAddr, extra_args: &[String]) -> (Option<i32>, String) {
    let mut args: Vec<String> = vec![
        "-sk".to_owned(),
        "--max-time".to_owned(),
        "5".to_owned(),
        "-H".to_owned(),
        "Host: example.com".to_owned(),
        format!("https://{addr}/"),
    ];
    args.extend(extra_args.iter().cloned());
    let output = tokio::process::Command::new("curl")
        .args(&args)
        .output()
        .await
        .expect("curl failed to spawn");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// A two-site rook: `example.com` requires client certificates signed
/// by `ca`, `b.example.com` requires none, both share one listener and
/// one upstream.
async fn spawn_two_site_client_auth_rook(
    ca: &TestClientCa,
    certificate_a: &TestCertificate,
    certificate_b: &TestCertificate,
) -> (
    SocketAddr,
    SocketAddr,
    mpsc::UnboundedReceiver<RequestHead>,
    TaskGuard,
    HttpsRook,
) {
    let (upstream, request_rx, upstream_task) = spawn_recording_upstream().await;
    let http_addr = free_addr().await;
    let https_addr = free_addr().await;
    let input = format!(
        r#"
[server]
listen = "{http_addr}"
https_listen = "{https_addr}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[[sites]]
hosts = ["example.com"]
tls_cert = "{cert_a}"
tls_key = "{key_a}"
require_client_certificate = true
client_ca_file = "{ca_file}"

[[sites.routes]]
prefix = "/"
upstreams = ["http://{upstream}"]

[[sites]]
hosts = ["b.example.com"]
tls_cert = "{cert_b}"
tls_key = "{key_b}"

[[sites.routes]]
prefix = "/"
upstreams = ["http://{upstream}"]
"#,
        cert_a = certificate_a.cert_path.display(),
        key_a = certificate_a.key_path.display(),
        ca_file = ca.cert_path.display(),
        cert_b = certificate_b.cert_path.display(),
        key_b = certificate_b.key_path.display(),
    );
    let config = Config::parse(&input).unwrap();
    let task = tokio::spawn(async move {
        server::run(
            config,
            std::path::PathBuf::from("rookd.toml"),
            String::new(),
        )
        .await
        .unwrap();
    });
    for addr in [http_addr, https_addr] {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            assert!(
                !task.is_finished(),
                "Rook exited before listening on {addr}"
            );
            if let Ok(Ok(stream)) =
                timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
            {
                drop(stream);
                break;
            }
            assert!(Instant::now() < deadline, "Rook did not listen on {addr}");
            sleep(Duration::from_millis(10)).await;
        }
    }
    let rook = HttpsRook {
        http_addr,
        https_addr,
        _task: TaskGuard(task),
    };
    (
        rook.http_addr,
        rook.https_addr,
        request_rx,
        upstream_task,
        rook,
    )
}

fn assert_no_upstream_request(request_rx: &mut mpsc::UnboundedReceiver<RequestHead>) {
    // Give any wrongly-proxied request a short window to appear.
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        request_rx.try_recv().is_err(),
        "a refused request must never reach the upstream"
    );
}

#[tokio::test]
async fn request_without_sni_to_client_auth_site_is_refused() {
    let ca = TestClientCa::generate();
    let certificate = TestCertificate::generate("example.com");
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_https_rook_site(upstream, &certificate, "", &client_cert_settings(&ca)).await;
    // A connection without a server name never reaches HTTP at all:
    // the certificate resolver has no name to map, so the handshake
    // fails before any request (curl's exit 35 is the SSL error). The
    // request-time rule is the backstop if that ever changes.
    let (status, output) = curl_without_sni(rook.https_addr, &["-i".to_owned()]).await;
    assert!(
        status != Some(0) && !output.contains("HTTP/"),
        "a no-SNI connection must not reach HTTP, status={status:?} got: {output}"
    );
    assert_no_upstream_request(&mut request_rx);
}

#[tokio::test]
async fn request_without_sni_with_a_client_certificate_is_still_refused() {
    let ca = TestClientCa::generate();
    let client = ca.issue("example.com");
    let certificate = TestCertificate::generate("example.com");
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_https_rook_site(upstream, &certificate, "", &client_cert_settings(&ca)).await;
    // The default configuration never requests the certificate, so it
    // is never verified and cannot count as proof.
    let (status, output) = curl_without_sni(
        rook.https_addr,
        &[
            "-i".to_owned(),
            "--cert".to_owned(),
            client.cert_path.display().to_string(),
            "--key".to_owned(),
            client.key_path.display().to_string(),
        ],
    )
    .await;
    assert!(
        status != Some(0) && !output.contains("HTTP/"),
        "an unrequested client certificate must not unlock the site, status={status:?} got: {output}"
    );
    assert_no_upstream_request(&mut request_rx);
}

#[tokio::test]
async fn plain_http_request_to_client_auth_site_is_refused() {
    let ca = TestClientCa::generate();
    let certificate = TestCertificate::generate("example.com");
    let (upstream, mut request_rx, _upstream_task) = spawn_recording_upstream().await;
    let rook = spawn_https_rook_site(upstream, &certificate, "", &client_cert_settings(&ca)).await;
    let response = send_request(
        rook.http_addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 421);
    assert_no_upstream_request(&mut request_rx);
}

#[tokio::test]
async fn other_sites_sni_with_client_auth_host_is_refused_http1_and_http2() {
    let ca = TestClientCa::generate();
    let certificate_a = TestCertificate::generate("example.com");
    let certificate_b = TestCertificate::generate("b.example.com");
    let (_http_addr, https_addr, mut request_rx, _upstream, _rook) =
        spawn_two_site_client_auth_rook(&ca, &certificate_a, &certificate_b).await;

    // HTTP/1.1: handshake for b.example.com (no client auth), request
    // for example.com.
    let config = tls_client_config(&[&certificate_b], TLS13_VERSIONS, &[b"http/1.1"]);
    let response = send_tls_http1(
        https_addr,
        "b.example.com",
        config,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 421);

    // HTTP/2: same connection-level mismatch, second protocol.
    let config = tls_client_config(&[&certificate_b], TLS13_VERSIONS, &[b"h2"]);
    let stream = timeout(IO_TIMEOUT, connect_tls(https_addr, "b.example.com", config))
        .await
        .unwrap()
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let connection_task = tokio::spawn(async move {
        connection.await.unwrap();
    });
    let _connection_task = TaskGuard(connection_task);
    let request = hyper::Request::builder()
        .method("GET")
        .uri("https://example.com/")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 421);

    assert_no_upstream_request(&mut request_rx);
}

#[tokio::test]
async fn site_without_client_auth_is_served_normally_on_the_shared_listener() {
    let ca = TestClientCa::generate();
    let certificate_a = TestCertificate::generate("example.com");
    let certificate_b = TestCertificate::generate("b.example.com");
    let (_http_addr, https_addr, _request_rx, _upstream, _rook) =
        spawn_two_site_client_auth_rook(&ca, &certificate_a, &certificate_b).await;
    let config = tls_client_config(&[&certificate_b], TLS13_VERSIONS, &[b"http/1.1"]);
    let response = send_tls_http1(
        https_addr,
        "b.example.com",
        config,
        "GET / HTTP/1.1\r\nHost: b.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
}

/// Two protected sites with different CAs on one listener; returns
/// (https_addr, upstream guard, rook).
async fn spawn_two_protected_sites_rook(
    ca1: &TestClientCa,
    ca2: &TestClientCa,
    certificate_a: &TestCertificate,
    certificate_c: &TestCertificate,
) -> (SocketAddr, TaskGuard, HttpsRook) {
    let (upstream, upstream_task) = spawn_identity_upstream("ok").await;
    let http_addr = free_addr().await;
    let https_addr = free_addr().await;
    let input = format!(
        r#"
[server]
listen = "{http_addr}"
https_listen = "{https_addr}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[[sites]]
hosts = ["example.com"]
tls_cert = "{cert_a}"
tls_key = "{key_a}"
require_client_certificate = true
client_ca_file = "{ca1_file}"

[[sites.routes]]
prefix = "/"
upstreams = ["http://{upstream}"]

[[sites]]
hosts = ["c.example.com"]
tls_cert = "{cert_c}"
tls_key = "{key_c}"
require_client_certificate = true
client_ca_file = "{ca2_file}"

[[sites.routes]]
prefix = "/"
upstreams = ["http://{upstream}"]
"#,
        cert_a = certificate_a.cert_path.display(),
        key_a = certificate_a.key_path.display(),
        ca1_file = ca1.cert_path.display(),
        cert_c = certificate_c.cert_path.display(),
        key_c = certificate_c.key_path.display(),
        ca2_file = ca2.cert_path.display(),
    );
    let config = Config::parse(&input).unwrap();
    let task = tokio::spawn(async move {
        server::run(
            config,
            std::path::PathBuf::from("rookd.toml"),
            String::new(),
        )
        .await
        .unwrap();
    });
    for addr in [http_addr, https_addr] {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            assert!(
                !task.is_finished(),
                "Rook exited before listening on {addr}"
            );
            if let Ok(Ok(stream)) =
                timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
            {
                drop(stream);
                break;
            }
            assert!(Instant::now() < deadline, "Rook did not listen on {addr}");
            sleep(Duration::from_millis(10)).await;
        }
    }
    let rook = HttpsRook {
        http_addr,
        https_addr,
        _task: TaskGuard(task),
    };
    (rook.https_addr, upstream_task, rook)
}

#[tokio::test]
async fn client_certificate_from_one_protected_site_does_not_unlock_the_other() {
    let ca1 = TestClientCa::generate();
    let ca2 = TestClientCa::generate();
    let client_for_c = ca2.issue("example.com");
    let client_for_a = ca1.issue("c.example.com");
    let certificate_a = TestCertificate::generate("example.com");
    let certificate_c = TestCertificate::generate("c.example.com");
    let (https_addr, _upstream, _rook) =
        spawn_two_protected_sites_rook(&ca1, &ca2, &certificate_a, &certificate_c).await;

    // C's CA-signed client certificate presented to A must be refused.
    let config = tls_client_config_with_client_cert(
        &[&certificate_a],
        TLS13_VERSIONS,
        &[b"http/1.1"],
        &client_for_c,
    );
    assert_client_auth_refused(https_addr, config).await;

    // And A's on C.
    let config = tls_client_config_with_client_cert(
        &[&certificate_c],
        TLS13_VERSIONS,
        &[b"http/1.1"],
        &client_for_a,
    );
    let stream = timeout(IO_TIMEOUT, connect_tls(https_addr, "c.example.com", config))
        .await
        .unwrap();
    assert!(
        stream.is_err() || {
            let mut stream = stream.unwrap();
            let _ = stream
                .write_all(b"GET / HTTP/1.1\r\nHost: c.example.com\r\nConnection: close\r\n\r\n")
                .await;
            let mut body = Vec::new();
            let read = timeout(IO_TIMEOUT, stream.read_to_end(&mut body)).await;
            read.is_ok() && !body.starts_with(b"HTTP/")
        }
    );

    // Sanity: each site's own CA-signed certificate is served.
    let client_ok = ca1.issue("example.com");
    let config = tls_client_config_with_client_cert(
        &[&certificate_a],
        TLS13_VERSIONS,
        &[b"http/1.1"],
        &client_ok,
    );
    let response = send_tls_http1(
        https_addr,
        "example.com",
        config,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
}

#[tokio::test]
async fn uppercase_and_trailing_dot_sni_still_match_the_client_auth_host() {
    let ca = TestClientCa::generate();
    let client = ca.issue("example.com");
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    // curl sends the --resolve name as SNI verbatim: uppercase with a
    // trailing dot must be normalized to the same host, so a valid
    // certificate is served and a wrong one is refused.
    let port = rook.https_addr.port();
    let resolve = format!("EXAMPLE.COM.:{port}:127.0.0.1");
    let output = tokio::process::Command::new("curl")
        .args([
            "-ski",
            "--max-time",
            "5",
            "--resolve",
            &resolve,
            "--cacert",
            &certificate.cert_path.display().to_string(),
            "--cert",
            &client.cert_path.display().to_string(),
            "--key",
            &client.key_path.display().to_string(),
            &format!("https://EXAMPLE.COM.:{}", port),
        ])
        .output()
        .await
        .expect("curl failed to spawn");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("HTTP/") && stdout.contains("200"),
        "uppercase/trailing-dot SNI with a valid certificate must be served, status={:?} stdout={} stderr={}",
        output.status.code(),
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The ACME HTTP-01 path must stay reachable WITHOUT a client
/// certificate on a protected site, or renewal breaks. The rule only
/// guards the redirect/root/proxy/WebSocket paths behind it.
#[tokio::test]
async fn acme_http01_is_served_without_a_client_certificate_on_a_protected_site() {
    let ca = TestClientCa::generate();
    let certificate = TestCertificate::generate("example.com");
    let http_addr = free_addr().await;
    let https_addr = free_addr().await;
    let upstream = free_addr().await;
    let settings = format!("https_listen = \"{https_addr}\"");
    let input = rook_config_site(http_addr, &[upstream], &settings, "", "").replace(
        "hosts = [\"example.com\"]",
        &format!(
            "hosts = [\"example.com\"]\ntls_cert = \"{}\"\ntls_key = \"{}\"\n{}",
            certificate.cert_path.display(),
            certificate.key_path.display(),
            client_cert_settings(&ca)
        ),
    );
    let state = AppState::new(
        Config::parse(&input).unwrap(),
        None,
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
    )
    .unwrap();
    assert!(state.acme_challenges.insert(
        "Example.COM",
        "test-token",
        "test-key-authorization".to_owned()
    ));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            let service_state = Arc::clone(&service_state);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |mut request| {
                    request.extensions_mut().insert(RequestScheme::Http);
                    Arc::clone(&service_state).handle(peer, request)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let _task = TaskGuard(task);

    // The challenge is served — no client certificate needed.
    let response = send_request(
        addr,
        "GET /.well-known/acme-challenge/test-token HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"test-key-authorization");

    // Everything behind it on the same site is still refused.
    let response = send_request(
        addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 421);
}

/// A CA file that reloads as garbage keeps the last good verifier:
/// previously-valid certificates keep working and connections without
/// one are still refused — never a fall-back to "no check".
#[tokio::test]
async fn bad_client_ca_reload_keeps_enforcing_the_last_good_verifier() {
    let ca = TestClientCa::generate();
    let client = ca.issue("example.com");
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    // Sanity before the corruption.
    let config = tls_client_config_with_client_cert(
        &[&certificate],
        TLS13_VERSIONS,
        &[b"http/1.1"],
        &client,
    );
    assert!(
        timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", config)
        )
        .await
        .unwrap()
        .is_ok()
    );

    // Corrupt the CA file in place (mtime AND contents change — even a
    // content-aware reload sees a file that cannot be a verifier).
    std::fs::write(
        &ca.cert_path,
        "-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    // Wait for a reload tick to actually READ the garbage file (the
    // store reloads every 2s) before asserting over a window —
    // otherwise both conditions hold trivially from the old verifier.
    sleep(Duration::from_secs(3)).await;
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut valid_still_served = false;
    let mut no_cert_still_refused = false;
    while Instant::now() < deadline && !(valid_still_served && no_cert_still_refused) {
        let config = tls_client_config_with_client_cert(
            &[&certificate],
            TLS13_VERSIONS,
            &[b"http/1.1"],
            &client,
        );
        let response = send_tls_http1(
            rook.https_addr,
            "example.com",
            config,
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        if response.status == 200 {
            valid_still_served = true;
        }
        let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
        let mut stream = match timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", config),
        )
        .await
        .unwrap()
        {
            Ok(stream) => stream,
            Err(_) => {
                // A handshake-level refusal counts as a refusal — but
                // do not return: the loop must also confirm the valid
                // certificate is still served.
                no_cert_still_refused = true;
                if valid_still_served {
                    return;
                }
                sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let _ = stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await;
        let mut body = Vec::new();
        let read = timeout(IO_TIMEOUT, stream.read_to_end(&mut body)).await;
        if read.is_ok() && !body.starts_with(b"HTTP/") {
            no_cert_still_refused = true;
        }
        if valid_still_served && no_cert_still_refused {
            return;
        }
        sleep(Duration::from_millis(200)).await;
    }
    panic!(
        "after a bad CA reload: valid certificate served={valid_still_served}, no-cert refused={no_cert_still_refused}"
    );
}

/// CA rotation that preserves the file's mtime must still be picked up
/// (cp -p, rsync -t, touch -r): reload compares contents.
#[tokio::test]
async fn client_ca_rotation_with_preserved_mtime_is_not_missed() {
    let ca = TestClientCa::generate();
    let client = ca.issue("example.com");
    let (certificate, rook, _upstream) = spawn_client_auth_rook(&ca).await;
    let new_ca = TestClientCa::generate();
    let new_client = new_ca.issue("example.com");

    // Preserve the mtime of the old CA file on the rotated content.
    let old_mtime = std::fs::metadata(&ca.cert_path)
        .and_then(|metadata| metadata.modified())
        .unwrap();
    std::fs::write(&ca.cert_path, std::fs::read(&new_ca.cert_path).unwrap()).unwrap();
    let stat = std::fs::File::open(&ca.cert_path).unwrap();
    stat.set_modified(old_mtime).unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let old_config = tls_client_config_with_client_cert(
            &[&certificate],
            TLS13_VERSIONS,
            &[b"http/1.1"],
            &client,
        );
        let mut old_stream = match timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", old_config),
        )
        .await
        .unwrap()
        {
            Ok(stream) => stream,
            Err(_) => panic!("handshake-level refusal of the old client is also acceptable"),
        };
        let _ = old_stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await;
        let mut old_body = Vec::new();
        let old_read = timeout(IO_TIMEOUT, old_stream.read_to_end(&mut old_body)).await;
        let old_refused = old_read.is_ok() && !old_body.starts_with(b"HTTP/");
        let new_config = tls_client_config_with_client_cert(
            &[&certificate],
            TLS13_VERSIONS,
            &[b"http/1.1"],
            &new_client,
        );
        // TLS 1.3 completes from the client's view before the server
        // checks the certificate, so send a request and assert it is
        // served — not just that the connect call succeeded. (Do not
        // use send_tls_http1: before the rotation the read surfaces
        // the server's refusal alert.)
        let new_stream = timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", new_config),
        )
        .await
        .unwrap();
        let new_served = if let Ok(mut stream) = new_stream {
            let _ = stream
                .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                .await;
            let mut body = Vec::new();
            let read = timeout(IO_TIMEOUT, stream.read_to_end(&mut body)).await;
            read.is_ok() && body.starts_with(b"HTTP/1.1 200")
        } else {
            false
        };
        if old_refused && new_served {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "CA rotation with a preserved mtime was missed within 15s"
        );
        sleep(Duration::from_millis(200)).await;
    }
}

/// Deny rules: a configured method+path block answers 403 before any
/// upstream contact, with its exception paths passing through. The
/// rule below is the rCommerce 2026-12-05 incident block verbatim —
/// this test is the parity regression for the Caddy-to-rook cutover.
#[tokio::test]
async fn deny_rules_match_the_legacy_api_block() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let server = spawn_rook_site(
        &[upstream],
        "",
        r#"deny = [{ methods = ["POST", "PUT", "PATCH"], paths = ["/api/v1/orders", "/api/v1/orders/", "/api/v1/payments", "/api/v1/payments/", "/api/v1/payments/*", "/api/v1/payment-methods", "/api/v1/payment-methods/", "/api/v1/webhooks/mock", "/api/v1/webhooks/mock/"], except_paths = ["/api/v1/payments/*/refund", "/api/v1/payments/*/refund/"] }]"#,
        "",
    )
    .await;
    async fn send(addr: SocketAddr, method: &str, path: &str) -> u16 {
        send_request(
            addr,
            &format!("{method} {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await
        .status
    }
    let addr = server.addr;
    // Every listed path, every listed method: 403.
    for path in [
        "/api/v1/orders",
        "/api/v1/orders/",
        "/api/v1/payments",
        "/api/v1/payments/",
        "/api/v1/payments/123",
        "/api/v1/payment-methods",
        "/api/v1/payment-methods/",
        "/api/v1/webhooks/mock",
        "/api/v1/webhooks/mock/",
    ] {
        for method in ["POST", "PUT", "PATCH"] {
            assert_eq!(
                send(addr, method, path).await,
                403,
                "{method} {path} must be denied"
            );
        }
    }
    // The refund exceptions pass through to the upstream (200), on the
    // same methods.
    for path in [
        "/api/v1/payments/123/refund",
        "/api/v1/payments/123/refund/",
    ] {
        assert_eq!(
            send(addr, "POST", path).await,
            200,
            "refund exception {path}"
        );
    }
    // GET is not a listed method: passes everywhere, including the
    // denied paths.
    assert_eq!(
        send(addr, "GET", "/api/v1/orders").await,
        200,
        "GET is not denied"
    );
    // Unlisted paths pass.
    assert_eq!(
        send(addr, "POST", "/api/v1/products").await,
        200,
        "unlisted path"
    );
    // Case variants are denied (Caddy path matching folds case; Maya's
    // acceptance probed these).
    for path in ["/api/v1/Orders", "/API/v1/orders", "/api/v1/Payments/x"] {
        assert_eq!(send(addr, "POST", path).await, 403, "case variant {path}");
    }
    // Dot-segment and encoded bypass forms never reach the matcher:
    // normalize_path refuses them (400), so they cannot slip past the
    // deny rule either.
    for path in [
        "/api/v1/payments/9/refund/../complete",
        "/api%2Fv1%2Forders",
        "/api/v1/payments/9/refund%2F..%2Fcomplete",
    ] {
        let status = send(addr, "POST", path).await;
        assert!(
            status == 400 || status == 403,
            "bypass form {path} -> {status}"
        );
        assert_ne!(status, 200, "bypass form {path} reached upstream");
    }
    // The refund exception matches case-insensitively too.
    assert_eq!(send(addr, "POST", "/api/v1/Payments/123/Refund").await, 200);
}

// ---- Config reload (SIGHUP) pins, rook-core#14 ----

/// Spawn a child rookd whose config file the test can rewrite before
/// sending SIGHUP. Returns the handle and the config path.
#[cfg(unix)]
async fn spawn_reload_child(
    upstream: SocketAddr,
    site_settings: &str,
) -> (ChildRook, std::path::PathBuf) {
    let addr = free_addr().await;
    let config_dir = tempfile::tempdir().unwrap();
    let config_path = config_dir.path().join("rookd.toml");
    std::fs::write(
        &config_path,
        rook_config_site(addr, &[upstream], "", site_settings, ""),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_rookd");
    let mut command = Command::new(binary);
    command.arg("--config").arg(&config_path);
    command
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (log_tx, logs) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = log_tx.send(line);
        }
    });
    (
        ChildRook {
            addr,
            child,
            logs,
            _config_dir: config_dir,
        },
        config_path,
    )
}

#[cfg(unix)]
async fn sighup(child: &ChildRook) {
    let status = Command::new("kill")
        .arg("-HUP")
        .arg(child.child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success(), "could not send SIGHUP");
}

/// A reload picks up a new deny rule without a restart, and the rest of
/// the site keeps serving.
#[cfg(unix)]
#[tokio::test]
async fn sighup_reload_applies_new_deny_rules_without_restart() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let (mut child, config_path) = spawn_reload_child(upstream, "").await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;
    let pid = child.child.id();

    let before = send_request(
        child.addr,
        "POST /blocked HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(before.status, 200, "no deny rule yet");

    std::fs::write(
        &config_path,
        rook_config_site(
            child.addr,
            &[upstream],
            "",
            r#"deny = [{ methods = ["POST"], paths = ["/blocked"] }]"#,
            "",
        ),
    )
    .unwrap();
    sighup(&child).await;
    wait_for_child_log(&mut child, "configuration reloaded").await;

    let denied = send_request(
        child.addr,
        "POST /blocked HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(denied.status, 403, "the reloaded deny rule must bite");
    let open = send_request(
        child.addr,
        "GET /open HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(open.status, 200, "the rest of the site keeps serving");
    assert_eq!(
        child.child.id(),
        pid,
        "the process never restarted for the reload"
    );
    assert!(child.child.try_wait().unwrap().is_none(), "still running");
}

/// Ben's granularity pin: a deny rule added by reload must apply to the
/// NEXT REQUEST on an already-open keep-alive connection — the snapshot
/// is per request, not per connection.
#[cfg(unix)]
#[tokio::test]
async fn sighup_deny_applies_on_the_same_keep_alive_connection() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let (mut child, config_path) = spawn_reload_child(upstream, "").await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;

    let mut stream = TcpStream::connect(child.addr).await.unwrap();
    stream
        .write_all(b"GET /blocked HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let first = read_response(&mut stream).await;
    assert_eq!(first.status, 200, "no deny rule yet");

    std::fs::write(
        &config_path,
        rook_config_site(
            child.addr,
            &[upstream],
            "",
            r#"deny = [{ methods = ["GET"], paths = ["/blocked"] }]"#,
            "",
        ),
    )
    .unwrap();
    sighup(&child).await;
    wait_for_child_log(&mut child, "configuration reloaded").await;

    stream
        .write_all(b"GET /blocked HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let second = read_response(&mut stream).await;
    assert_eq!(
        second.status, 403,
        "the SAME open connection must see the new deny rule"
    );
}

/// Structural server settings (limiter table sizes, upstream pool build,
/// strike exemptions…) are read once at startup: a reload changing one
/// must be refused by name, never silently keep the boot value.
#[cfg(unix)]
#[tokio::test]
async fn sighup_refuses_structural_server_changes() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let (mut child, config_path) = spawn_reload_child(upstream, "").await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;

    std::fs::write(
        &config_path,
        rook_config_site(child.addr, &[upstream], "max_connections = 99\n", "", ""),
    )
    .unwrap();
    sighup(&child).await;
    // Assert the SPECIFIC refusal group, not the bare "reload refused":
    // max_connections = 99 also cascades into the derived
    // upstream_pool_idle refusal, so the generic assertion survives a
    // deletion of the connection/tracking group (Ben's M1 mutant).
    wait_for_child_log(&mut child, "server connection/tracking table sizes").await;

    let after = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(after.status, 200, "the running config never left");
}

/// A config that does not parse fails the reload; the running config is
/// untouched and the process keeps serving.
#[cfg(unix)]
#[tokio::test]
async fn sighup_with_invalid_config_keeps_the_running_config() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let (mut child, config_path) = spawn_reload_child(upstream, "").await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;

    std::fs::write(&config_path, "this is not valid TOML [").unwrap();
    sighup(&child).await;
    wait_for_child_log(&mut child, "reload failed").await;

    let after = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(after.status, 200, "the running config never left");
    assert!(child.child.try_wait().unwrap().is_none(), "still running");
}

/// A reload touching a refuse-listed field is refused BY NAME and the
/// old listener keeps serving; nothing half-swaps.
#[cfg(unix)]
#[tokio::test]
async fn sighup_refuses_a_listen_change_by_name() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let (mut child, config_path) = spawn_reload_child(upstream, "").await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;

    // A throwaway listener holds the would-be address for the whole
    // test: a parallel test cannot bind it, and if the refusal broke
    // and rookd tried to bind it, the bind would fail loudly in its log.
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let other = held.local_addr().unwrap();
    std::fs::write(
        &config_path,
        rook_config_site(other, &[upstream], "", "", ""),
    )
    .unwrap();
    sighup(&child).await;
    // The refusal line names the refused field for the operator.
    wait_for_child_log(&mut child, "reload refused").await;

    let after = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(after.status, 200, "the original listener keeps serving");
    assert!(
        child.child.try_wait().unwrap().is_none(),
        "a refused reload never stops the process"
    );
}

// ---- HTTPS upstreams, rook-core#17 ----

/// A tiny CA: self-signed CA:TRUE root + leaf issuance via openssl.
struct TestCa {
    // Held for Drop: the tempdir must outlive every issuance.
    _directory: tempfile::TempDir,
    cert_pem: std::path::PathBuf,
    key_pem: std::path::PathBuf,
}

impl TestCa {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let cert_pem = directory.path().join("ca.pem");
        let key_pem = directory.path().join("ca.key");
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-days",
                "2",
                "-nodes",
                "-subj",
                "/CN=rook-test-ca",
            ])
            .arg("-addext")
            .arg("basicConstraints=critical,CA:TRUE")
            .arg("-keyout")
            .arg(&key_pem)
            .arg("-out")
            .arg(&cert_pem)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl CA failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self {
            _directory: directory,
            cert_pem,
            key_pem,
        }
    }

    /// Issue a leaf for `host` (DNS SAN). `expired` backdates validity.
    fn issue(&self, host: &str, expired: bool) -> TestCertificate {
        self.issue_with_san(&format!("DNS:{host}"), expired)
    }

    /// Issue a leaf for an IP literal (IP SAN) — the F3 pin shape.
    fn issue_ip(&self, ip: &str) -> TestCertificate {
        self.issue_with_san(&format!("IP:{ip}"), false)
    }

    fn issue_with_san(&self, san: &str, expired: bool) -> TestCertificate {
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("certificate.pem");
        let key_path = directory.path().join("key.pem");
        let csr_path = directory.path().join("request.csr");
        let output = std::process::Command::new("openssl")
            .args([
                "req", "-new", "-newkey", "rsa:2048", "-sha256", "-nodes", "-subj",
            ])
            .arg(format!("/CN={san}"))
            .arg("-addext")
            .arg(format!("subjectAltName={san}"))
            .arg("-keyout")
            .arg(&key_path)
            .arg("-out")
            .arg(&csr_path)
            .output()
            .unwrap();
        assert!(output.status.success(), "openssl CSR failed");
        let new_certs = directory.path().join("newcerts");
        std::fs::create_dir(&new_certs).unwrap();
        let index = directory.path().join("index.txt");
        let serial = directory.path().join("serial");
        std::fs::write(&index, "").unwrap();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        std::fs::write(&serial, format!("{:08X}\n", nanos)).unwrap();
        let ca_config = directory.path().join("ca.cnf");
        std::fs::write(
            &ca_config,
            format!(
                "[ ca ]\ndefault_ca = testca\n[ testca ]\ndatabase = {}\nnew_certs_dir = {}\nserial = {}\ndefault_md = sha256\ncopy_extensions = copy\npolicy = policy\n[ policy ]\ncommonName = supplied\n",
                index.display(),
                new_certs.display(),
                serial.display()
            ),
        )
        .unwrap();
        let mut args = vec![
            "ca".to_owned(),
            "-cert".to_owned(),
            self.cert_pem.display().to_string(),
            "-keyfile".to_owned(),
            self.key_pem.display().to_string(),
            "-in".to_owned(),
            csr_path.display().to_string(),
            "-out".to_owned(),
            cert_path.display().to_string(),
            "-config".to_owned(),
            ca_config.display().to_string(),
            "-batch".to_owned(),
        ];
        if expired {
            args.push("-startdate".to_owned());
            args.push("20200101000000Z".to_owned());
            args.push("-enddate".to_owned());
            args.push("20210101000000Z".to_owned());
        } else {
            args.push("-days".to_owned());
            args.push("1".to_owned());
        }
        let output = std::process::Command::new("openssl")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl issue failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let certificate = CertificateDer::from_pem_file(&cert_path).unwrap();
        TestCertificate {
            _directory: directory,
            cert_path,
            key_path,
            certificate,
        }
    }
}

/// A TLS-terminating test upstream: answers every request with a fixed
/// 200. `tls12_only` caps the server at TLS 1.2.
async fn spawn_tls_upstream(
    cert: &TestCertificate,
    tls12_only: bool,
    bind: Option<SocketAddr>,
) -> (SocketAddr, TaskGuard) {
    use rustls::pki_types::pem::PemObject;
    let certs = vec![cert.certificate.clone()];
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&cert.key_path).unwrap();
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    // A rebind after an abort races the runtime's task teardown — retry.
    let bind = bind.unwrap_or_else(free_addr_sync);
    let mut listener = None;
    for _ in 0..20 {
        match TcpListener::bind(bind).await {
            Ok(bound) => {
                listener = Some(bound);
                break;
            }
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
    let listener = listener.expect("TLS upstream could not bind");
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if tokio::io::AsyncReadExt::read(&mut stream, &mut byte)
                        .await
                        .unwrap_or(0)
                        == 0
                    {
                        return;
                    }
                    head.push(byte[0]);
                    if head.len() > 8192 {
                        return;
                    }
                }
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
            });
        }
    });
    (addr, TaskGuard(task))
}

fn free_addr_sync() -> SocketAddr {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

/// rookd config for a site proxying to one https upstream.
fn https_upstream_config(
    addr: SocketAddr,
    upstream: SocketAddr,
    upstream_tls_settings: &str,
) -> String {
    format!(
        r#"
[server]
listen = "{addr}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[[sites]]
hosts = ["example.com"]

[[sites.routes]]
prefix = "/"
upstreams = ["https://{upstream}"]
{upstream_tls_settings}
"#
    )
}

async fn spawn_rook_https(upstream: SocketAddr, upstream_tls_settings: &str) -> RookServer {
    for _ in 0..5 {
        let addr = free_addr().await;
        let input = https_upstream_config(addr, upstream, upstream_tls_settings);
        let config = Config::parse(&input).unwrap();
        let task = tokio::spawn(async move {
            server::run(
                config,
                std::path::PathBuf::from("rookd.toml"),
                String::new(),
            )
            .await
            .unwrap();
        });
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            if task.is_finished() {
                let _ = task.await;
                break;
            }
            if let Ok(Ok(stream)) =
                timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
            {
                drop(stream);
                return RookServer {
                    addr,
                    _task: TaskGuard(task),
                };
            }
            if Instant::now() >= deadline {
                task.abort();
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    }
    panic!("rookd failed to start for https-upstream test");
}

/// A TLS-wrapped WebSocket upstream: completes the TLS handshake with
/// `cert`, then behaves like the accept-echo family — computes the
/// Sec-WebSocket-Accept for whatever key arrives, reads CLIENT_BYTES,
/// answers UPSTREAM_BYTES.
async fn spawn_tls_ws_echo_upstream(
    cert: &TestCertificate,
) -> (SocketAddr, oneshot::Receiver<RequestHead>, TaskGuard) {
    use rustls::pki_types::pem::PemObject;
    let certs = vec![cert.certificate.clone()];
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&cert.key_path).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (request_tx, request_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        use base64::Engine;
        use sha1::Digest;
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let (head, _) = read_head(&mut stream).await;
        let request = parse_request(head);
        let key = request.header_values("sec-websocket-key")[0].to_owned();
        request_tx.send(request).unwrap();
        let mut digest = sha1::Sha1::new();
        digest.update(key.as_bytes());
        digest.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = base64::engine::general_purpose::STANDARD.encode(digest.finalize());
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        let mut received = vec![0; CLIENT_BYTES.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, CLIENT_BYTES);
        stream.write_all(UPSTREAM_BYTES).await.unwrap();
    });
    (addr, request_rx, TaskGuard(task))
}

/// rookd config for a WebSocket route to one https upstream.
fn wss_upstream_config(
    addr: SocketAddr,
    upstream: SocketAddr,
    upstream_tls_settings: &str,
) -> String {
    https_upstream_config(addr, upstream, upstream_tls_settings).replace(
        &format!("upstreams = [\"https://{upstream}\"]"),
        &format!("upstreams = [\"https://{upstream}\"]\nwebsocket = true"),
    )
}

async fn spawn_rook_wss(upstream: SocketAddr, upstream_tls_settings: &str) -> RookServer {
    for _ in 0..5 {
        let addr = free_addr().await;
        let input = wss_upstream_config(addr, upstream, upstream_tls_settings);
        let config = Config::parse(&input).unwrap_or_else(|e| panic!("{e:?}\n{input}"));
        let task = tokio::spawn(async move {
            server::run(
                config,
                std::path::PathBuf::from("rookd.toml"),
                String::new(),
            )
            .await
            .unwrap();
        });
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            if task.is_finished() {
                let _ = task.await;
                break;
            }
            if let Ok(Ok(stream)) =
                timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
            {
                drop(stream);
                return RookServer {
                    addr,
                    _task: TaskGuard(task),
                };
            }
            if Instant::now() >= deadline {
                task.abort();
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    }
    panic!("rookd failed to start for wss-upstream test");
}

#[tokio::test]
async fn websocket_tls_upstream_tunnels_bytes() {
    let ca = TestCa::new();
    let cert = ca.issue(BACKEND_NAME, false);
    let (upstream, request_rx, _guard) = spawn_tls_ws_echo_upstream(&cert).await;
    // IP-literal URL; server_name supplies the verification name.
    let server = spawn_rook_wss(upstream, &tls_settings(&ca, Some(BACKEND_NAME), false)).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    stream
        .write_all(websocket_request("/socket").as_bytes())
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(response.status, 101, "{}", response.raw_head);
    stream.write_all(CLIENT_BYTES).await.unwrap();
    let mut received = vec![0; UPSTREAM_BYTES.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut received))
        .await
        .expect("timed out reading tunneled upstream bytes over TLS")
        .unwrap();
    assert_eq!(received, UPSTREAM_BYTES);
    // The tunnel really terminated at the TLS upstream.
    let request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
    assert_eq!(request.header_values("sec-websocket-key"), [WEBSOCKET_KEY]);
}

/// A backend that accepts TCP and never speaks: the TLS handshake to
/// it must hit the connect timeout, not hold the tunnel open.
async fn spawn_blackhole_upstream() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Hold the socket open, never speak a byte; the task
                // guard's abort is what closes it.
                let _stream = stream;
                std::future::pending::<()>().await;
            });
        }
    });
    (addr, TaskGuard(task))
}

#[tokio::test]
async fn websocket_tls_upstream_hung_handshake_times_out() {
    let ca = TestCa::new();
    let (upstream, _guard) = spawn_blackhole_upstream().await;
    let started = Instant::now();
    let server = spawn_rook_wss(upstream, &tls_settings(&ca, Some(BACKEND_NAME), false)).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    stream
        .write_all(websocket_request("/socket").as_bytes())
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(response.status, 504, "{}", response.raw_head);
    // The connect timeout is 1s in this config: the answer must come
    // promptly, not after some unbounded handshake wait.
    assert!(
        started.elapsed() < IO_TIMEOUT,
        "hung TLS handshake held the tunnel {:?}",
        started.elapsed()
    );
}

/// A wildcard site serves its wildcard certificate to a one-label
/// subdomain over SNI and routes it; the bare domain and deeper names
/// match nothing.
#[tokio::test]
async fn wildcard_site_serves_cert_and_routes_one_label() {
    let certificate = TestCertificate::generate("*.example.com");
    let (upstream, _request_rx, _upstream_task) = spawn_capture_upstream(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned(),
    )
    .await;
    let rook = spawn_https_rook_hosts(upstream, &certificate, "", "", "*.example.com").await;

    // One label down: TLS resolves the wildcard cert (the trust store
    // holds only it, and the SAN must cover the SNI name), and the
    // request routes to the upstream.
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let mut stream = connect_tls(rook.https_addr, "www.example.com", config)
        .await
        .expect("wildcard cert must serve a one-label subdomain");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(response.status, 200, "{}", response.raw_head);
    assert_eq!(response.body, b"ok");

    // The bare domain is NOT covered by a wildcard.
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    assert!(
        connect_tls(rook.https_addr, "example.com", config)
            .await
            .is_err()
    );
    // Nor a deeper name.
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    assert!(
        connect_tls(rook.https_addr, "a.b.example.com", config)
            .await
            .is_err()
    );
    // A covered SNI with a bare-domain Host is refused too: the Host
    // routing lookup gets no wildcard match either (and would 421 on
    // the SNI/Host mismatch before that).
    let config = tls_client_config(&[&certificate], TLS13_VERSIONS, &[b"http/1.1"]);
    let mut stream = connect_tls(rook.https_addr, "www.example.com", config)
        .await
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(
        response.status == 404 || response.status == 421,
        "{}",
        response.raw_head
    );
}

#[tokio::test]
async fn websocket_tls_upstream_wrong_name_is_refused_no_fallback() {
    let ca = TestCa::new();
    // Chain verifies, hostname does not: no tunnel, no cleartext retry.
    let cert = ca.issue("other.test", false);
    let (upstream, _request_rx, _guard) = spawn_tls_ws_echo_upstream(&cert).await;
    let server = spawn_rook_wss(upstream, &tls_settings(&ca, Some(BACKEND_NAME), false)).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    stream
        .write_all(websocket_request("/socket").as_bytes())
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert_eq!(response.status, 502, "{}", response.raw_head);
}

const BACKEND_NAME: &str = "backend.test";

fn tls_settings(ca: &TestCa, server_name: Option<&str>, tls12: bool) -> String {
    let server_name = server_name
        .map(|name| format!("server_name = \"{name}\"\n"))
        .unwrap_or_default();
    format!(
        "[sites.routes.upstream_tls]\nca_file = \"{}\"\n{server_name}tls12 = {tls12}\n",
        ca.cert_pem.display()
    )
}

#[tokio::test]
async fn https_upstream_serves_through_with_custom_ca() {
    let ca = TestCa::new();
    let cert = ca.issue(BACKEND_NAME, false);
    let (upstream, _guard) = spawn_tls_upstream(&cert, false, None).await;
    // IP-literal URL; server_name supplies the verification name (the
    // designed shape for backends whose cert name isn't the URL host).
    let server = spawn_rook_https(upstream, &tls_settings(&ca, Some(BACKEND_NAME), false)).await;
    let response = send_request(
        server.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200, "verified TLS upstream must proxy");
    assert_eq!(response.body, b"ok");
}

#[tokio::test]
async fn https_upstream_wrong_name_is_refused_no_fallback() {
    let ca = TestCa::new();
    // The cert is for a DIFFERENT name than server_name claims: chain
    // verifies, hostname does not. No silent pass, no plaintext retry.
    let cert = ca.issue("other.test", false);
    let (upstream, _guard) = spawn_tls_upstream(&cert, false, None).await;
    let server = spawn_rook_https(upstream, &tls_settings(&ca, Some(BACKEND_NAME), false)).await;
    let response = send_request(
        server.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 502, "wrong certificate name must 502");
}

#[tokio::test]
async fn https_upstream_without_ca_file_is_refused() {
    // A private CA is not in the public roots: no ca_file, no trust.
    let ca = TestCa::new();
    let cert = ca.issue(BACKEND_NAME, false);
    let (upstream, _guard) = spawn_tls_upstream(&cert, false, None).await;
    let server = spawn_rook_https(
        upstream,
        &format!("[sites.routes.upstream_tls]\nserver_name = \"{BACKEND_NAME}\"\n"),
    )
    .await;
    let response = send_request(
        server.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 502, "an untrusted upstream CA must 502");
}

#[tokio::test]
async fn https_upstream_cross_ca_certificate_is_refused() {
    // Ben's scoping pin: the route trusts CA A; the upstream presents a
    // cert from CA B. Trust must not leak across upstreams.
    let ca_a = TestCa::new();
    let ca_b = TestCa::new();
    let cert_b = ca_b.issue(BACKEND_NAME, false);
    let (upstream, _guard) = spawn_tls_upstream(&cert_b, false, None).await;
    let server = spawn_rook_https(upstream, &tls_settings(&ca_a, Some(BACKEND_NAME), false)).await;
    let response = send_request(
        server.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response.status, 502,
        "another upstream's CA must not verify here"
    );
}

#[tokio::test]
async fn https_upstream_expired_certificate_is_refused() {
    let ca = TestCa::new();
    let cert = ca.issue(BACKEND_NAME, true);
    let (upstream, _guard) = spawn_tls_upstream(&cert, false, None).await;
    let server = spawn_rook_https(upstream, &tls_settings(&ca, Some(BACKEND_NAME), false)).await;
    let response = send_request(
        server.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response.status, 502,
        "an expired upstream certificate must 502"
    );
}

#[tokio::test]
async fn https_upstream_tls13_default_and_tls12_opt_in() {
    let ca = TestCa::new();
    let cert = ca.issue(BACKEND_NAME, false);
    let (upstream, _guard) = spawn_tls_upstream(&cert, true, None).await; // 1.2-only server

    // Default (1.3-only) must refuse the 1.2-only upstream...
    let strict = spawn_rook_https(upstream, &tls_settings(&ca, Some(BACKEND_NAME), false)).await;
    let response = send_request(
        strict.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response.status, 502,
        "TLS 1.2-only upstream vs 1.3-only default must 502"
    );
    drop(strict);

    // ...and the explicit compat opt-in serves.
    let compat = spawn_rook_https(upstream, &tls_settings(&ca, Some(BACKEND_NAME), true)).await;
    let response = send_request(
        compat.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(response.status, 200, "tls12 = true opts into 1.2");
}

/// A ca_file swap rides the config reload: old view trusts the old CA,
/// reloaded view trusts the new one — no restart.
#[cfg(unix)]
#[tokio::test]
async fn sighup_reload_swaps_upstream_ca() {
    let ca_a = TestCa::new();
    let ca_b = TestCa::new();
    let cert_a = ca_a.issue(BACKEND_NAME, false);
    let cert_b = ca_b.issue(BACKEND_NAME, false);
    let upstream_addr = free_addr().await;
    let (addr_a, guard_a) = spawn_tls_upstream(&cert_a, false, Some(upstream_addr)).await;
    debug_assert_eq!(addr_a, upstream_addr);

    let listen = free_addr().await;
    let config_dir = tempfile::tempdir().unwrap();
    let config_path = config_dir.path().join("rookd.toml");
    std::fs::write(
        &config_path,
        https_upstream_config(
            listen,
            upstream_addr,
            &tls_settings(&ca_a, Some(BACKEND_NAME), false),
        ),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_rookd");
    let mut command = Command::new(binary);
    command.arg("--config").arg(&config_path);
    command
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child_proc = command.spawn().unwrap();
    let stdout = child_proc.stdout.take().unwrap();
    let (log_tx, logs) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = log_tx.send(line);
        }
    });
    let mut child = ChildRook {
        addr: listen,
        child: child_proc,
        logs,
        _config_dir: config_dir,
    };
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;

    let ok = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(ok.status, 200, "CA A verifies before the reload");

    // Swap the upstream's certificate to CA B (same address)...
    drop(guard_a);
    let (_addr_b, _guard_b) = spawn_tls_upstream(&cert_b, false, Some(upstream_addr)).await;
    // ...the running view still trusts only CA A...
    let stale = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(stale.status, 502, "CA B is untrusted before the reload");
    // ...and after the reload swaps the ca_file, it verifies.
    std::fs::write(
        &config_path,
        https_upstream_config(
            listen,
            upstream_addr,
            &tls_settings(&ca_b, Some(BACKEND_NAME), false),
        ),
    )
    .unwrap();
    sighup(&child).await;
    wait_for_child_log(&mut child, "configuration reloaded").await;
    let reloaded = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(reloaded.status, 200, "the reloaded view trusts CA B");
}

// F1: TWO-upstream cross-CA scoping. Route one trusts CA A; route two trusts
// ONLY CA B, and its upstream presents a cert minted by CA A. Trust must not
// leak across upstreams (a single-route cross-CA pin passes even with a
// global root store).
#[tokio::test]
async fn https_upstream_ca_scoping_two_upstreams() {
    let ca_a = TestCa::new();
    let ca_b = TestCa::new();
    let cert_a = ca_a.issue(BACKEND_NAME, false);
    let (up1, _g1) = spawn_tls_upstream(&cert_a, false, None).await;
    // Upstream 2 presents a cert minted by CA A, but its route trusts ONLY ca_file B.
    let cert_cross = ca_a.issue("other-backend.test", false);
    let (up2, _g2) = spawn_tls_upstream(&cert_cross, false, None).await;
    let addr = free_addr().await;
    let input = format!(
        r#"
[server]
listen = "{addr}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[[sites]]
hosts = ["example.com"]

[[sites.routes]]
prefix = "/one"
upstreams = ["https://{up1}"]
[sites.routes.upstream_tls]
ca_file = "{ca_a}"
server_name = "{BACKEND_NAME}"

[[sites.routes]]
prefix = "/two"
upstreams = ["https://{up2}"]
[sites.routes.upstream_tls]
ca_file = "{ca_b}"
server_name = "other-backend.test"
"#,
        ca_a = ca_a.cert_pem.display(),
        ca_b = ca_b.cert_pem.display(),
    );
    let config = Config::parse(&input).unwrap();
    let task = tokio::spawn(async move {
        server::run(
            config,
            std::path::PathBuf::from("rookd.toml"),
            String::new(),
        )
        .await
        .unwrap();
    });
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        if let Ok(Ok(stream)) = timeout(Duration::from_millis(50), TcpStream::connect(addr)).await {
            drop(stream);
            break;
        }
        assert!(Instant::now() < deadline, "rookd did not start");
        sleep(Duration::from_millis(10)).await;
    }
    let _guard = TaskGuard(task);
    let ok = send_request(
        addr,
        "GET /one HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(ok.status, 200, "route one trusts CA A and must serve");
    let cross = send_request(
        addr,
        "GET /two HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        cross.status, 502,
        "CA A trusted on route one must NOT verify route two's upstream"
    );
}

// F2: ca_file goes bad on disk -> SIGHUP must fail the WHOLE reload and the
// OLD view must keep serving (design point 4; load-time validation unit pin
// alone does not exercise the reload path).
#[cfg(unix)]
#[tokio::test]
async fn sighup_bad_ca_file_keeps_old_view() {
    let ca = TestCa::new();
    let cert = ca.issue(BACKEND_NAME, false);
    let (upstream, _guard) = spawn_tls_upstream(&cert, false, None).await;
    let listen = free_addr().await;
    let config_dir = tempfile::tempdir().unwrap();
    let config_path = config_dir.path().join("rookd.toml");
    std::fs::write(
        &config_path,
        https_upstream_config(
            listen,
            upstream,
            &tls_settings(&ca, Some(BACKEND_NAME), false),
        ),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_rookd");
    let mut command = Command::new(binary);
    command.arg("--config").arg(&config_path);
    command
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child_proc = command.spawn().unwrap();
    let stdout = child_proc.stdout.take().unwrap();
    let (log_tx, logs) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = log_tx.send(line);
        }
    });
    let mut child = ChildRook {
        addr: listen,
        child: child_proc,
        logs,
        _config_dir: config_dir,
    };
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;
    let ok = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(ok.status, 200, "CA verifies before corruption");
    std::fs::write(&ca.cert_pem, "this is not PEM").unwrap();
    sighup(&child).await;
    wait_for_child_log(&mut child, "reload failed; running config unchanged").await;
    let after = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        after.status, 200,
        "old view must keep serving through the failed reload"
    );
}

// F3: an IPv6-literal upstream URL with NO server_name verifies against the
// certificate's IP SAN — Uri::host keeps the brackets, the connector strips
// them before ServerName::try_from (pki-types rejects bracketed literals).
#[tokio::test]
async fn https_upstream_ipv6_literal_verifies_ip_san() {
    let ca = TestCa::new();
    let cert = ca.issue_ip("::1");
    let (upstream, _guard) =
        spawn_tls_upstream(&cert, false, Some("[::1]:0".parse().unwrap())).await;
    // URL host is [::1]; no server_name: the bare ::1 must be verified
    // against the IP SAN.
    let settings = format!(
        "[sites.routes.upstream_tls]\nca_file = \"{}\"\n",
        ca.cert_pem.display()
    );
    let server = spawn_rook_https(upstream, &settings).await;
    let response = send_request(
        server.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        response.status, 200,
        "IP-literal upstream must verify against the IP SAN"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_refuses_max_header_bytes_change() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let (mut child, config_path) = spawn_reload_child(upstream, "").await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;
    std::fs::write(
        &config_path,
        rook_config_site(
            child.addr,
            &[upstream],
            "max_header_bytes = 16384\n",
            "",
            "",
        ),
    )
    .unwrap();
    sighup(&child).await;
    // Assert the SPECIFIC refusal reason, not just "reload refused".
    wait_for_child_log(&mut child, "server header framing limits").await;
    let after = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(after.status, 200, "the running config never left");
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_refuses_header_read_timeout_change() {
    let (upstream, _guard) = spawn_identity_upstream("ok").await;
    let (mut child, config_path) = spawn_reload_child(upstream, "").await;
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;
    std::fs::write(
        &config_path,
        rook_config_site(child.addr, &[upstream], "header_read_timeout = 5\n", "", ""),
    )
    .unwrap();
    sighup(&child).await;
    wait_for_child_log(&mut child, "server header framing limits").await;
    let after = send_request(
        child.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(after.status, 200, "the running config never left");
}

// ---- Upstream health checks, rook-core#15 ----

/// An upstream that always answers the same status.
async fn spawn_status_upstream(status: u16) -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_head(&mut stream).await;
            let response =
                format!("HTTP/1.1 {status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nko");
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    (addr, TaskGuard(task))
}

/// An address nothing listens on.
async fn dead_addr() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

const GET: &str = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";

/// Passive marking: a connect-class failure marks the upstream down and
/// later requests skip it (#15).
#[tokio::test]
async fn passive_marking_skips_a_dead_upstream() {
    let dead = dead_addr().await;
    let (live, _guard) = spawn_identity_upstream("live").await;
    let server = spawn_rook(&[dead, live], "", "").await;
    // Requests hit dead and live in turn until the first dead attempt
    // fails and marks it down...
    let mut saw_failure = false;
    for _ in 0..6 {
        if send_request(server.addr, GET).await.status == 503 {
            saw_failure = true;
            break;
        }
    }
    assert!(saw_failure, "the dead upstream must fail a request once");
    // ...then every request rides the live one for the cooldown (5s
    // default — comfortably longer than this loop).
    for _ in 0..4 {
        let response = send_request(server.addr, GET).await;
        assert_eq!(response.status, 200, "marked-down upstream must be skipped");
        assert_eq!(response.body, b"live");
    }
}

/// Fail-open: the ONLY upstream marked down is still tried — a health
/// blind spot must never blackhole a site (#15).
#[tokio::test]
async fn all_down_still_attempts_the_upstream() {
    let dead = dead_addr().await;
    let server = spawn_rook(&[dead], "", "").await;
    // First request marks it down (503 = connect failure); the second
    // must still attempt it — same 503, not a health-gate error.
    assert_eq!(send_request(server.addr, GET).await.status, 503);
    assert_eq!(send_request(server.addr, GET).await.status, 503);
}

/// Fail-open never relaxes verification (Ben #2): a marked-down https
/// upstream with a bad certificate is still tried, and still 502s.
#[tokio::test]
async fn fail_open_never_relaxes_tls_verification() {
    let ca = TestCa::new();
    let cert = ca.issue("other.test", false); // wrong name for BACKEND_NAME
    let (upstream, _guard) = spawn_tls_upstream(&cert, false, None).await;
    let server = spawn_rook_https(upstream, &tls_settings(&ca, Some(BACKEND_NAME), false)).await;
    // First request fails verification and marks the upstream down...
    assert_eq!(send_request(server.addr, GET).await.status, 502);
    // ...and the fail-open retry verifies exactly the same.
    assert_eq!(send_request(server.addr, GET).await.status, 502);
}

/// A 500 is not a health signal (Ben #3): an upstream that answers —
/// even with a server error — is never marked down.
#[tokio::test]
async fn server_errors_do_not_mark_an_upstream_down() {
    let (erroring, _g1) = spawn_status_upstream(500).await;
    let (healthy, _g2) = spawn_identity_upstream("b").await;
    let server = spawn_rook(&[erroring, healthy], "", "").await;
    let mut five_hundreds = 0;
    let mut two_hundreds = 0;
    for _ in 0..8 {
        match send_request(server.addr, GET).await.status {
            500 => five_hundreds += 1,
            200 => two_hundreds += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert!(
        five_hundreds >= 3 && two_hundreds >= 3,
        "round robin must keep visiting the 500-ing upstream ({five_hundreds}x500, {two_hundreds}x200)"
    );
}

/// Active probing revives an upstream WITHOUT a failed request first:
/// with a long passive cooldown, only a probe can bring it back (#15).
#[tokio::test]
async fn active_probing_revives_a_recovered_upstream() {
    let addr = dead_addr().await;
    let server = spawn_rook(
        &[addr],
        "health.interval = 2\nhealth.timeout = 1\nhealth.cooldown = 60\n",
        "",
    )
    .await;
    assert_eq!(send_request(server.addr, GET).await.status, 503);
    // Revive the upstream on the same address; cooldown (60s) is far
    // beyond the test window, so passive expiry cannot explain recovery.
    let listener = TcpListener::bind(addr).await.unwrap();
    let revive = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_head(&mut stream).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nback")
                .await;
        }
    });
    let _revive = TaskGuard(revive);
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let response = send_request(server.addr, GET).await;
        if response.status == 200 {
            assert_eq!(response.body, b"back");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "probe never marked the upstream up"
        );
        sleep(Duration::from_millis(500)).await;
    }
}

/// The probe VERIFIES (Ben #1): an https upstream with a wrong-name
/// certificate is probed DOWN (never "dialed up"), and a private-CA
/// upstream probes UP via the route's ca_file. Observed through the
/// metrics endpoint, not the request path — the probe itself is under
/// test.
#[tokio::test]
async fn https_probe_verifies_never_just_dials() {
    let ca = TestCa::new();
    let good_cert = ca.issue(BACKEND_NAME, false);
    let bad_cert = ca.issue("other.test", false);
    let (good, _g1) = spawn_tls_upstream(&good_cert, false, None).await;
    let (bad, _g2) = spawn_tls_upstream(&bad_cert, false, None).await;
    let addr = free_addr().await;
    let metrics_addr = free_addr().await;
    let input = format!(
        r#"
[server]
listen = "{addr}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[server.health]
interval = 2
timeout = 1

[metrics]
enabled = true
listen = "{metrics_addr}"

[[sites]]
hosts = ["example.com"]

[[sites.routes]]
prefix = "/good"
upstreams = ["https://{good}"]
[sites.routes.upstream_tls]
ca_file = "{ca}"
server_name = "{BACKEND_NAME}"

[[sites.routes]]
prefix = "/bad"
upstreams = ["https://{bad}"]
[sites.routes.upstream_tls]
ca_file = "{ca}"
server_name = "{BACKEND_NAME}"
"#,
        ca = ca.cert_pem.display(),
    );
    let config = Config::parse(&input).unwrap();
    let task = tokio::spawn(async move {
        server::run(
            config,
            std::path::PathBuf::from("rookd.toml"),
            String::new(),
        )
        .await
        .unwrap();
    });
    let _server = TaskGuard(task);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(stream) = TcpStream::connect(metrics_addr).await {
            drop(stream);
            break;
        }
        assert!(Instant::now() < deadline, "metrics endpoint never came up");
        sleep(Duration::from_millis(200)).await;
    }
    // Let at least two probe rounds land, then scrape (the metrics
    // endpoint answers GET /metrics only, on a loopback Host).
    const SCRAPE: &str = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    sleep(Duration::from_secs(5)).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let text = loop {
        let body = send_request(metrics_addr, SCRAPE).await;
        let text = String::from_utf8_lossy(&body.body).to_string();
        if text.contains("rook_upstream_healthy") {
            break text;
        }
        assert!(
            Instant::now() < deadline,
            "scrape never carried health metrics"
        );
        sleep(Duration::from_millis(300)).await;
    };
    let good_key = format!("https://{good}");
    let bad_key = format!("https://{bad}");
    assert!(
        text.contains(&format!(
            "rook_upstream_healthy{{upstream=\"{good_key}\"}} 1"
        )),
        "good upstream must probe UP: {text}"
    );
    assert!(
        text.contains(&format!(
            "rook_upstream_healthy{{upstream=\"{bad_key}\"}} 0"
        )),
        "wrong-name upstream must probe DOWN: {text}"
    );
    assert!(
        text.contains(&format!(
            "rook_upstream_probes_total{{upstream=\"{bad_key}\",result=\"failed\"}}"
        )),
        "the bad upstream must record failed probes: {text}"
    );
}

/// Health state rides a reload (Ben #4): a marked-down upstream stays
/// marked across a routine SIGHUP reload.
#[cfg(unix)]
#[tokio::test]
async fn sighup_reload_keeps_health_state() {
    let dead = dead_addr().await;
    let (live, _guard) = spawn_identity_upstream("live").await;
    let listen = free_addr().await;
    let config_dir = tempfile::tempdir().unwrap();
    let config_path = config_dir.path().join("rookd.toml");
    let write = |extra: &str| {
        format!(
            r#"
[server]
listen = "{listen}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1
health.cooldown = 60
{extra}

[[sites]]
hosts = ["example.com"]

[[sites.routes]]
prefix = "/"
upstreams = ["http://{dead}", "http://{live}"]
"#
        )
    };
    std::fs::write(&config_path, write("")).unwrap();
    let binary = env!("CARGO_BIN_EXE_rookd");
    let mut command = Command::new(binary);
    command.arg("--config").arg(&config_path);
    command
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child_proc = command.spawn().unwrap();
    let stdout = child_proc.stdout.take().unwrap();
    let (log_tx, logs) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = log_tx.send(line);
        }
    });
    let mut child = ChildRook {
        addr: listen,
        child: child_proc,
        logs,
        _config_dir: config_dir,
    };
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;
    // Mark the dead upstream (one failed request) — cooldown 60s.
    let mut saw_failure = false;
    for _ in 0..6 {
        if send_request(child.addr, GET).await.status == 503 {
            saw_failure = true;
            break;
        }
    }
    assert!(saw_failure, "the dead upstream must fail once");
    for _ in 0..2 {
        assert_eq!(send_request(child.addr, GET).await.status, 200);
    }
    // A routine reload (HSTS change only — a knob the template doesn't
    // already set) must NOT resurrect it.
    std::fs::write(&config_path, write("hsts_max_age = 31536000\n")).unwrap();
    sighup(&child).await;
    wait_for_child_log(&mut child, "configuration reloaded").await;
    for _ in 0..4 {
        let response = send_request(child.addr, GET).await;
        assert_eq!(
            response.status, 200,
            "a reload must not resurrect a marked-down upstream"
        );
    }
}

// F4: the probe reads the LIVE view's TLS policy (Ben #4). An https
// upstream probes UP under ca_file A; a reload swaps the route to ca_file B
// while the upstream still presents its CA-A cert, so the NEXT probes must
// mark it DOWN. Observed at the metrics endpoint — a probe that captured the
// boot policy (mutant ME) would keep it UP.
#[cfg(unix)]
#[tokio::test]
async fn sighup_probe_follows_live_ca_policy() {
    let ca_a = TestCa::new();
    let ca_b = TestCa::new();
    let cert_a = ca_a.issue(BACKEND_NAME, false);
    let (upstream, _guard) = spawn_tls_upstream(&cert_a, false, None).await;
    let listen = free_addr().await;
    let metrics_addr = free_addr().await;
    let config_dir = tempfile::tempdir().unwrap();
    let config_path = config_dir.path().join("rookd.toml");
    let write = |ca: &TestCa| {
        format!(
            r#"
[server]
listen = "{listen}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[server.health]
interval = 2
timeout = 1

[metrics]
enabled = true
listen = "{metrics_addr}"

[[sites]]
hosts = ["example.com"]

[[sites.routes]]
prefix = "/"
upstreams = ["https://{upstream}"]
[sites.routes.upstream_tls]
ca_file = "{ca}"
server_name = "{BACKEND_NAME}"
"#,
            ca = ca.cert_pem.display(),
        )
    };
    std::fs::write(&config_path, write(&ca_a)).unwrap();
    let binary = env!("CARGO_BIN_EXE_rookd");
    let mut command = Command::new(binary);
    command.arg("--config").arg(&config_path);
    command
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child_proc = command.spawn().unwrap();
    let stdout = child_proc.stdout.take().unwrap();
    let (log_tx, logs) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = log_tx.send(line);
        }
    });
    let mut child = ChildRook {
        addr: listen,
        child: child_proc,
        logs,
        _config_dir: config_dir,
    };
    wait_for_child_log(&mut child, "Rook HTTP is listening").await;
    const SCRAPE: &str = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let key = format!("https://{upstream}");
    let scrape_healthy = |addr: SocketAddr| async move {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let body = send_request(addr, SCRAPE).await;
            let text = String::from_utf8_lossy(&body.body).to_string();
            if text.contains("rook_upstream_healthy") {
                return text;
            }
            assert!(Instant::now() < deadline, "no health metrics");
            sleep(Duration::from_millis(300)).await;
        }
    };
    // Under ca_file A the CA-A cert verifies: probe UP.
    sleep(Duration::from_secs(5)).await;
    let before = scrape_healthy(metrics_addr).await;
    assert!(
        before.contains(&format!("rook_upstream_healthy{{upstream=\"{key}\"}} 1")),
        "probe must be UP under ca_file A: {before}"
    );
    // Reload to ca_file B; the upstream still presents its CA-A cert.
    std::fs::write(&config_path, write(&ca_b)).unwrap();
    sighup(&child).await;
    wait_for_child_log(&mut child, "configuration reloaded").await;
    sleep(Duration::from_secs(5)).await;
    let after = scrape_healthy(metrics_addr).await;
    assert!(
        after.contains(&format!("rook_upstream_healthy{{upstream=\"{key}\"}} 0")),
        "probe must follow the live ca_file B and mark the CA-A cert DOWN: {after}"
    );
}

/// WebSocket over HTTP/2 (RFC 8441 extended CONNECT, #16): the
/// downstream is a `:protocol = "websocket"` CONNECT stream; the
/// upstream stays a classic h1 Upgrade; per-stream leases cap
/// concurrency per connection and server-wide.
mod ws_h2 {
    use super::*;

    /// A spawned rook with TLS (h2 via ALPN) and caller-chosen route
    /// settings, on the WS echo/hold upstream family.
    async fn spawn_ws_h2_rook(
        upstream: SocketAddr,
        certificate: &TestCertificate,
        site_settings: &str,
        route_settings: &str,
    ) -> HttpsRook {
        let http_addr = free_addr().await;
        let https_addr = free_addr().await;
        let settings = format!("https_listen = \"{https_addr}\"\n");
        let input = rook_config_site(http_addr, &[upstream], &settings, "", route_settings)
            .replace(
                "hosts = [\"example.com\"]",
                &format!(
                    "hosts = [\"example.com\"]\ntls_cert = \"{}\"\ntls_key = \"{}\"\n{site_settings}",
                    certificate.cert_path.display(),
                    certificate.key_path.display()
                ),
            );
        spawn_ws_h2_rook_input(input, http_addr, https_addr).await
    }

    /// Spawn from a fully-formed config (used when the default
    /// http-upstream shape can't express the route, e.g. an https
    /// upstream).
    async fn spawn_ws_h2_rook_input(
        input: String,
        http_addr: SocketAddr,
        https_addr: SocketAddr,
    ) -> HttpsRook {
        let config = Config::parse(&input).unwrap();
        let task = tokio::spawn(async move {
            server::run(
                config,
                std::path::PathBuf::from("rookd.toml"),
                String::new(),
            )
            .await
            .unwrap();
        });
        for addr in [http_addr, https_addr] {
            let deadline = Instant::now() + IO_TIMEOUT;
            loop {
                assert!(
                    !task.is_finished(),
                    "Rook exited before listening on {addr}"
                );
                if let Ok(Ok(stream)) =
                    timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
                {
                    drop(stream);
                    break;
                }
                assert!(Instant::now() < deadline, "Rook did not listen on {addr}");
                sleep(Duration::from_millis(10)).await;
            }
        }
        HttpsRook {
            http_addr,
            https_addr,
            _task: TaskGuard(task),
        }
    }

    fn tls13_h2(certificate: &TestCertificate) -> Arc<ClientConfig> {
        super::tls_client_config(&[certificate], TLS13_VERSIONS, &[b"h2"])
    }

    struct H2Connection {
        client: h2::client::SendRequest<Bytes>,
        _task: TaskGuard,
    }

    async fn connect_h2(addr: SocketAddr, certificate: &TestCertificate) -> H2Connection {
        let stream = timeout(
            IO_TIMEOUT,
            connect_tls(addr, "example.com", tls13_h2(certificate)),
        )
        .await
        .expect("TLS handshake timed out")
        .unwrap();
        let (client, connection) = h2::client::handshake(stream).await.unwrap();
        let task = tokio::spawn(async move {
            connection.await.unwrap();
        });
        H2Connection {
            client,
            _task: TaskGuard(task),
        }
    }

    /// One extended-CONNECT attempt; the returned sender/receiver live
    /// only while the connection guard is held by the caller.
    async fn extended_connect(
        client: &mut h2::client::SendRequest<Bytes>,
        path: &str,
        protocol: Option<&'static str>,
    ) -> (http::Response<h2::RecvStream>, h2::SendStream<Bytes>) {
        let mut builder = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("https://example.com{path}"))
            .header("sec-websocket-version", "13");
        if let Some(protocol) = protocol {
            builder = builder.extension(h2::ext::Protocol::from_static(protocol));
        }
        let request = builder.body(()).unwrap();
        let (response, send) = client.send_request(request, false).unwrap();
        let response = timeout(IO_TIMEOUT, response)
            .await
            .expect("H2 response timed out")
            .unwrap();
        (response, send)
    }

    async fn recv_exact(body: &mut h2::RecvStream, expected: &[u8]) {
        let mut received = Vec::new();
        let deadline = Instant::now() + IO_TIMEOUT;
        while received.len() < expected.len() {
            let next = timeout(deadline - Instant::now(), body.data())
                .await
                .expect("H2 body read timed out")
                .expect("H2 body ended early")
                .unwrap();
            let _ = body.flow_control().release_capacity(next.len());
            received.extend_from_slice(&next);
        }
        assert_eq!(received, expected);
    }

    /// A WebSocket upstream that answers with the accept computed for
    /// the key IT was presented (unlike the canned fixture, which only
    /// matches the fixed h1 test key), then echoes one frame each way.
    async fn spawn_ws_accept_echo_upstream()
    -> (SocketAddr, oneshot::Receiver<RequestHead>, TaskGuard) {
        use base64::Engine;
        use sha1::Digest;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (request_tx, request_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (head, _) = read_head(&mut stream).await;
            let request = parse_request(head);
            let key = request.header_values("sec-websocket-key")[0].to_owned();
            request_tx.send(request).unwrap();
            let mut digest = sha1::Sha1::new();
            digest.update(key.as_bytes());
            digest.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let accept = base64::engine::general_purpose::STANDARD.encode(digest.finalize());
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            let mut received = vec![0; CLIENT_BYTES.len()];
            timeout(IO_TIMEOUT, stream.read_exact(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, CLIENT_BYTES);
            stream.write_all(UPSTREAM_BYTES).await.unwrap();
        });
        (addr, request_rx, TaskGuard(task))
    }

    /// Like the hold upstream, but computes the accept for the key
    /// each connection presents, so the H2 path's fresh-key check
    /// passes. Holds every accepted tunnel until the client goes away.
    async fn spawn_ws_accept_hold_upstream() -> (SocketAddr, TaskGuard) {
        use base64::Engine;
        use sha1::Digest;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.unwrap();
                        connections.spawn(async move {
                            let (head, _) = read_head(&mut stream).await;
                            let request = parse_request(head);
                            let key = request.header_values("sec-websocket-key")[0].to_owned();
                            let mut digest = sha1::Sha1::new();
                            digest.update(key.as_bytes());
                            digest.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                            let accept =
                                base64::engine::general_purpose::STANDARD.encode(digest.finalize());
                            let response = format!(
                                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                            );
                            stream.write_all(response.as_bytes()).await.unwrap();
                            let mut buffer = [0; 1024];
                            while let Ok(read) = stream.read(&mut buffer).await {
                                if read == 0 {
                                    break;
                                }
                            }
                        });
                    }
                    completed = connections.join_next(), if !connections.is_empty() => {
                        completed.unwrap().unwrap();
                    }
                }
            }
        });
        (addr, TaskGuard(task))
    }

    /// Bytes cross the H2 WebSocket both ways, and the upstream saw a
    /// classic h1 handshake aimed at the CONFIG route — never at a
    /// client-chosen authority.
    #[tokio::test]
    async fn extended_connect_tunnels_bytes_and_handshakes_h1_upstream() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, request_rx, _upstream_task) = spawn_ws_accept_echo_upstream().await;
        let rook = spawn_ws_h2_rook(upstream, &certificate, "", "websocket = true").await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        let (response, mut send) =
            extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 200);
        let mut recv = response.into_body();
        send.send_data(Bytes::from_static(CLIENT_BYTES), false)
            .unwrap();
        recv_exact(&mut recv, UPSTREAM_BYTES).await;

        let upstream_request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
        // The raw h1 conn speaks absolute-form (the same shape the h1
        // WebSocket path has always sent; RFC 7230 §5.3.2).
        assert_eq!(
            upstream_request.request_line,
            format!("GET http://{upstream}/ws HTTP/1.1")
        );
        assert_eq!(upstream_request.header_values("upgrade"), ["websocket"]);
        // A FRESH key: the H2 handshake carried none, and the accept
        // was verified against the one rook generated.
        let keys = upstream_request.header_values("sec-websocket-key");
        assert_eq!(keys.len(), 1);
        assert_ne!(keys[0], WEBSOCKET_KEY);
    }

    /// The H2 path TLS-wraps its upstream too: extended CONNECT to a
    /// route whose upstream is https terminates TLS at the backend
    /// before the h1 handshake leaves.
    #[tokio::test]
    async fn extended_connect_tls_upstream_tunnels_bytes() {
        let certificate = TestCertificate::generate("example.com");
        let ca = TestCa::new();
        let backend_cert = ca.issue(BACKEND_NAME, false);
        let (upstream, request_rx, _upstream_task) =
            super::spawn_tls_ws_echo_upstream(&backend_cert).await;
        let http_addr = free_addr().await;
        let https_addr = free_addr().await;
        let input = format!(
            r#"
[server]
listen = "{http_addr}"
https_listen = "{https_addr}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[[sites]]
hosts = ["example.com"]
tls_cert = "{cert}"
tls_key = "{key}"

[[sites.routes]]
prefix = "/"
upstreams = ["https://{upstream}"]
websocket = true

{upstream_tls}
"#,
            cert = certificate.cert_path.display(),
            key = certificate.key_path.display(),
            upstream_tls = tls_settings(&ca, Some(BACKEND_NAME), false),
        );
        let rook = spawn_ws_h2_rook_input(input, http_addr, https_addr).await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        let (response, mut send) =
            extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 200);
        let mut recv = response.into_body();
        send.send_data(Bytes::from_static(CLIENT_BYTES), false)
            .unwrap();
        recv_exact(&mut recv, UPSTREAM_BYTES).await;

        let upstream_request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
        // Absolute-form, with the https scheme the config named.
        assert_eq!(
            upstream_request.request_line,
            format!("GET https://{upstream}/ws HTTP/1.1")
        );
        assert_eq!(upstream_request.header_values("upgrade"), ["websocket"]);
    }

    /// The H2 path's TLS handshake to a hung backend times out too.
    #[tokio::test]
    async fn extended_connect_tls_upstream_hung_handshake_times_out() {
        let certificate = TestCertificate::generate("example.com");
        let ca = TestCa::new();
        let (upstream, _guard) = super::spawn_blackhole_upstream().await;
        let http_addr = free_addr().await;
        let https_addr = free_addr().await;
        let input = format!(
            r#"
[server]
listen = "{http_addr}"
https_listen = "{https_addr}"
header_read_timeout = 1
request_timeout = 2
upstream_connect_timeout = 1
idle_timeout = 1
websocket_idle_timeout = 2
websocket_max_lifetime = 5
shutdown_drain = 1

[[sites]]
hosts = ["example.com"]
tls_cert = "{cert}"
tls_key = "{key}"

[[sites.routes]]
prefix = "/"
upstreams = ["https://{upstream}"]
websocket = true

{upstream_tls}
"#,
            cert = certificate.cert_path.display(),
            key = certificate.key_path.display(),
            upstream_tls = tls_settings(&ca, Some(BACKEND_NAME), false),
        );
        let rook = spawn_ws_h2_rook_input(input, http_addr, https_addr).await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        let started = Instant::now();
        let (response, _send) =
            extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 504);
        assert!(
            started.elapsed() < IO_TIMEOUT,
            "hung TLS handshake held the H2 stream {:?}",
            started.elapsed()
        );
    }

    /// A route without `websocket = true` refuses the extended
    /// CONNECT; the refuse is counted under the h2 label.
    #[tokio::test]
    async fn extended_connect_refused_when_route_disallows_websocket() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, _guard) = spawn_websocket_hold_upstream().await;
        let rook = spawn_ws_h2_rook(upstream, &certificate, "", "").await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        let (response, _send) =
            extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 400);
    }

    /// CONNECT without `:protocol = "websocket"` — absent, wrong
    /// value, wrong case — is refused before any upstream dial, and a
    /// plain h1 CONNECT gets the same loud refusal.
    #[tokio::test]
    async fn non_websocket_connect_is_refused_before_routing() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, request_rx, _upstream_task) =
            spawn_websocket_upstream(WebSocketBehavior::Tunnel).await;
        let rook = spawn_ws_h2_rook(upstream, &certificate, "", "websocket = true").await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        for protocol in [None, Some("WEBSOCKET"), Some("WebSocket"), Some("http2")] {
            let (response, _send) = extended_connect(&mut connection.client, "/ws", protocol).await;
            assert_eq!(response.status(), 400, "protocol {protocol:?}");
        }
        // h1 CONNECT: no extended CONNECT exists on HTTP/1.1.
        let response = send_request(
            rook.http_addr,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(response.status, 400);
        // Nothing reached the upstream.
        assert!(
            timeout(Duration::from_millis(500), request_rx)
                .await
                .is_err()
        );
    }

    /// Deny rules run before the upgrade: a denied extended CONNECT
    /// gets 403 and the upstream is never dialed.
    #[tokio::test]
    async fn extended_connect_deny_rule_blocks_before_upgrade() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, request_rx, _upstream_task) =
            spawn_websocket_upstream(WebSocketBehavior::Tunnel).await;
        let rook = spawn_ws_h2_rook(
            upstream,
            &certificate,
            "deny = [{ methods = [\"CONNECT\"], paths = [\"/ws\"] }]",
            "websocket = true",
        )
        .await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        let (response, _send) =
            extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 403);
        assert!(
            timeout(Duration::from_millis(500), request_rx)
                .await
                .is_err()
        );
    }

    /// The normalized path is what the upstream sees: rook routes and
    /// authorises on the normalized form, so the upstream handshake
    /// must carry it too — never the raw one.
    #[tokio::test]
    async fn extended_connect_forwards_the_normalized_path() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, request_rx, _upstream_task) = spawn_ws_accept_echo_upstream().await;
        let rook = spawn_ws_h2_rook(upstream, &certificate, "", "websocket = true").await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        // %77 = 'w', %73 = 's': the client asks for /%77%73, rook
        // normalizes to /ws, and /ws is what reaches the upstream.
        let (response, mut send) =
            extended_connect(&mut connection.client, "/%77%73", Some("websocket")).await;
        assert_eq!(response.status(), 200);
        send.send_data(Bytes::from_static(CLIENT_BYTES), false)
            .unwrap();
        let upstream_request = timeout(IO_TIMEOUT, request_rx).await.unwrap().unwrap();
        assert_eq!(
            upstream_request.request_line,
            format!("GET http://{upstream}/ws HTTP/1.1")
        );
    }

    /// A silent H2 WebSocket dies at the idle timeout even while the
    /// CONNECTION is kept healthy with PINGs — PING frames are not
    /// stream traffic and never credit the idle timer. The connection
    /// itself must still be usable afterwards.
    #[tokio::test]
    async fn silent_stream_times_out_despite_connection_pings() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, _guard) = spawn_ws_accept_hold_upstream().await;
        let rook = spawn_ws_h2_rook(upstream, &certificate, "", "websocket = true").await;

        let stream = timeout(
            IO_TIMEOUT,
            connect_tls(rook.https_addr, "example.com", tls13_h2(&certificate)),
        )
        .await
        .expect("TLS handshake timed out")
        .unwrap();
        let (mut client, mut connection) = h2::client::handshake(stream).await.unwrap();
        let mut ping_pong = connection.ping_pong().expect("ping_pong already taken");
        let connection_task = tokio::spawn(async move {
            connection.await.unwrap();
        });
        let _connection_task = TaskGuard(connection_task);

        // Hold a completely silent WebSocket stream open.
        let (_response, _send) = extended_connect(&mut client, "/ws", Some("websocket")).await;
        assert_eq!(_response.status(), 200);
        let mut recv = _response.into_body();

        // Ping every 400 ms from a serial task (h2 allows one
        // outstanding ping at a time) until the server kills the
        // stream. The config's websocket_idle_timeout is 2s; PINGs
        // must not delay it past the test's own patience.
        let pinger = tokio::spawn(async move {
            loop {
                sleep(Duration::from_millis(400)).await;
                if ping_pong.ping(h2::Ping::opaque()).await.is_err() {
                    break;
                }
            }
        });
        let _pinger = TaskGuard(pinger);
        let started = Instant::now();
        let deadline = started + Duration::from_secs(10);
        let mut stream_dead = false;
        while Instant::now() < deadline {
            match timeout(deadline - Instant::now(), recv.data()).await {
                Ok(None) | Ok(Some(Err(_))) => {
                    stream_dead = true;
                    break;
                }
                Ok(Some(Ok(chunk))) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
                Err(_) => break,
            }
        }
        let elapsed = started.elapsed();
        assert!(
            stream_dead,
            "silent stream outlived 10s despite idle timeout of 2s"
        );
        assert!(
            elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(10),
            "stream died after {elapsed:?}, expected ~2s idle timeout"
        );

        // The connection itself is alive and serving: a new stream on
        // the same connection succeeds immediately.
        let (response, _send) = extended_connect(&mut client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 200);
    }

    /// An active H2 WebSocket dies at the max lifetime even while body
    /// bytes keep the idle timer reset — the lifetime cap is not
    /// buyable with traffic.
    #[tokio::test]
    async fn active_stream_dies_at_max_lifetime() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, _guard) = spawn_ws_accept_hold_upstream().await;
        let rook = spawn_ws_h2_rook(upstream, &certificate, "", "websocket = true").await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        let (response, mut send) =
            extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 200);
        let mut recv = response.into_body();

        // websocket_max_lifetime is 5s in the test config; feed a byte
        // every 500 ms so the idle timer never fires, and expect the
        // lifetime cap at ~5s.
        let started = Instant::now();
        let deadline = started + Duration::from_secs(10);
        let mut stream_dead = false;
        while Instant::now() < deadline {
            if send.send_data(Bytes::from_static(b"x"), false).is_err() {
                stream_dead = true;
                break;
            }
            match timeout(Duration::from_millis(500), recv.data()).await {
                Ok(None) | Ok(Some(Err(_))) => {
                    stream_dead = true;
                    break;
                }
                Ok(Some(Ok(chunk))) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
                Err(_) => {}
            }
        }
        let elapsed = started.elapsed();
        assert!(
            stream_dead,
            "active stream outlived 10s despite lifetime of 5s"
        );
        assert!(
            elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(10),
            "stream died after {elapsed:?}, expected ~5s max lifetime"
        );
    }

    /// Hop headers on an otherwise-valid CONNECT are refused. On h2
    /// the protocol layer strips them (RFC 7540 §8.1.2.2), so the
    /// reachable surface is h1: a CONNECT carrying the full WebSocket
    /// upgrade shape gets the same loud 400 as any other non-extended
    /// CONNECT, before routing and before any dial.
    #[tokio::test]
    async fn connect_with_hop_headers_is_refused() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, request_rx, _upstream_task) =
            spawn_websocket_upstream(WebSocketBehavior::Tunnel).await;
        let rook = spawn_ws_h2_rook(upstream, &certificate, "", "websocket = true").await;
        let response = send_request(
            rook.http_addr,
            "CONNECT /ws HTTP/1.1
Host: example.com
Connection: keep-alive, Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==

",
        )
        .await;
        assert_eq!(response.status, 400);
        assert!(
            timeout(Duration::from_millis(500), request_rx)
                .await
                .is_err()
        );
    }

    /// The H2 lease is per STREAM: eight concurrent WebSocket streams
    /// fit on one connection, the ninth is refused, and resetting a
    /// stream hands its slot back (RST_STREAM included).
    #[tokio::test]
    async fn per_stream_lease_caps_and_releases_on_reset() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, _guard) = spawn_ws_accept_hold_upstream().await;
        let rook = spawn_ws_h2_rook(upstream, &certificate, "", "websocket = true").await;
        let mut connection = connect_h2(rook.https_addr, &certificate).await;
        let mut held = Vec::new();
        for _ in 0..8 {
            let (response, send) =
                extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
            assert_eq!(response.status(), 200);
            held.push((response, send));
        }
        let (response, _send) =
            extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 429);

        // Reset one stream: its slot comes back, so the next attempt
        // succeeds. The release is asynchronous — poll briefly.
        let (_response, mut send) = held.pop().unwrap();
        send.send_reset(h2::Reason::CANCEL);
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            let (response, send) =
                extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
            if response.status() == 200 {
                held.push((response, send));
                break;
            }
            assert_eq!(response.status(), 429);
            assert!(Instant::now() < deadline, "reset stream's slot never freed");
            sleep(Duration::from_millis(25)).await;
        }
    }

    /// Upgrade attempts are counted per transport: a refused h2
    /// attempt lands in the h2 refuse slot, not the h1 one.
    #[tokio::test]
    async fn upgrade_metrics_carry_the_transport_label() {
        let certificate = TestCertificate::generate("example.com");
        let (upstream, _guard) = spawn_websocket_hold_upstream().await;
        let metrics = free_addr().await;
        let http_addr = free_addr().await;
        let https_addr = free_addr().await;
        let settings = format!(
            "https_listen = \"{https_addr}\"\n\n[metrics]\nenabled = true\nlisten = \"{metrics}\"\n"
        );
        let input = rook_config_site(http_addr, &[upstream], &settings, "", "").replace(
            "hosts = [\"example.com\"]",
            &format!(
                "hosts = [\"example.com\"]\ntls_cert = \"{}\"\ntls_key = \"{}\"",
                certificate.cert_path.display(),
                certificate.key_path.display()
            ),
        );
        let config = Config::parse(&input).unwrap();
        let task = tokio::spawn(async move {
            server::run(
                config,
                std::path::PathBuf::from("rookd.toml"),
                String::new(),
            )
            .await
            .unwrap();
        });
        for addr in [http_addr, https_addr, metrics] {
            let deadline = Instant::now() + IO_TIMEOUT;
            loop {
                assert!(!task.is_finished(), "Rook exited before listening");
                if let Ok(Ok(stream)) =
                    timeout(Duration::from_millis(50), TcpStream::connect(addr)).await
                {
                    drop(stream);
                    break;
                }
                assert!(Instant::now() < deadline, "Rook did not listen on {addr}");
                sleep(Duration::from_millis(10)).await;
            }
        }
        let _rook = HttpsRook {
            http_addr,
            https_addr,
            _task: TaskGuard(task),
        };
        let mut connection = connect_h2(https_addr, &certificate).await;
        let (response, _send) =
            extended_connect(&mut connection.client, "/ws", Some("websocket")).await;
        assert_eq!(response.status(), 400);
        assert_eq!(
            metric_value(
                metrics,
                "rook_websocket_upgrades_total{transport=\"h2\",result=\"refuse\"}"
            )
            .await,
            1
        );
        assert_eq!(
            metric_value(
                metrics,
                "rook_websocket_upgrades_total{transport=\"h1\",result=\"refuse\"}"
            )
            .await,
            0
        );
    }
}
