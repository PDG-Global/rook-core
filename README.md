# Rook

Rook is a security-first Rust HTTP reverse proxy and load balancer. The daemon and crate are named `rookd`.

**Status:** 1.0. Rook supports HTTP/1.1 plaintext, HTTP/1.1 and HTTP/2 over TLS, WebSockets over HTTP/1.1 and extended CONNECT over HTTP/2, HTTPS and secure WebSocket upstreams, supplied certificates with hot reload, and ACME HTTP-01 and Cloudflare DNS-01 issuance and renewal. Wildcard hosts and certificates are supported with DNS-01 or a supplied certificate. Let's Encrypt production issuance and forced reissuance have been exercised; the timed renewal trigger has not yet fired in production and will be observed in the first renewal window.

## Build and verify

Requires Rust 1.88 or later.

```sh
cargo build --release
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo audit
cargo deny check
```

The differential smuggling suite requires `caddy` on `PATH` for its comparison run. To run only the Rook assertions on a machine without Caddy, use `ROOK_DIFFERENTIAL_NO_CADDY=1 cargo test --test differential`; the output explicitly marks the Caddy half as skipped.

### Direct framing fuzzing

The dependency-free `framing-fuzz` target drives `FramingGuardIo` directly, including randomized read/write fragmentation and pending polls. It combines structured HTTP framing seeds with random bytes, truncation, mutation, and request splicing. Inputs are capped at 16 KiB, every poll loop has a finite budget, and pass-through output must remain an exact prefix of the input. The seed corpus covers CL+TE, duplicate and invalid Content-Length, non-exact Transfer-Encoding, chunk and trailer boundaries, keep-alive transitions, bare LF, and request-like headers inside bodies.

Run a campaign bounded by either 60 seconds or 250,000 iterations, whichever comes first:

```sh
cargo run --release --bin framing-fuzz -- --duration-seconds 60 --max-iterations 250000 --seed 1296421559844135539
```

The target prints the actual iteration count, elapsed time, case mix, and rejection count. Change `--seed` to explore another deterministic sequence; a failure prints the seed, iteration, case kind, and input needed to reproduce it.

Validate configuration and local certificate, key, blocklist, ACME trust, and state-directory permissions without opening listeners or contacting ACME:

```sh
rookd --config rookd.toml --check
```

Run with the default `./rookd.toml` or an explicit path:

```sh
rookd
rookd --config /usr/local/etc/rook/rookd.toml
```

Set `RUST_LOG` to adjust logging; the default is `info`. SIGINT and SIGTERM trigger bounded graceful draining.

## Minimal HTTP configuration

```toml
[server]
listen = "127.0.0.1:8080"

[[sites]]
hosts = ["example.com"]

[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1:9000"]
websocket = true
```

The complete development example is in `rookd.example.toml`.

## Supplied-certificate HTTPS configuration

```toml
[server]
listen = "0.0.0.0:80"
https_listen = "0.0.0.0:443"

[[sites]]
hosts = ["example.com"]
tls_cert = "/usr/local/etc/rook/example.com-cert.pem"
tls_key = "/usr/local/etc/rook/example.com-key.pem"

[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1:9000"]
websocket = true
```

Private keys must have no group or other permissions on Unix (mode `0600` or `0400`). RSA keys must be at least 2048 bits. Rook checks the certificate/key pair, uses TLS 1.3 unless TLS 1.2 is explicitly enabled, and has no default certificate for unknown SNI. Valid files are reloaded every two seconds; failed reloads keep the last valid certificate. An invalid or expired supplied pair leaves only that site's handshakes failing while other sites and ACME recovery continue. `--check` rejects the same files strictly.

## ACME configuration

```toml
[server]
listen = "0.0.0.0:80"
https_listen = "0.0.0.0:443"
blocklist_file = "/usr/local/etc/rook/blocked-hashes.txt"

[[sites]]
hosts = ["example.com"]

[sites.acme]
contact = "mailto:admin@example.com"
directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory"
state_dir = "./rookd-acme"
trusted_root = "/usr/local/etc/rook/isrg-root-x1.pem"
renew_before_days = 30

[[sites.routes]]
prefix = "/"
upstreams = ["http://127.0.0.1:9000"]
```

ACME orders cover only configured hosts and use HTTP-01 by default or DNS-01 when configured. Account credentials are stored in `state_dir/account.json`. Validated certificate/key pairs are staged in `state_dir/<first-host>/versions/<id>/` and published by atomically replacing the `<first-host>/current` symlink. Only the active version and one previous version are retained, and publication directories are fsynced. State directories use mode `0700` and files `0600` on Unix; existing directories with looser permissions are rejected. A supplied certificate/key pair is used only while no valid ACME pair exists. HTTP challenges are served before configured-host HTTP-to-HTTPS redirects. DNS-01 records settle for 30 seconds per authorization before validation and are deleted on success, failure and cancellation. Renewals use daily expiry and exact-SAN checks, a five-minute attempt deadline, and capped jittered backoff; failures keep the last valid certificate.

`rook_acme_renewal_consecutive_failures{host="..."}` counts consecutive renewal failures and resets to zero on success, so a fallback certificate cannot hide a broken renewal indefinitely. Page when any host remains above zero for 48 hours, well inside the default 30-day renewal window; an early warning at three consecutive attempts is also reasonable. Use elapsed time for the page because retry intervals are jittered.

The default directory is Let's Encrypt production. Use the staging URL above for tests. `trusted_root` is required and is the only root set used for that ACME connection. HTTPS upstreams always trust the compiled-in Mozilla roots; a route's `ca_file` adds roots and does not remove the public ones. The Cloudflare DNS provider uses the Mozilla roots unless its `ca_file` replaces them. Document how the ACME root file is updated when the CA changes roots.

## Configuration reference

### `[server]`

All fields are optional and have these defaults:

| Field | Default | Meaning |
| --- | --- | --- |
| `listen` | `"0.0.0.0:80"` | HTTP/1.1 listener socket address. |
| `https_listen` | disabled | HTTPS listener with HTTP/1.1 and HTTP/2 ALPN. |
| `allow_tls12` | `false` | Enables TLS 1.2 as the only fallback; TLS 1.3 remains default. |
| `hsts_max_age` | `31536000` | HSTS max-age in seconds; `0` disables HSTS. |
| `hsts_include_subdomains` | `false` | Adds `includeSubDomains` to HSTS. |
| `hsts_preload` | `false` | Adds `preload`; requires subdomains and a one-year max-age. |
| `blocklist_file` | disabled | Runtime certificate/public-key SHA-256 blocklist. |
| `max_connections` | `4096` | Maximum simultaneous client connections. |
| `max_connections_per_ip` | `256` | Maximum connections per IPv4 address or IPv6 /64. |
| `max_connections_per_upstream` | `1024` | Maximum in-flight requests or WebSocket tunnels per configured upstream. |
| `max_upstream_per_ip` | `64` | Maximum in-flight upstream slots per verified client IP. |
| `max_tracked_clients` | `10000` | Bound for connection and rate-limit tables. |
| `requests_per_second` | `100` | Default sustained request rate per client and route. |
| `request_burst` | `200` | Default request burst; must be at least the sustained rate. |
| `max_header_bytes` | `32768` | HTTP header buffer limit, from 8192 through 16777216 bytes. |
| `max_request_body_bytes` | `1048576` | Maximum streamed request body size. |
| `header_read_timeout` | `10` | Seconds allowed for first bytes, headers, and TLS handshakes. |
| `request_timeout` | `30` | Seconds allowed for upstream response headers after the request body has been sent. |
| `upstream_connect_timeout` | `5` | Seconds allowed to connect to an upstream. |
| `idle_timeout` | `60` | Seconds without body progress or connection writes before closing. |
| `websocket_idle_timeout` | `300` | Seconds without WebSocket traffic before closing. |
| `websocket_max_lifetime` | `3600` | Maximum WebSocket tunnel lifetime in seconds. |
| `shutdown_drain` | `15` | Seconds allowed for graceful connection and tunnel draining. |
| `trusted_proxies` | `[]` | CIDRs of proxies we run, whose `X-Forwarded-For` Rook believes. |
| `cloudflare_ranges` | `[]` | Cloudflare edge CIDRs — the only peers permitted to supply `CF-Connecting-IP`; also trusted for `X-Forwarded-For`. |

Unknown fields are rejected. Durations are integer seconds and all limits/timeouts must be nonzero except `hsts_max_age`, which may be zero.

### `[[sites]]`

- `hosts` (required): nonempty list of DNS names or IPv4 literals. Names are case-insensitive, normalized to lowercase, and cannot contain ports. A strict leading `*.example.com` wildcard is accepted with at least two labels after the prefix, only with DNS-01 or a supplied certificate. Wildcards match exactly one label, exact hosts win, and wildcard/concrete-host overlaps are refused.
- `routes`: at least one `[[sites.routes]]` block; required unless `root` is set. Longest matching path prefix wins.
- `root`: optional absolute directory path. When set, the site serves static files from that directory instead of proxying; `routes` must then be empty. GET and HEAD only; `index.html` is served for directories; there is no directory listing. Every path segment is re-validated at the file layer (no dot segments, dotfiles, `~`/`.bak` leftovers, or stray `%`/`\`/control bytes), and the resolved path is canonicalized and required to stay under the root, so symlinks cannot escape it. Files larger than 4 MiB are refused. Content types come from a closed extension set with `X-Content-Type-Options: nosniff`; unknown extensions are `application/octet-stream`.
- `tls_cert`, `tls_key`: optional supplied certificate chain and private key paths. They must be provided as a pair.
- `require_client_certificate`, `client_ca_file`: optional mTLS for the site's hosts. When set, every TLS connection to the hosts must present a client certificate signed by a CA in `client_ca_file` (PEM, one or more roots) or the handshake is refused before any request is processed — for example an origin behind an edge proxy that presents a client certificate. The CA file is re-read whenever the certificates reload, so rotating the CA does not need a restart. Configuring `client_ca_file` without the flag (or the flag without `https_listen`) is rejected by `--check`.
- `[sites.acme]`: optional ACME configuration. With HTTPS enabled, each site needs supplied files, ACME, or both. With HTTPS disabled, neither may be configured.

### `[[sites.routes]]`

- `prefix` (required): path prefix beginning with `/`, unique within the site. Prefixes use the same normalization as request paths, so `/%61dmin` becomes `/admin`. `/api` matches `/api` and `/api/x`, not `/apix`. The matched prefix is preserved when forwarding.
- `upstreams` (required): nonempty list of absolute HTTP or HTTPS base URIs. Base paths are prepended to the normalized request path; the original query is preserved. Plain HTTP to non-loopback upstreams requires `allow_remote_http = true`. HTTPS upstream certificate chain and hostname verification is mandatory, including secure WebSocket tunnels; there is no insecure fallback.
- `websocket`: optional, default `false`. Enables HTTP/1.1 WebSocket upgrades and HTTP/2 extended CONNECT.
- `origins`: optional, default `[]`. When nonempty, WebSocket requests must have an exactly matching `Origin` URI. Ordinary HTTP requests are not affected.
- `allow_remote_http`: optional, default `false`. Explicitly permits plaintext HTTP to non-loopback upstreams.
- `[sites.routes.upstream_tls]`: optional upstream TLS policy. `ca_file` adds trust roots scoped to this route, `server_name` overrides the SNI/certificate verification name, and `tls12 = true` enables TLS 1.2 compatibility (TLS 1.3 is the default).
- `requests_per_second`, `request_burst`: optional per-route rate-limit overrides.

### `[sites.acme]`

| Field | Default | Meaning |
| --- | --- | --- |
| `contact` | required | ACME contact beginning with `mailto:`. |
| `directory_url` | Let's Encrypt production | Absolute HTTPS ACME directory URL without query or fragment. |
| `state_dir` | `"./rookd-acme"` | Account, certificate, and key state directory. |
| `trusted_root` | required | PEM root used only for this ACME client. |
| `renew_before_days` | `30` | Renew when expiry is within this many days, from 1 through 60. |
| `challenge` | `"http-01"` | Challenge type: `"http-01"` or `"dns-01"`. DNS-01 requires `[sites.acme.dns]`. |

### `[sites.acme.dns]`

Cloudflare is the 1.0 DNS provider. `provider = "cloudflare"` is required. `api_token_env` names the environment variable holding a token scoped to DNS edit on only the required zone; the token value never appears in the configuration file or debug output, and rotating it requires a restart. `base_url` is optional and must be HTTPS except for loopback test mocks. `ca_file` is optional and, when set, replaces the compiled-in Mozilla roots for the provider connection. Wildcard hosts are accepted only with this challenge type or a supplied certificate. HTTP-01 wildcard configuration is refused.

### Runtime blocklist

`blocklist_file` is reloaded every two seconds. Invalid reloads keep the previous valid blocklist. Blank lines and `#` comments are ignored; other lines have these forms:

```text
cert-sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
key-sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
```

Certificate hashes cover DER certificates in the verified chain. Key hashes cover the complete DER SubjectPublicKeyInfo. The blocklist adds to normal WebPki chain and hostname verification and applies to the ACME connection. It checks the leaf and presented intermediates; a root that is not sent by the server cannot be matched, so remove a distrusted root from `trusted_root` as well.

## Request behavior

- Plaintext listeners accept HTTP/1.1 only; h2c and HTTP/2 prior-knowledge are refused. HTTPS negotiates HTTP/1.1 or HTTP/2. Every HTTPS-enabled site redirects plain HTTP to HTTPS after ACME challenges.
- Unknown hosts have no default upstream and return 404. Unknown SNI has no certificate. SNI and Host mismatches return 421.
- Multiple Host headers and absolute-URI/Host or HTTP/2 authority/Host mismatches return 400.
- Rook normalizes percent-encoded unreserved path characters before matching. It rejects encoded slashes/backslashes, dot segments including semicolon forms, repeated separators, invalid escapes, and control characters.
- Hop-by-hop headers are removed in both directions. Forwarding and client-IP spoof headers are overwritten or stripped; underscore header names are rejected.
- X-Real-IP and X-Forwarded-For contain the verified client IP without a port. X-Forwarded-Proto reflects the incoming scheme.
- `CF-Connecting-IP` is read only when the direct peer is in `cloudflare_ranges`; from anywhere else it is ignored, never rejected. X-Forwarded-For is evaluated from the proxy boundary toward the client for peers in either list.
- WebSocket tunneling starts only after a valid upstream 101 response. Rejected upgrades are forwarded as ordinary HTTP responses; invalid upgrade responses return 502.
- HSTS is added to HTTPS responses when enabled and never to plain HTTP. An upstream HSTS header is not duplicated.
- Error responses are empty and do not expose upstream addresses or internal errors.

## Access log

`[access_log]` (disabled by default) writes one JSON line per request to
a size-rotated file: verified client IP, peer, method, host, query-free
path, status, bytes, duration, upstream, tls.

Guarantees:

- **No secrets.** The query string and request headers are never logged
  (tokens hide in both). Paths are matrix-param-stripped
  (`;jsessionid=…`), and prefixes listed in `redact_prefixes` (reset /
  verify / download links carry tokens in the path) are logged as
  `prefix[redacted]`. A URI authority's `user:pass@` userinfo is dropped.
- **Never blocks a request.** Entries go over a bounded channel to a
  dedicated writer thread; a full channel or a disk error drops entries
  and counts them in `rook_access_log_dropped_total` on `/metrics`
  instead of delaying or failing requests. Host and path are truncated
  (255 bytes / 2 KB) so attacker-sized values cannot inflate the queue.
- **Rotation and retention.** At `rotate_bytes` the file becomes
  `path.1` (shifted up to `keep`, which must be under 1000), and
  numbered files older than `retain_days` are pruned at startup and on
  rotation (0 keeps forever). The file is opened 0640 regardless of
  umask; a symlink or non-regular file at the path is refused.
- **Honest drops.** Partial writes are truncated back so every line
  stays whole, and drop warnings are rate-limited to one per minute.

Malformed-request rejects produced inside rookd are logged; hyper-level
parse rejections (invalid request lines, h2 PROTOCOL_ERROR) are refused
before the handler runs and are not logged.

## 1.0 upgrade notes

- Run `service rookd restart` for a binary upgrade and allow the brief listener-replacement interval. A request in that window can fail transiently; verify the service and configured names afterward.
- DNS-01 waits 30 seconds per authorization before validation, so an order covering both a bare name and its wildcard can take about a minute before validation begins. This is deliberate propagation margin, not a hang.
- HTTP-01 renewals require direct port 80 access from Let's Encrypt. Hosts behind a Cloudflare-only firewall should use DNS-01 instead of opening HTTP permanently.
