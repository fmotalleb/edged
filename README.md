# edged - Golang Reverse Proxy with ACME TLS & DNS-01 Wildcard Support

`edged` (`github.com/fmotalleb/edged`) is a production-grade, high-performance Golang web server designed specifically to **always act as a reverse proxy**. Built with **Cobra CLI**, structured **zap logging from context** (`github.com/fmotalleb/go-tools/log`), and robust **mapstructure configuration parsing** (`github.com/fmotalleb/go-tools/config`), it delivers automated Let's Encrypt TLS certificate management, hierarchical SOCKS5 tunneling across all layers, and automated wildcard certificate generation (`*.example.com`) via Cloudflare and ArvanCloud DNS-01 challenges.

---

## 🌟 Key Features

1. **Dedicated Reverse Proxy Architecture**:
   - Built on Go's robust `httputil.ReverseProxy` engine with custom timeout thresholds.
   - **Virtual Host Routing**: Exact host match (`example.com`), wildcard subdomain match (`*.example.com`), and fallback routing.
   - **Path Prefix Routing**: Longest prefix matching with optional path prefix stripping (`strip_prefix: true`).
   - **Standard & Custom Header Injection**: Automatic handling of `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Real-IP`, plus user-defined custom headers.
   - **HTTP $\rightarrow$ HTTPS Redirection**: Configurable redirector on HTTP port 80.

2. **Comprehensive SOCKS5 Proxy Support Across All Layers**:
   - **Upstream Reverse Proxy Tunneling**: Uses `golang.org/x/net/proxy` to establish explicit SOCKS5 TCP socket connections to backend services. Whether your backend is HTTP, HTTPS, or upgraded WebSockets, traffic dials cleanly through your SOCKS5 proxy without proxy-header interference.
   - **Hierarchical Inheritance**: Configure a SOCKS5 proxy globally (`default_upstream_socks5_proxy`), override it per listener (`upstream_socks5_proxy`), or specialize it per route.
   - **ACME & DNS API Tunneling**: Route Let's Encrypt account validation and DNS provider API calls (`https://api.cloudflare.com` or `https://napi.arvancloud.ir`) through your SOCKS5 proxy (`acme.socks5_proxy` and `use_socks5: true`).

3. **Automated TLS Handling via Let's Encrypt (ACME v2)**:
   - Uses `github.com/go-acme/lego/v4` for reliable ACME v2 communication.
   - **Background acquisition** starts after the listeners open. TLS handshakes use cached certificates or an in-memory self-signed fallback while ACME runs.
   - **Background Renewal Daemon**: Automatically checks and renews certificates when they enter the renewal window (default: 30 days remaining).
   - **Disk & Memory Caching**: Persists certificates and ECDSA account keys securely to disk (`acme_storage/`).

4. **Per-Domain ACME Challenge Support**:
   - **Cloudflare DNS**: Implements Let's Encrypt DNS-01 challenges via Cloudflare v4 API using scoped API tokens (`CLOUDFLARE_DNS_API_TOKEN`) or legacy global API keys.
   - **ArvanCloud CDN DNS**: Integrated with ArvanCloud API (`ARVANCLOUD_API_KEY`) for seamless TXT record creation and cleanup.
   - Set `type: http-01` in an `acme.challenges` entry to serve HTTP-01 for selected hostnames. HTTP and DNS entries share the same ordered `match` patterns.
   - Automatically generates wildcard certificates (`*.example.com`) without manual intervention.

5. **TLS Passthrough / No TLS Termination (`no_tls_termination`)**:
   - Routes can be configured with `no_tls_termination: true` to forward raw encrypted TLS traffic to the upstream server without decrypting it at the proxy.
   - The proxy inspects the TLS ClientHello (SNI) to determine the correct route, then pipes the raw bytes directly to the upstream — preserving end-to-end encryption.
   - Both TLS-terminated and TLS-passthrough routes can coexist on the same listener port.

6. **HAProxy PROXY Protocol v1/v2 Support**:
   - **Inbound**: When `proxy_protocol` is set to `"1"` or `"2"` on a listener, the proxy parses PROXY protocol headers from upstream load balancers (HAProxy, AWS NLB, etc.) to extract the real client IP.
   - **Outbound**: When `proxy_protocol` is set to `"1"` or `"2"` on a TLS passthrough route, a PROXY protocol header is sent to the upstream server before piping application data.
   - **Header-based IP resolution**: For HTTP/HTTPS handlers, the proxy resolves the real client IP from trusted headers (`CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, `X-Forwarded-For`) with fallback to `RemoteAddr`. Header-based IP overrides PROXY protocol addresses when both are present.

7. **Modern Go Tools Integration (`fmotalleb/go-tools`) & Cobra CLI**:
   - **Cobra CLI**: Powerful command-line interface with persistent flags and subcommands (`edged run`, `edged validate`).
   - **Context-Scoped Zap Logging**: Uses `github.com/fmotalleb/go-tools/log` to retrieve structured `*zap.Logger` instances directly from `context.Context`.
   - **Configuration loading** uses `github.com/fmotalleb/go-tools/config` to merge files and `go-tools/decoder` to decode the result before applying defaults and validation.

---

## 📁 Project Structure

```text
.
├── cmd/
│   └── edged/
│       └── main.go              # Cobra CLI entrypoint, commands, signal handling
├── acme/
│   ├── manager.go           # ACME client, SOCKS5 proxy setup, DNS-01 providers, cert caching
│   └── user.go              # Registration account user implementation for Lego
├── config/
│   └── config.go            # Mapstructure config loader, defaults, validation
├── proxy/
│       ├── listener.go          # HTTP/HTTPS listener manager, TLS GetCertificate binding
│       ├── reverse_proxy.go     # ReverseProxy routing engine, custom director, error handling
│       └── tcp_proxy.go         # TLS passthrough TCP proxy for no_tls_termination routes
├── config.yaml                  # Example production YAML configuration
├── Dockerfile                   # Multi-stage optimized build for Docker deployment
├── Makefile                     # Build, run, and validation automation
├── go.mod                       # Go module definition (github.com/fmotalleb/edged)
└── README.md                    # Project documentation
```

---

## ⚙️ Configuration Structure (`config.yaml`)

Pass a file or quoted glob to `--config`. To split a configuration across files, add a top-level `include` list such as `include: ["listeners/*.yaml"]`. Relative patterns resolve from the process working directory. The file extension selects the format, so a YAML file can include JSON files.

The reader logs and skips files it cannot read or parse. Both `edged validate` and `edged --test` check the merged result, which can pass validation even if the reader skipped a file.

```yaml
# Global default SOCKS5 proxy for connecting to upstream backends.
default_upstream_socks5_proxy: "" # e.g., "socks5://127.0.0.1:1080"

listeners:
  # HTTP Listener (Port 80) - Redirects traffic to HTTPS
  - name: "http-listener"
    address: "0.0.0.0:80"
    protocol: "http"
    redirect_to_https: true
    routes:
      - host: "example.com"
        path_prefix: "/"
        upstream: "http://127.0.0.1:8080"

  # HTTPS Listener (Port 443) - Reverse Proxy with Automated ACME Wildcard TLS
  - name: "https-listener"
    address: "0.0.0.0:443"
    protocol: "https"
    upstream_socks5_proxy: ""
    tls:
      enabled: true
      use_acme: true
      domains:
        - "example.com"
        - "*.example.com"
        - "cdn.example.org"
        - "*.cdn.example.org"
        - "public.example.net"
    routes:
      - host: "example.com"
        path_prefix: "/"
        upstream: "http://127.0.0.1:8080"
        strip_prefix: false
        timeout: 30s
        custom_headers:
          X-Proxy-Engine: "edged"

      - host: "api.example.com"
        path_prefix: "/v1"
        upstream: "http://127.0.0.1:3000"
        strip_prefix: false

      # Wildcard subdomain routing via SOCKS5 Upstream Proxy
      - host: "*.example.com"
        path_prefix: "/"
        upstream: "http://10.0.0.10:8081"
        upstream_socks5_proxy: "socks5://user:pass@127.0.0.1:1080"

      # TLS Passthrough — proxy does NOT terminate TLS, forwards encrypted bytes as-is
      - host: "no-terminate.com"
        upstream: "http://127.0.0.1:8443"
        no_tls_termination: true
        upstream_socks5_proxy: "socks5://127.0.0.1:1080"
        passthrough_idle_timeout: 30s   # idle read deadline for TCP proxy

# Global ACME Let's Encrypt Configuration
acme:
  email: "admin@example.com"
  directory_url: "https://acme-v02.api.letsencrypt.org/directory"
  socks5_proxy: "socks5://127.0.0.1:1080"
  storage_path: "./acme_storage"
  renew_before_days: 30
  check_interval_hours: 24

  # The first matching entry solves each domain's ACME challenge.
  # Unmatched domains fall back to the first entry.
  challenges:
    # Default provider for every domain not matched by a later entry
    - name: "cloudflare"
      use_socks5: true
      cloudflare:
        api_token: "your_cloudflare_dns_api_token_here"
        zone_token: ""
        auth_email: ""
        auth_key: ""
        propagation_timeout: 120
        polling_interval: 2
        ttl: 300

    # Zone-specific override: arvancloud challenges example.org only.
    # `match` is required on every entry after the first one.
    - name: "arvancloud"
      match:
        - "example.org"
        - "*.example.org"
      arvancloud:
        api_key: "Apikey xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
        propagation_timeout: 120
        polling_interval: 2
        ttl: 600

    - type: "http-01"
      match:
        - "public.example.net"
```

---

## TLS startup and fallback certificates

Edged loads cached ACME certificates from disk, opens the HTTP and HTTPS listeners, then checks for missing or expiring certificates in the background. If the CA is unavailable, edged keeps serving and retries at the next `acme.check_interval_hours` check (24 hours by default).

For each new TLS handshake, an ACME listener looks for a currently valid exact name, then a single-label wildcard. If neither matches or the client omits SNI, edged serves a shared self-signed ECDSA P-256 certificate. New handshakes pick up issued certificates immediately. **Clients that require a trusted CA will reject the self-signed fallback.**

Edged creates the fallback and its private key in memory at HTTPS startup and replaces them on the first use after expiry. Static TLS listeners use their configured key pair when available. If the files are missing, they use the fallback until restart. Malformed or mismatched files still cause a startup error. TLS passthrough routes continue to use the upstream certificate.

The optional top-level `ephemeral_certificate` section accepts the following settings. Explicit, nonzero file values take precedence over environment variables. Use comma-separated lists in the environment.

| Config field | Environment variable | Default |
| :--- | :--- | :--- |
| `common_name` | `EPHEMERAL_CERT_COMMON_NAME` | `edged` |
| `organization` | `EPHEMERAL_CERT_ORGANIZATION` | `edged` |
| `dns_names` | `EPHEMERAL_CERT_DNS_NAMES` | Configured ACME domains, or the common name if there are none |
| `ip_addresses` | `EPHEMERAL_CERT_IP_ADDRESSES` | Empty |
| `validity` | `EPHEMERAL_CERT_VALIDITY` | `24h` (Go duration, minimum `1s`) |

Setting either name list replaces the automatic subject alternative names. All clients receiving the fallback can see those names. To limit the names to a specific host and address, use a configuration like this one.

```yaml
ephemeral_certificate:
  common_name: "edge.example.org"
  organization: "Example"
  dns_names: ["edge.example.org"]
  ip_addresses: ["127.0.0.1", "::1"]
  validity: "12h"
```

---

## 🌐 Per-Domain ACME Challenges (`acme.challenges`)

One certificate request can use both challenge types. In the example above, edged validates `public.example.net` with HTTP-01, `example.com` through Cloudflare, and `cdn.example.org` through ArvanCloud.

- The challenge `type` defaults to `dns-01`. For DNS-01, set `name` to `arvancloud` or `cloudflare` and supply that provider's credentials.
- Set `type: http-01` for HTTP-01. Edged ignores `name` and DNS credentials for these entries.
- For HTTP-01, public port 80 on each selected hostname must reach a configured HTTP listener. Edged serves active tokens under `/.well-known/acme-challenge/` before applying redirects or proxy routes.
- Entries are evaluated in order: the **first entry whose patterns hit** the challenged domain solves that challenge.
- Domains matched by nobody are served by the **first** entry, which is therefore the default provider (its `match` may be omitted).
- `match` patterns use Go glob syntax: `*` matches any run of characters, `?` matches a single character, and `[abc]` matches a character class. Matching is case-insensitive.
- Two domain-specific rules keep wildcards intuitive: a pattern of `*.example.org` also matches the zone apex `example.org`, and a wildcard certificate `*.example.org` counts as matched by a plain `example.org` pattern — its DNS-01 challenge is presented on the apex name.
- An HTTP entry may use glob patterns to select individual hosts. Requesting a wildcard certificate such as `*.example.org` requires a matching or default DNS provider.
- Configuration validation fails before startup when a `use_acme` listener exists without any `acme.challenges` entry, when a later entry has a missing or malformed `match`, or when an entry lacks working credentials.

---

## 🔐 TLS Passthrough (`no_tls_termination`)

TLS passthrough allows the proxy to forward raw encrypted TLS traffic to an upstream server without terminating (decrypting) the TLS connection at the proxy. This is useful when:

- The upstream server handles its own TLS (e.g., a service with its own certificate).
- You want end-to-end encryption preserved through the proxy.
- The upstream requires client certificates that the proxy does not have.

### How It Works

When a route has `no_tls_termination: true`:

1. The proxy accepts the raw TCP connection **before** any TLS handshake.
2. It reads the TLS ClientHello message to extract the **SNI** (Server Name Indication) — the hostname the client is trying to reach.
3. It matches the SNI against the configured routes (exact match or `*.example.com` glob).
4. If the matched route has `no_tls_termination: true`:
   - The proxy dials the upstream server (directly or through a SOCKS5 proxy if configured).
   - It pipes the raw bytes — including the original ClientHello — directly to the upstream.
   - The upstream completes the TLS handshake with the client; the proxy never sees the decrypted data.
5. If the matched route does **not** have `no_tls_termination`, the proxy terminates TLS normally and serves the HTTP request via the standard reverse proxy pipeline.

> Both TLS-terminated and TLS-passthrough routes can coexist on the **same listener port** because the proxy inspects the SNI to decide which path to take.

### Configuration Example

```yaml
listeners:
  - name: "https-listener"
    address: "0.0.0.0:443"
    protocol: "https"
    tls:
      enabled: true
      use_acme: true
      domains:
        - "example.com"
        - "no-terminate.com"
    routes:
      # Normal TLS termination — proxy decrypts and forwards as HTTP
      - host: "example.com"
        path_prefix: "/"
        upstream: "http://127.0.0.1:8080"

      # TLS passthrough — proxy forwards encrypted bytes as-is
      - host: "no-terminate.com"
        upstream: "http://127.0.0.1:8443"
        no_tls_termination: true
        # Optional: idle read deadline for passthrough TCP connections (default: 30s)
        passthrough_idle_timeout: 30s
```

### SOCKS5 Proxy Support

TLS passthrough routes fully support `upstream_socks5_proxy`. When configured, the upstream TCP connection is established through the SOCKS5 proxy:

```yaml
- host: "no-terminate.com"
  upstream: "http://127.0.0.1:8443"
  no_tls_termination: true
  upstream_socks5_proxy: "socks5://127.0.0.1:1080"
  # Idle timeout for TCP proxy reads; 0 disables the deadline
  passthrough_idle_timeout: 60s
```

### Important Notes

- `no_tls_termination` is a **route-level** setting. Routes on the same listener can mix terminated and passthrough traffic.
- The TLS certificate for passthrough domains (e.g., `no-terminate.com`) must be configured on the **upstream server**, not on the proxy.
- The proxy still needs its own TLS certificate for ACME or static TLS to handle **terminated** routes on the same listener.
- Passthrough routing is based solely on the SNI hostname — path-prefix matching is not available at the TCP level.

---

## 🔀 PROXY Protocol Support

The proxy supports HAProxy PROXY protocol v1 (text) and v2 (binary) for both inbound and outbound connections. This is useful when:

- The proxy sits behind a load balancer (HAProxy, AWS NLB) that sends PROXY protocol headers.
- The upstream server expects PROXY protocol headers to identify the original client.

### Inbound (Listener Level)

Enable PROXY protocol parsing on a listener to extract the real client IP from incoming connections:

```yaml
listeners:
  - name: "https-listener"
    address: "0.0.0.0:443"
    protocol: "https"
    # Parse PROXY protocol v2 headers from HAProxy/NLB
    proxy_protocol: "2"  # Options: "none" (default), "1" (text), "2" (binary)
    tls:
      enabled: true
      use_acme: true
      domains:
        - "example.com"
    routes:
      - host: "example.com"
        upstream: "http://127.0.0.1:8080"
```

### Outbound (TLS Passthrough Route Level)

Send PROXY protocol headers to upstream servers on TLS passthrough routes:

```yaml
routes:
  - host: "backend.example.com"
    upstream: "https://10.0.0.1:443"
    no_tls_termination: true
    # Send PROXY protocol v2 header to upstream before piping data
    proxy_protocol: "2"  # Options: "none" (default), "1" (text), "2" (binary)
```

### Header-Based IP Resolution

For HTTP/HTTPS handlers, the proxy automatically resolves the real client IP from trusted proxy headers. This works with CDNs like Cloudflare and load balancers that set these headers:

| Header | Provider |
| :--- | :--- |
| `CF-Connecting-IP` | Cloudflare |
| `True-Client-IP` | Akamai |
| `X-Real-IP` | Generic |
| `X-Forwarded-For` | Generic (first IP in chain) |

Header-based IP resolution overrides the PROXY protocol address when both are present.

---

## 🚀 Building & Running with Cobra CLI

### 1. Local Development (Using Go / Makefile)

```bash
# Download dependencies
make tidy

# Build the executable binary
make build

# Validate your configuration YAML using Cobra subcommand
./edged validate --config config.yaml
# OR:
make validate

# Run the reverse proxy
./edged --config config.yaml
# OR:
make run
```

### 2. Cobra CLI Usage

`edged` provides clean command-line flags and subcommands:

```text
Usage:
  edged [command] [flags]

Available Commands:
  completion  Generate the autocompletion script for the specified shell
  help        Help about any command
  validate    Validate configuration file syntax and structure, then exit

Flags:
  -c, --config string   Configuration file path or glob pattern (default "config.yaml")
  -h, --help            help for edged
  -t, --test            Validate configuration file and exit
  -v, --verbose         Verbose logging
```

---

## 🛠️ Environment Variable Overrides

| Environment Variable | Provider | Description |
| :--- | :--- | :--- |
| `ARVANCLOUD_API_KEY` | ArvanCloud | Format: `"Apikey xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"` |
| `CLOUDFLARE_DNS_API_TOKEN` | Cloudflare | Scoped API token with `DNS:Edit` and `Zone:Read` permissions |
| `CLOUDFLARE_ZONE_API_TOKEN` | Cloudflare | Scoped zone token (if permissions are split across two tokens) |
| `CLOUDFLARE_EMAIL` | Cloudflare | Legacy account email address |
| `CLOUDFLARE_API_KEY` | Cloudflare | Legacy global API key |
