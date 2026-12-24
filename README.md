# KrakenKey Probe

[![CI](https://github.com/krakenkey/probe/actions/workflows/ci.yaml/badge.svg)](https://github.com/krakenkey/probe/actions/workflows/ci.yaml)
[![Release](https://img.shields.io/github/v/release/KrakenKey/probe)](https://github.com/krakenkey/probe/releases/latest)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

A lightweight TLS monitoring agent that scans endpoints for certificate health and reports results to the [KrakenKey](https://krakenkey.io) platform. Run it on your own infrastructure to monitor internal and external TLS certificates from a single dashboard.

The probe connects to configured endpoints via TLS, extracts certificate and connection metadata (expiry, issuer, SANs, chain validity, TLS version, handshake latency), and sends results to the KrakenKey API on a configurable schedule.

## Quick Start

### Standalone (no API key needed)

```bash
docker run -d \
  -e KK_PROBE_ENDPOINTS="example.com:443,api.example.com:443" \
  -e KK_PROBE_NAME="my-probe" \
  -v probe_state:/var/lib/krakenkey-probe \
  ghcr.io/krakenkey/probe:latest
```

### Connected (reports to KrakenKey)

```bash
docker run -d \
  -e KK_PROBE_MODE="connected" \
  -e KK_PROBE_API_KEY="kk_your_api_key" \
  -e KK_PROBE_NAME="my-probe" \
  -v probe_state:/var/lib/krakenkey-probe \
  ghcr.io/krakenkey/probe:latest
```

## Install from .deb/.rpm

Each release includes `.deb` and `.rpm` packages for Linux amd64 and arm64. They install the binary to `/usr/bin/krakenkey-probe`, a systemd unit (`krakenkey-probe.service`) that runs as a dedicated `krakenkey-probe` system user, and a default config at `/etc/krakenkey/probe.yaml`.

1. Download the package for your architecture from the [latest release](https://github.com/KrakenKey/probe/releases/latest). `checksums.txt` covers the packages too.
2. Install it:

   ```bash
   # Debian, Ubuntu
   sudo apt install ./krakenkey-probe_*_linux_amd64.deb

   # RHEL, Fedora, Amazon Linux
   sudo dnf install ./krakenkey-probe_*_linux_amd64.rpm
   ```

3. Edit `/etc/krakenkey/probe.yaml`. It starts in `standalone` mode with `example.com` as the only endpoint. For connected mode, set `probe.mode: "connected"` and `api.key`. The file is mode `0640`, owned by `root:krakenkey-probe`, and upgrades keep your edits.
4. Start the service. The package does not enable or start it for you:

   ```bash
   sudo systemctl enable --now krakenkey-probe
   journalctl -u krakenkey-probe -f
   ```

The probe ID is saved in `/var/lib/krakenkey-probe/state.json`. Removing the package stops and disables the service, and keeps the config, the state directory and the system user.

### Check the signature

Each release after v0.6.0 has a `checksums.txt` covering its archives and packages, and `checksums.txt.sigstore.json`, a [Sigstore](https://www.sigstore.dev/) signature for the checksums made by this repository's release workflow. There is no long-lived signing key: the signature is tied to the workflow and the tag it ran for. Verifying needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v3 or later.

```bash
VERSION=X.Y.Z   # the release, without the leading v
OS=linux        # linux or darwin
ARCH=amd64      # amd64 or arm64
ARCHIVE="krakenkey-probe_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/KrakenKey/probe/releases/download/v${VERSION}"
curl -fsSLO "${BASE}/${ARCHIVE}"
curl -fsSLO "${BASE}/checksums.txt"
curl -fsSLO "${BASE}/checksums.txt.sigstore.json"

# 1. checksums.txt was signed by the release workflow for this tag
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/KrakenKey/probe/.github/workflows/release.yaml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# 2. the archive matches checksums.txt (on macOS use: shasum -a 256 -c)
grep " ${ARCHIVE}\$" checksums.txt | sha256sum -c
```

For a package, set `ARCHIVE` to its file name, for example `krakenkey-probe_${VERSION}_linux_amd64.deb`.

## Operating Modes

The probe supports three operating modes:

| Mode | API Key | Endpoints | Description |
|---|---|---|---|
| `standalone` | Not required | Defined locally in config/env | Fully local. Scans endpoints and logs results to console. No API communication. |
| `connected` | Required (`kk_` prefix) | Managed via KrakenKey dashboard | Endpoints fetched from API. Results reported to KrakenKey for dashboard monitoring. |
| `hosted` | Required (service key) | Managed by KrakenKey | Fully managed by KrakenKey infrastructure. Probe ID, name, and region are pre-configured. |

Set the mode with `KK_PROBE_MODE` or `probe.mode` in the YAML config. Default: `standalone`.

### Scan Intervals

How often an endpoint is scanned depends on the mode:

| Mode | Interval per endpoint |
|---|---|
| `standalone` | The local interval (`probe.interval` / `KK_PROBE_INTERVAL`, default `60m`). All endpoints are scanned together. |
| `connected` | The slower of the local interval and the interval the API sends for that endpoint. The API value is the shortest interval the endpoint owner's plan allows; the API drops results that arrive sooner, so the probe never scans faster than that. Set a longer local interval to scan less often. |
| `hosted` | The interval the API sends for that endpoint (the owner's plan interval). |

In `connected` and `hosted` modes the probe:

- fetches its endpoint list from `GET /probes/:probeId/config` every 60 seconds. Each endpoint may carry an `interval` (Go duration, for example `"5m"`). A missing or unparseable value falls back to the local interval and is logged once; values outside `1m`..`24h` are clamped to that range. The top-level `interval` field of the response is ignored.
- checks every 30 seconds which endpoints are due and scans and reports only those. An endpoint is due when it has never been scanned or its last scan started at least its interval ago (minus 5 seconds, so timer jitter does not push a scan a whole check later).
- picks up where it left off after a restart. Each endpoint may carry a `lastScanAt` (RFC 3339): when the API last accepted a result from this probe for it. An endpoint the probe has not scanned itself since starting uses that time as its last scan, so it is scanned one interval later instead of right away. A missing or unparseable `lastScanAt` means the endpoint is scanned right away. The API value never replaces a scan time the probe recorded itself, and a time in the future is treated as now.
- honors user-requested scans. An endpoint with `scanNow: true` is scanned on the next check, once. It is not scanned again for that request while the flag stays `true`; the next request counts once a config fetch has shown `scanNow: false` (or the endpoint was removed and added back). Interval scheduling continues as usual.
- scans new endpoints (including an endpoint whose host, port or SNI changed) as soon as they appear in the list, unless `lastScanAt` says they were scanned recently, and forgets endpoints that are removed.
- scans an endpoint listed more than once (the same host, port and SNI) once, on the shortest of its intervals, and when any of the listings has `scanNow: true`. Its starting point is the earliest `lastScanAt` among the listings; if any listing has no usable `lastScanAt`, it is scanned right away.

If the API does not send per-endpoint intervals, `lastScanAt` or `scanNow` (older API versions), every endpoint is scanned on the local interval, as before.

`nextScan` in `/healthz` is the earliest time any endpoint becomes due (now, while a `scanNow` request is waiting).

## CLI Flags

```
krakenkey-probe [flags]

Flags:
  --config <path>    Path to probe.yaml config file
  --version          Print version and exit
  --healthcheck      Check health endpoint (http://localhost:8080/healthz) and exit with 0 (healthy) or 1 (unhealthy)
```

## Configuration

The probe is configured via a YAML file and/or environment variables. Configuration is loaded in order of precedence (highest wins):

1. **Environment variables** (`KK_PROBE_*` prefix)
2. **YAML config file** (if `--config` is provided)
3. **Built-in defaults**

### YAML Config

```yaml
api:
  url: "https://api.krakenkey.io"        # KK_PROBE_API_URL
  key: ""                                # KK_PROBE_API_KEY (required for connected/hosted modes)

probe:
  id: ""                                 # KK_PROBE_ID (auto-generated if empty)
  name: "my-probe"                       # KK_PROBE_NAME
  mode: "standalone"                     # KK_PROBE_MODE (standalone | connected | hosted)
  region: ""                             # KK_PROBE_REGION (required for hosted mode)
  interval: "60m"                        # KK_PROBE_INTERVAL (min: 1m, max: 24h)
  timeout: "10s"                         # KK_PROBE_TIMEOUT
  state_file: "/var/lib/krakenkey-probe/state.json"  # KK_PROBE_STATE_FILE
  # allow_private_targets: true          # KK_PROBE_ALLOW_PRIVATE_TARGETS (default: false in hosted mode, true otherwise)

endpoints:                               # KK_PROBE_ENDPOINTS (comma-separated host:port)
  - host: "example.com"
    port: 443
    sni: ""                              # optional: override the SNI hostname sent during TLS handshake
  - host: "internal.corp.net"
    port: 8443

health:
  enabled: true                          # KK_PROBE_HEALTH_ENABLED
  port: 8080                             # KK_PROBE_HEALTH_PORT

scan_api:
  enabled: false                         # KK_PROBE_SCAN_API_ENABLED
  secret: ""                             # KK_PROBE_SCAN_API_SECRET (min 32 chars when enabled)

logging:
  level: "info"                          # KK_PROBE_LOG_LEVEL (debug|info|warn|error)
  format: "json"                         # KK_PROBE_LOG_FORMAT (json|text)
```

### SNI Override

Use the `sni` field when the hostname you connect to differs from the hostname expected by the TLS certificate. This is common with load balancers, CDNs, or internal services behind a reverse proxy. If omitted, the `host` value is used as the SNI hostname.

The SNI must be a DNS hostname: ASCII letters, digits, hyphens, underscores and dots, at most 253 characters, with labels of at most 63 characters and one optional trailing dot. Internationalized names go in their `xn--` form. IP addresses are accepted too (no SNI is sent for them). The probe refuses to start when a local endpoint's `sni` is not valid, `POST /scan` answers `400`, and an endpoint from the API with an invalid SNI (or, without an SNI, an invalid host) gets a scan result with a connection error instead of a handshake.

### Private Addresses

A hosted probe runs on KrakenKey's network and scans endpoints that customers configure through the API, so it refuses to connect to addresses that are not public. The check runs when the probe opens the TCP connection, on the address the hostname resolved to, so a name that resolves to a public address when the endpoint is created and to a private one later (DNS rebinding) is still refused. A refused scan is reported as a connection error with the message `destination not allowed: address is not public`, which does not include the address the name resolved to.

Refused ranges:

- IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (carrier-grade NAT), `127.0.0.0/8`, `169.254.0.0/16` (link-local and cloud metadata), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4` (multicast), `240.0.0.0/4` (reserved, includes `255.255.255.255`)
- IPv6: everything outside `2000::/3` (including `::`, `::1`, `fc00::/7` unique local such as the AWS metadata address `fd00:ec2::254`, `fe80::/10` link-local and `ff00::/8` multicast), plus `2001::/23`, `2001:db8::/32`, `3fff::/20` and `5f00::/16`
- IPv6 forms of IPv4 addresses are judged by the IPv4 address they carry: IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`). Local-use NAT64 (`64:ff9b:1::/48`) is refused

Standalone and connected probes run on your own network, where monitoring internal hosts is a normal use, so they allow private addresses by default. Set `probe.allow_private_targets` (`KK_PROBE_ALLOW_PRIVATE_TARGETS`) to change the default for any mode:

| Mode | Default | `allow_private_targets: false` | `allow_private_targets: true` |
|---|---|---|---|
| `standalone` | allowed | refused | allowed |
| `connected` | allowed | refused | allowed |
| `hosted` | refused | refused | allowed (logs a warning at startup) |

The setting applies to scheduled scans and to `POST /scan`.

### Environment Variable Reference

| Variable | Default | Description |
|---|---|---|
| `KK_PROBE_API_URL` | `https://api.krakenkey.io` | KrakenKey API base URL |
| `KK_PROBE_API_KEY` | | API key (`kk_` prefix). Required for `connected` and `hosted` modes. |
| `KK_PROBE_ID` | (auto-generated) | Probe ID, persisted to state file |
| `KK_PROBE_NAME` | | Human-friendly probe name |
| `KK_PROBE_MODE` | `standalone` | `standalone`, `connected`, or `hosted` |
| `KK_PROBE_REGION` | | Geographic region label (required for `hosted` mode) |
| `KK_PROBE_INTERVAL` | `60m` | Scan interval (Go duration, e.g. `30m`, `1h`). In `connected` and `hosted` modes the API can set a per-endpoint interval; see [Scan Intervals](#scan-intervals) |
| `KK_PROBE_TIMEOUT` | `10s` | Per-endpoint TLS dial timeout |
| `KK_PROBE_ALLOW_PRIVATE_TARGETS` | `false` in `hosted` mode, `true` otherwise | Allow scans of loopback, private, link-local and other non-public addresses (`true` or `false`). See [Private Addresses](#private-addresses) |
| `KK_PROBE_STATE_FILE` | `/var/lib/krakenkey-probe/state.json` | State file path |
| `KK_PROBE_ENDPOINTS` | | Comma-separated `host:port` pairs. Port defaults to `443` if omitted. |
| `KK_PROBE_HEALTH_ENABLED` | `true` | Enable health endpoint |
| `KK_PROBE_HEALTH_PORT` | `8080` | Health endpoint port |
| `KK_PROBE_SCAN_API_ENABLED` | `false` | Enable the `POST /scan` on-demand scan endpoint |
| `KK_PROBE_SCAN_API_SECRET` | | Bearer secret for `POST /scan` authentication (min 32 chars) |
| `KK_PROBE_LOG_LEVEL` | `info` | Log level |
| `KK_PROBE_LOG_FORMAT` | `json` | Log format |

### Outbound Proxy

Calls to the KrakenKey API (register, config fetch and report, in `connected` and `hosted` modes) honor the standard proxy variables `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (lowercase names work too). The API URL is `https://`, so `HTTPS_PROXY` is the one that matters, and the proxy must support `CONNECT`. Credentials can go in the URL, for example `HTTPS_PROXY=http://user:pass@proxy.internal:3128`. `NO_PROXY` takes a comma-separated list of hosts, domains (`.corp.net`) and CIDR ranges (matched against IP-address hosts only). Requests to `localhost` and loopback addresses never use a proxy.

TLS scans never use the proxy. The probe connects straight to each endpoint, because through a proxy it would measure the proxy instead: its reachability, and with a TLS-inspecting proxy, its certificate. Endpoints must be reachable directly from the probe's network.

If the proxy inspects TLS, the probe has to trust the proxy's CA to reach the API. On Linux, add that CA to the system trust store or point `SSL_CERT_FILE` at a bundle that contains it. The scanner's `trusted` check uses the same trust store, so the bundle must also contain the public roots; a file with only the proxy CA makes every endpoint report as untrusted.

To set the variables for the packaged service, run `sudo systemctl edit krakenkey-probe` and add them under `[Service]`:

```ini
[Service]
Environment=HTTPS_PROXY=http://proxy.internal:3128
Environment=NO_PROXY=.corp.net,10.0.0.0/8
```

With Docker, pass them with `-e HTTPS_PROXY=...` or under `environment:` in Compose.

## Docker Compose

```yaml
services:
  krakenkey-probe:
    image: ghcr.io/krakenkey/probe:latest
    container_name: krakenkey-probe
    restart: unless-stopped
    environment:
      KK_PROBE_MODE: "connected"
      KK_PROBE_API_KEY: "kk_your_api_key_here"
      KK_PROBE_NAME: "my-probe"
      KK_PROBE_ENDPOINTS: "example.com:443,api.example.com:443"
      KK_PROBE_INTERVAL: "30m"
    volumes:
      - probe_state:/var/lib/krakenkey-probe
    ports:
      - "8080:8080"

volumes:
  probe_state:
```

## Kubernetes

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: krakenkey-probe
data:
  probe.yaml: |
    api:
      url: "https://api.krakenkey.io"
    probe:
      name: "k8s-probe"
      interval: "30m"
    endpoints:
      - host: "example.com"
        port: 443
      - host: "api.example.com"
        port: 443
    health:
      enabled: true
      port: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: krakenkey-probe
spec:
  replicas: 1
  selector:
    matchLabels:
      app: krakenkey-probe
  template:
    metadata:
      labels:
        app: krakenkey-probe
    spec:
      containers:
        - name: probe
          image: ghcr.io/krakenkey/probe:latest
          args: ["--config", "/etc/krakenkey-probe/probe.yaml"]
          env:
            - name: KK_PROBE_API_KEY
              valueFrom:
                secretKeyRef:
                  name: krakenkey-probe-secret
                  key: api-key
          ports:
            - containerPort: 8080
              name: health
          livenessProbe:
            httpGet:
              path: /healthz
              port: health
            initialDelaySeconds: 10
            periodSeconds: 30
          readinessProbe:
            httpGet:
              path: /readyz
              port: health
            initialDelaySeconds: 5
            periodSeconds: 10
          volumeMounts:
            - name: config
              mountPath: /etc/krakenkey-probe
              readOnly: true
            - name: state
              mountPath: /var/lib/krakenkey-probe
      volumes:
        - name: config
          configMap:
            name: krakenkey-probe
        - name: state
          emptyDir: {}
```

## Building from Source

```bash
# Clone
git clone https://github.com/krakenkey/probe.git
cd probe

# Build
go build -ldflags="-s -w -X main.version=0.1.0" -o krakenkey-probe ./cmd/probe

# Run
./krakenkey-probe --config probe.example.yaml
```

### Cross-compile

```bash
# Linux ARM64
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o krakenkey-probe ./cmd/probe

# macOS ARM64 (Apple Silicon)
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o krakenkey-probe ./cmd/probe
```

## How It Works

```
                         +-----------+
                         | KrakenKey |
                         |    API    |
                         +-----^-----+
                               |
                          POST /probes/report
                               |
+----------------+       +-----+-----+       +------------------+
|  probe.yaml /  | ----> | KrakenKey | ----> | TLS Endpoints    |
|  env vars      |       |   Probe   |       | (host:port)      |
+----------------+       +-----+-----+       +------------------+
                               |
                         GET /healthz
                         GET /readyz
                         POST /scan  (if scan_api.enabled)
```

1. On startup, the probe loads its config and generates or reads its probe ID. In `connected`/`hosted` modes, it registers with the KrakenKey API. If that fails, it tries again every minute, and it registers again if the API no longer knows it.
2. It immediately runs the first scan cycle: connects to each endpoint via TLS and extracts certificate metadata. In `connected`/`hosted` modes, results are sent to the API, in several requests if they are more than 90 kB. In `standalone` mode, results are logged to the console.
3. After the first scan, the `/readyz` endpoint returns `200 OK`.
4. Subsequent scans run on the configured interval in `standalone` mode, and per endpoint in `connected`/`hosted` modes (see [Scan Intervals](#scan-intervals)).
5. On `SIGINT` or `SIGTERM`, the probe finishes the current scan cycle and shuts down gracefully.

### What Gets Collected

For each endpoint, the probe extracts:

**Connection metadata:**
- TLS protocol version (1.0, 1.1, 1.2, 1.3)
- Negotiated cipher suite
- Negotiated key exchange group (`keyExchange`) and whether it is a hybrid post-quantum group (`postQuantum`; see below)
- TLS handshake latency (ms)
- OCSP stapling status (whether a stapled response was present; see below)

**Certificate metadata:**
- Subject and SANs (at most 500 SANs; control characters are replaced by U+FFFD)
- Issuer (the leaf certificate's issuer DN)
- Serial number
- Validity period and days until expiry
- Key type and size (RSA/ECDSA/Ed25519), and the curve of an ECDSA key (`keyCurve`: `P-256`, `P-384` or `P-521`)
- Signature algorithm
- SHA-256 fingerprint
- Chain depth (number of certificates the server sent) and completeness (see below)
- Trust status (path validation against the system trust store; see below)

### Chain completeness, trust and AIA

The probe reports two separate chain fields, and they answer different questions:

- `chainComplete` is `true` only when the last certificate the server sends is a self-signed CA certificate, meaning the server included the root. Most correctly configured servers send the leaf plus intermediates and leave the root out, which TLS allows because clients already hold the root. For those servers `chainComplete` is `false`, and that is not a fault on its own. A server that sends only its leaf is also `false`.
- `trusted` is `true` when a path can be built from the leaf, through the intermediates the server sent, to a root in the system trust store, with every certificate in its validity period. This is the field that tells you whether clients can validate the chain. It does not check that the certificate matches the endpoint's host or SNI.

On Linux, which covers the Docker image and the Linux release binaries, trust is checked by Go's own `crypto/x509` verifier. It does **not** fetch a missing intermediate from the leaf's `authorityInformationAccess` (AIA) `caIssuers` URL, so an endpoint that serves only its leaf is reported as untrusted. That matches what clients without AIA fetching see, such as OpenSSL-based tools like `curl`, Go programs on Linux, and Java with default settings. Windows CryptoAPI/Schannel, macOS Security.framework and Chrome do fetch AIA, and Firefox usually accepts such a server too because it ships known intermediates in advance. So a site that loads in a desktop browser can still be reported as untrusted here. The fix is to configure the server to send its intermediate certificates.

On macOS, Go hands verification to the system verifier (Security.framework), which can fetch AIA intermediates. The macOS binaries may therefore report a leaf-only endpoint as trusted where the Linux build does not.

### Post-quantum key exchange

`keyExchange` is the key exchange group the endpoint negotiated with the probe:

| Value | Kind |
|---|---|
| `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | Hybrid post-quantum: a classical group combined with ML-KEM. `postQuantum` is `true`. |
| `X25519`, `P-256`, `P-384`, `P-521` | Classical only: the endpoint does not use post-quantum key exchange. |

The probe leaves Go's default key exchange preferences in place. Built with Go 1.27, it offers `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` first and then the classical groups in browser order (`X25519`, `P-256`, `P-384`, `P-521`), so an endpoint that supports a hybrid group negotiates it. Hybrid groups exist only in TLS 1.3, so a TLS 1.2 connection always reports a classical group. Both fields are omitted when the connection failed and for a TLS 1.2 RSA key exchange, which uses no group. The KrakenKey API works out whether a group is post-quantum from `keyExchange` itself and does not read `postQuantum`.

The NSA's December 2026 post-quantum advisory lists only the P-384 and P-521 curves for ECDH and ECDSA. `keyCurve` tells a P-256 leaf key apart from P-384 and P-521; `keyType` is `Ed25519` for an Ed25519 key.

API versions released before these fields existed drop them when a report arrives (unknown fields are stripped, not rejected), so a newer probe can report to an older API.

### OCSP stapling and revocation

`ocspStapled` is `true` when the server included a stapled OCSP response in the handshake. The probe does not parse or validate that response, so it reports nothing about revocation status. The field is omitted from JSON output when no response was stapled.

No stapled response is normal for many certificates today. Let's Encrypt, for example, removed OCSP URLs from its certificates in May 2025 and shut down its OCSP responders in August 2025, so servers using Let's Encrypt certificates have nothing to staple.

If revocation checking is added, do not assume an OCSP responder URL can be read from the leaf. CA/Browser Forum ballot SC104 (passed 2026-09-03) changes the `authorityInformationAccess` extension in subscriber certificates from MUST to SHOULD, so a compliant leaf may have no AIA extension at all, and the `id-ad-ocsp` access method inside it was already optional. Baseline Requirements §7.1.2.11.2 requires `crlDistributionPoints` in subscriber certificates that are not short-lived and have no `id-ad-ocsp` URL, so revocation checking needs a CRL path, not only OCSP. Short-lived subscriber certificates may carry neither, since CAs are not required to support revocation for them.

## On-Demand Scan API

The probe can expose an authenticated `POST /scan` endpoint for on-demand TLS scans. This is used by KrakenKey's hosted infrastructure to power the free public TLS scanner at `krakenkey.io/scanner`.

### Configuration

```yaml
scan_api:
  enabled: true
  secret: "<minimum-32-character-secret-here>"
```

Or via environment variables:

```bash
KK_PROBE_SCAN_API_ENABLED=true
KK_PROBE_SCAN_API_SECRET=your-secret-here  # min 32 chars
```

The probe refuses to start if `scan_api.enabled` is `true` and `secret` is shorter than 32 characters.

### Request

```
POST /scan
Authorization: Bearer <secret>
Content-Type: application/json

{"host": "example.com", "port": 443}
```

### Response

Returns the same TLS scan result structure as a scheduled scan: TLS version, cipher suite, certificate metadata, chain validity, handshake latency.

### Security

- Disabled by default (`KK_PROBE_SCAN_API_ENABLED=false`)
- In `hosted` mode the probe refuses to connect to non-public addresses, checked on the resolved address at connect time (see [Private Addresses](#private-addresses)). This does not depend on checks in the KrakenKey API, and it covers names that resolve to a different address by the time the scan runs
- The `sni` (or the `host`, when no `sni` is given) must be a valid DNS hostname or IP address; anything else gets `400`
- Keep the probe off public network interfaces — expose it only on an internal bridge network
- Use a minimum 32-character cryptographically random secret

## API Key Setup

1. Log in to [KrakenKey](https://app.krakenkey.io)
2. Navigate to **API Keys** in the dashboard
3. Create a new API key
4. Set `KK_PROBE_API_KEY` to the generated key (starts with `kk_`)

## Health Endpoints

| Endpoint | Description |
|---|---|
| `GET /healthz` | Always returns `200 OK` with probe status, version, mode, and scan times |
| `GET /readyz` | Returns `503` until the first scan completes, then `200 OK` |

### `/healthz` Response

Always returns `200 OK`:

```json
{
  "status": "ok",
  "version": "0.1.0",
  "probeId": "a1b2c3d4-...",
  "mode": "standalone",
  "region": "us-east-1",
  "lastScan": "2026-03-17T12:00:00Z",
  "nextScan": "2026-03-17T13:00:00Z"
}
```

### `/readyz` Response

Returns `503 Service Unavailable` before the first scan completes:

```json
{ "status": "not ready" }
```

Returns `200 OK` after the first scan completes:

```json
{ "status": "ready" }
```

## Troubleshooting

**"api.key is required"**
Set `KK_PROBE_API_KEY` or add `api.key` to your config file.

**"API authentication failed (HTTP 401): check your API key"**
The API key is invalid or expired. Generate a new one from the KrakenKey dashboard.

**"dial tcp: ... connection refused"**
The endpoint is not reachable from the probe's network. Check firewall rules, DNS resolution, and that the service is running on the expected port.

**"dial tcp: ... i/o timeout"**
The endpoint is not responding within the configured timeout. Increase `KK_PROBE_TIMEOUT` or check network connectivity.

**"API rate limited (HTTP 429)"**
The probe is sending requests too frequently. Increase `KK_PROBE_INTERVAL`. In `connected` mode, all API keys on your account share one rate limit bucket, and each probe fetches its config once a minute.

**Probe ID keeps changing**
Ensure the state file path is persistent across restarts. When using Docker, mount a volume to `/var/lib/krakenkey-probe`.

**"scan_api.secret must be at least 32 characters"**
Generate a longer secret: `openssl rand -hex 32`

## License

Copyright (C) 2026 KrakenKey LLC. Licensed under [AGPL-3.0](LICENSE).
