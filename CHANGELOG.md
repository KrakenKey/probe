# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.1] - 2026-12-24

### Added

- Releases are signed. `checksums.txt.sigstore.json` is a Sigstore signature for `checksums.txt`, made by the release workflow without a stored key. The README shows how to check it with cosign

### Fixed

- Reports are sent in requests of at most 90 kB. The probe sent every result of a cycle in one request, and the API refuses requests over 100 kB, so a cycle with more than about 145 endpoints lost all its results, and one endpoint whose certificate had thousands of names cost every other endpoint in the cycle its result
- A request that fails no longer stops the others. If the API refuses a request because of its content or size (`400`, `413` or `422`), the probe splits it to deliver the results that are fine. It waits for the API's rate limit between requests (up to 2 minutes per report), and stops when the key is refused or the API can't be reached. The log says how many results were not delivered
- Text from a scanned server is cleaned before it is logged, returned by `POST /scan` or reported: control characters and invalid UTF-8 are replaced by U+FFFD, subjects, issuers and errors are cut at 1,000 characters, and at most 500 SANs of up to 253 characters are kept per certificate, the limits the API stores. A result that is still too large for one request is reported with fewer SANs
- A probe that could not register at startup tries again every minute until it works. Before, it registered only at startup, so its reports were refused until it was restarted. It also registers again when the API doesn't know it (`404`), for example after the probe was deleted

## [0.6.0] - 2026-12-22

### Security

- Hosted probes no longer connect to loopback, private, link-local, carrier-grade NAT, multicast, reserved, documentation or other non-public addresses, including cloud metadata addresses such as `169.254.169.254` and `fd00:ec2::254`. Endpoints come from customers and a hosted probe resolved and dialed whatever they named, so an endpoint could read port state, resolved addresses and certificate details from KrakenKey's internal network through scan results. The check runs in the dialer on the resolved address of every connection attempt, so DNS rebinding does not get around it, and IPv4-mapped, NAT64 and 6to4 forms of a refused IPv4 address are refused too. It covers scheduled scans and `POST /scan`
- A refused scan reports `destination not allowed: address is not public` as its connection error, without the address the name resolved to. With the check on, DNS lookup errors no longer name the probe's DNS server (`lookup example.invalid: no such host` instead of `lookup example.invalid on 10.0.0.2:53: no such host`)
- The SNI is checked before it goes into the TLS ClientHello in every mode: it must be a DNS hostname (ASCII letters, digits, hyphens, underscores and dots, at most 253 characters, labels of at most 63) or an IP address. Before, the SNI from the API, the local config or `POST /scan` was sent as given, control characters included. A local endpoint with an invalid `sni` now stops the probe from starting, `POST /scan` answers `400`, and an endpoint from the API with an invalid SNI (or an invalid host when it has no SNI) gets a scan result with a connection error

### Added

- `probe.allow_private_targets` (`KK_PROBE_ALLOW_PRIVATE_TARGETS`) sets whether scans may reach non-public addresses. Default: `false` in `hosted` mode, `true` in `standalone` and `connected` mode, so self-run probes keep monitoring internal hosts as before. A hosted probe with the setting `true` logs a warning at startup
- The startup log line includes `blockPrivateTargets`
- README: "Private Addresses" section

### Changed

- Scans now stop when the probe shuts down instead of running until their timeout, since the TLS dial uses the scan's context

### Fixed

- Calls to the KrakenKey API now honor `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. The API client was built with a custom `http.Transport` that had no `Proxy` set, so connected and hosted probes ignored the proxy settings since the reporter was added and could not register or report on networks where outbound HTTPS must go through a proxy. The client now starts from a clone of Go's default transport. TLS scans still connect directly to each endpoint, by design
- README: "Outbound Proxy" section

### Build

- Built with Go 1.27.5 (was 1.26.12). The key exchange groups the probe offers are unchanged
- Releases can be cut from the Actions tab: the new `Cut release` workflow checks the version, changelog and CI result, tags `main` and starts the release workflow on the tag. Pushing a tag still works

## [0.5.0] - 2026-12-11

### Security

- Build with Go 1.26.12, which fixes `net/http` vulnerabilities reachable from the probe on Go 1.26.11: GO-2026-7049 (CVE-2026-97053, an HTTP/2 connection through an HTTPS proxy pooled under the target's authority), GO-2026-7051 (CVE-2026-97044, excessive CPU use in IDNA processing) and GO-2026-7052 (CVE-2026-97047, excessive CPU use when handling many HTTP/2 trailers)
- `go.mod` sets `toolchain go1.26.12`, every `actions/setup-go` step asks for `1.26.12` instead of `1.26`, and the Dockerfile build stage uses `golang:1.26.12-alpine` instead of the floating `golang:1.26-alpine` tag, so no build can fall back to an older patch release
- `go.mod` sets `godebug tlsdemote256ecc=0`. Go 1.26.12 put P-384 ahead of X25519 in the default curve order, which would make TLS 1.2 and classical TLS 1.3 scans report `P-384` where a browser gets `X25519`. The setting keeps the earlier order, so `keyExchange` values do not change with this release

### Added

- Scan results report the negotiated key exchange group as `connection.keyExchange` (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `P-256`, `P-384`, `P-521`) and `connection.postQuantum: true` when it is a hybrid post-quantum group. Both are omitted when the connection failed or used a TLS 1.2 RSA key exchange
- Scan results report the curve of an ECDSA leaf key as `certificate.keyCurve` (`P-256`, `P-384`, `P-521`), since `keySize` 256 does not tell P-256 apart from Ed25519
- The fields are in reports to the KrakenKey API, in `POST /scan` responses and in the `endpoint scanned` log line (`keyExchange`, `postQuantum`, and `key` such as `ECDSA P-256`). Older API versions ignore them
- README: "Post-quantum key exchange" section

## [0.4.0] - 2026-10-15

### Added

- Linux `.deb` and `.rpm` packages for amd64 and arm64 attached to each release, named like the archives (`krakenkey-probe_<version>_linux_<arch>.deb` / `.rpm`) and listed in `checksums.txt` (KrakenKey/cli#46)
- The packages install a `krakenkey-probe.service` systemd unit that runs as a new `krakenkey-probe` system user with a hardened sandbox and keeps its state in `/var/lib/krakenkey-probe`
- Default config at `/etc/krakenkey/probe.yaml` (standalone mode, mode `0640`, `root:krakenkey-probe`), kept on upgrade. The service is not enabled or started on install; edit the config, then run `sudo systemctl enable --now krakenkey-probe`
- README: "Install from .deb/.rpm" section
- Per-endpoint scan intervals in `connected` and `hosted` modes. The probe reads an optional `interval` for each endpoint in the `GET /probes/:probeId/config` response and scans each endpoint on its own schedule instead of scanning everything on the local interval. Hosted probes use the API value; connected probes treat it as a floor and use the slower of it and the local interval. Missing or invalid values fall back to the local interval; values are clamped to `1m`..`24h`
- Connected and hosted probes read the optional `lastScanAt` for each endpoint and use it as the last scan time for endpoints they have not scanned since starting, so a restart no longer rescans everything at once and then leaves a gap of almost two intervals. For an endpoint listed more than once the earliest value is used, and a missing or invalid value means the endpoint is scanned right away
- Connected and hosted probes honor `scanNow` for each endpoint: a user-requested scan runs on the next 30 second check, once per request
- README: "Scan Intervals" section

### Changed

- In `connected` and `hosted` modes the probe checks every 30 seconds which endpoints are due and scans and reports only those. A config change now scans only the new or changed endpoints instead of all of them, and an endpoint listed more than once (same host, port and SNI) is scanned once per cycle instead of once per listing
- `nextScan` in `/healthz` is the earliest time any endpoint is due in `connected` and `hosted` modes

### Build

- `actions/setup-go` uses `check-latest: true`, so CI and release builds use the newest Go 1.26 patch release instead of whatever the runner has cached (the cached 1.26.8 failed `govulncheck` on stdlib fixes in 1.26.9)

## [0.3.1] - 2026-10-05

### Security

- Build with Go 1.26 instead of end-of-life Go 1.24, picking up stdlib fixes reachable from the probe in crypto/tls, crypto/x509, encoding/asn1, net/http and net/url (GO-2026-6090, GO-2026-5856, GO-2026-4870, GO-2026-5037, GO-2026-4947, GO-2026-4946, GO-2026-5972)

### Build

- CI test job runs `govulncheck ./...` so stdlib and dependency vulnerabilities fail the build

### Documentation

- README: explain what `chainComplete` and `trusted` mean (`chainComplete` is only `true` when the server sends the root; `trusted` is the path-validation result and does not check the hostname)
- README: note that the Linux build (including the Docker image) does not fetch AIA `caIssuers` intermediates, so a leaf-only endpoint is reported as untrusted, while the macOS build uses the system verifier, which can fetch them
- README: clarify that `ocspStapled` records only whether a response was stapled, not revocation status, and that Let's Encrypt certificates no longer have OCSP to staple
- README: "Issuer chain" corrected to the leaf certificate's issuer DN, which is what the probe collects

### Advisory

- **SC104, AIA relaxed to SHOULD**: CA/Browser Forum ballot passed 2026-09-03 and its IPR review period ended 2026-10-03; it is not yet in a published Baseline Requirements version (latest published is v2.3.0). `authorityInformationAccess` becomes SHOULD in subscriber certificates, so a compliant leaf may have no AIA extension and no `id-ad-ocsp` URL. No probe change is needed today because stapling detection reads the handshake, not the certificate. Any future revocation checking must treat a missing OCSP URL as expected and fall back to `crlDistributionPoints` (BR §7.1.2.11.2)

## [0.3.0] - 2026-09-04

### Changed

- State file now written with `0600` permissions instead of `0644` (#31)
- Graceful-shutdown timeout uses a `time.Second` literal instead of a raw nanosecond constant; Go bumped to 1.24.0 (#31)

### Build

- All workflow actions bumped to Node24-capable majors ahead of GitHub's Node20 removal; golangci-lint v2 with restored deferred-Close errcheck exclusions (#33)

## [0.2.0] - 2026-05-03

### Added

- `POST /scan` endpoint — authenticated on-demand scan API, disabled by default; enable with `KK_PROBE_SCAN_API_ENABLED=true` (or `scan_api.enabled` in YAML)
- Bearer-token authentication for the scan API via `KK_PROBE_SCAN_API_SECRET` (`scan_api.secret`); startup fails if the secret is shorter than 32 characters while the scan API is enabled
- `ScanAPIConfig` struct in probe configuration
- Used by the KrakenKey API's `POST /public/scan` (`PublicScanModule`) to proxy free TLS scan requests to hosted probes
- **On-Demand Scan API** section in README covering config, request format, response shape, and security guidance (#16)

## [0.1.0] - 2026-03-17

### Added

- TLS endpoint scanner with certificate metadata extraction (subject, SANs, issuer, chain, expiry, fingerprint, key type, signature algorithm)
- Connection metadata collection (TLS version, cipher suite, handshake latency, OCSP stapling)
- Three operating modes: `standalone`, `connected`, and `hosted`
- KrakenKey API integration for probe registration and result reporting
- Health check server with `/healthz` and `/readyz` endpoints
- Configurable scan interval (1m to 24h) with immediate first scan on startup
- YAML config file with environment variable overrides (`KK_PROBE_*` prefix)
- Persistent probe ID across restarts via state file
- Graceful shutdown on SIGINT/SIGTERM
- Multi-platform Docker images (linux/amd64, linux/arm64) via GoReleaser
- CI pipeline with lint, test, and build matrix
- Kubernetes deployment example with ConfigMap, Secrets, and health probes

[0.1.0]: https://github.com/krakenkey/probe/releases/tag/v0.1.0
[0.2.0]: https://github.com/krakenkey/probe/releases/tag/v0.2.0
[0.3.0]: https://github.com/krakenkey/probe/releases/tag/v0.3.0
[0.3.1]: https://github.com/krakenkey/probe/releases/tag/v0.3.1
[0.4.0]: https://github.com/krakenkey/probe/releases/tag/v0.4.0
[0.5.0]: https://github.com/krakenkey/probe/releases/tag/v0.5.0
[0.6.0]: https://github.com/krakenkey/probe/releases/tag/v0.6.0
[0.6.1]: https://github.com/krakenkey/probe/releases/tag/v0.6.1
