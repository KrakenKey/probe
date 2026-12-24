package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/krakenkey/probe/internal/netguard"
)

// Options controls how endpoints are scanned.
type Options struct {
	// Timeout bounds the TCP connect and the TLS handshake together.
	Timeout time.Duration
	// BlockPrivate refuses connections to addresses that are not public
	// (loopback, private, link-local, metadata and other special-purpose
	// ranges; see netguard.IsPublic). The check runs on each address the
	// dialer connects to, after DNS resolution. Hosted probes turn it on;
	// see config.Config.BlockPrivateTargets.
	BlockPrivate bool
}

// ScanEndpoint connects to host:port via TLS and extracts certificate and
// connection metadata. It uses crypto/tls from the standard library.
func ScanEndpoint(ctx context.Context, ep EndpointResult, opts Options) *ScanResult {
	result := &ScanResult{Endpoint: ep}

	if err := netguard.ValidateSNI(ep.SNI); err != nil {
		return failed(result, err.Error())
	}

	addr := net.JoinHostPort(ep.Host, fmt.Sprintf("%d", ep.Port))

	// Dial the endpoint directly and never through HTTPS_PROXY/HTTP_PROXY,
	// even though the reporter's API client honors them. A probe exists to
	// observe the real endpoint's handshake: through a CONNECT proxy the
	// result would depend on the proxy's reachability and policy, and through
	// a TLS-inspecting proxy the probe would record the proxy's certificate
	// instead of the endpoint's. tls.Dialer has no proxy support, so keep it
	// that way if this code changes. A proxy would also bypass the
	// BlockPrivate check, which needs to see the address actually dialed.
	netDialer := &net.Dialer{Timeout: opts.Timeout}
	if opts.BlockPrivate {
		netDialer.Control = netguard.Control
	}

	// CurvePreferences is left unset on purpose: Go 1.27's default offers
	// the hybrid post-quantum groups (X25519MLKEM768, SecP256r1MLKEM768,
	// SecP384r1MLKEM1024) ahead of the classical ones, so the scan records
	// what a current client would negotiate. Setting it would drop them
	// unless they are listed. go.mod sets GODEBUG tlsdemote256ecc=0 so the
	// classical fallback stays X25519 first, as browsers order it, instead
	// of the P-384-first order Go 1.26.12 made the default.
	tlsCfg := &tls.Config{
		ServerName:         ep.SNI,
		InsecureSkipVerify: true, // we verify trust separately
	}
	dialer := &tls.Dialer{NetDialer: netDialer, Config: tlsCfg}

	start := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	latency := time.Since(start)

	if err != nil {
		// The *net.OpError around the guard's error names the resolved
		// address; report the guard's text alone so the result does not
		// show what the name resolved to.
		if errors.Is(err, netguard.ErrDestinationNotAllowed) {
			return failed(result, netguard.ErrDestinationNotAllowed.Error())
		}
		if opts.BlockPrivate {
			return failed(result, withoutResolver(err).Error())
		}
		return failed(result, err.Error())
	}
	defer rawConn.Close()
	conn := rawConn.(*tls.Conn)

	state := conn.ConnectionState()

	result.Connection = ConnectionResult{
		Success:     true,
		LatencyMs:   latency.Milliseconds(),
		TLSVersion:  tlsVersionString(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		OCSPStapled: len(state.OCSPResponse) > 0,
	}

	// CurveID is zero for a TLS 1.2 RSA key exchange, which has no group.
	if state.CurveID != 0 {
		result.Connection.KeyExchange = KeyExchangeName(state.CurveID)
		result.Connection.PostQuantum = IsPostQuantumHybrid(state.CurveID)
	}

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		result.Certificate = extractCertInfo(leaf, state)
	}

	return result
}

// withoutResolver drops the DNS server address from a lookup error, which
// Go's resolver includes ("lookup example.invalid on 10.0.0.2:53: no such
// host"). A guarded (hosted) probe reports its errors to customers, and the
// resolver address would tell them about the probe's internal network.
func withoutResolver(err error) error {
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || dnsErr.Server == "" {
		return err
	}
	redacted := *dnsErr
	redacted.Server = ""
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		op := *opErr
		op.Err = &redacted
		return &op
	}
	return &redacted
}

// failed records a connection failure on result and returns it.
func failed(result *ScanResult, msg string) *ScanResult {
	msg = cleanText(msg, maxTextLength)
	result.Connection = ConnectionResult{
		Success: false,
		Error:   &msg,
	}
	return result
}

// ScanAll scans all endpoints concurrently and returns results in order.
func ScanAll(ctx context.Context, endpoints []EndpointResult, opts Options) []ScanResult {
	results := make([]ScanResult, len(endpoints))
	done := make(chan int, len(endpoints))

	for i, ep := range endpoints {
		go func(idx int, endpoint EndpointResult) {
			r := ScanEndpoint(ctx, endpoint, opts)
			results[idx] = *r
			done <- idx
		}(i, ep)
	}

	for range endpoints {
		<-done
	}

	return results
}

func extractCertInfo(leaf *x509.Certificate, state tls.ConnectionState) *CertificateResult {
	daysUntilExpiry := int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24))

	fingerprint := sha256.Sum256(leaf.Raw)
	fpStr := formatFingerprint(fingerprint[:])

	keyType, keySize, keyCurve := keyInfo(leaf)

	chainDepth := len(state.PeerCertificates)
	chainComplete := isChainComplete(state.PeerCertificates)

	trusted := verifyTrust(leaf, state.PeerCertificates)

	return &CertificateResult{
		Subject:            cleanText(leaf.Subject.String(), maxTextLength),
		SANs:               cleanSANs(leaf.DNSNames),
		Issuer:             cleanText(leaf.Issuer.String(), maxTextLength),
		SerialNumber:       formatSerial(leaf.SerialNumber.Bytes()),
		NotBefore:          leaf.NotBefore,
		NotAfter:           leaf.NotAfter,
		DaysUntilExpiry:    daysUntilExpiry,
		KeyType:            keyType,
		KeySize:            keySize,
		KeyCurve:           keyCurve,
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		Fingerprint:        "SHA256:" + fpStr,
		ChainDepth:         chainDepth,
		ChainComplete:      chainComplete,
		Trusted:            trusted,
	}
}

func verifyTrust(leaf *x509.Certificate, chain []*x509.Certificate) bool {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}

	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}

	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
	})
	return err == nil
}

func isChainComplete(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return false
	}
	last := chain[len(chain)-1]
	return last.IsCA && last.CheckSignatureFrom(last) == nil
}

// keyInfo returns the leaf key's type, size in bits and, for ECDSA keys,
// the curve name ("P-256", "P-384", "P-521"). keySize alone does not tell
// an ECDSA P-256 key from an Ed25519 key, so the curve is reported too.
func keyInfo(cert *x509.Certificate) (keyType string, keySize int, keyCurve string) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen(), ""
	case *ecdsa.PublicKey:
		params := pub.Params()
		return "ECDSA", params.BitSize, params.Name
	default:
		if cert.PublicKeyAlgorithm == x509.Ed25519 {
			return "Ed25519", 256, ""
		}
		return cert.PublicKeyAlgorithm.String(), 0, ""
	}
}

// KeyExchangeName returns the standard name of a TLS key exchange group:
// the IANA name for hybrid post-quantum groups (X25519MLKEM768,
// SecP256r1MLKEM768, SecP384r1MLKEM1024), X25519, and P-256, P-384 and
// P-521 for the NIST curves. Groups Go does not name come back as
// "CurveID(n)".
func KeyExchangeName(id tls.CurveID) string {
	switch id {
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		// X25519, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
		// already have their standard names.
		return id.String()
	}
}

// IsPostQuantumHybrid reports whether id is a hybrid key exchange that
// combines a classical group with ML-KEM.
func IsPostQuantumHybrid(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown (0x%04x)", v)
	}
}

func formatFingerprint(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02x", v)
	}
	return strings.Join(parts, ":")
}

func formatSerial(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02x", v)
	}
	return strings.Join(parts, ":")
}
