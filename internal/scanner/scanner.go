package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math"
	"net"
	"strings"
	"time"
)

// ScanEndpoint connects to host:port via TLS and extracts certificate and
// connection metadata. It uses crypto/tls from the standard library.
func ScanEndpoint(ctx context.Context, ep EndpointResult, timeout time.Duration) *ScanResult {
	result := &ScanResult{Endpoint: ep}

	addr := net.JoinHostPort(ep.Host, fmt.Sprintf("%d", ep.Port))

	// Dial the endpoint directly and never through HTTPS_PROXY/HTTP_PROXY,
	// even though the reporter's API client honors them. A probe exists to
	// observe the real endpoint's handshake: through a CONNECT proxy the
	// result would depend on the proxy's reachability and policy, and through
	// a TLS-inspecting proxy the probe would record the proxy's certificate
	// instead of the endpoint's. tls.DialWithDialer has no proxy support, so
	// keep it that way if this code changes.
	dialer := &net.Dialer{Timeout: timeout}

	// CurvePreferences is left unset on purpose: Go 1.26's default offers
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

	start := time.Now()
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	latency := time.Since(start)

	if err != nil {
		errStr := err.Error()
		result.Connection = ConnectionResult{
			Success: false,
			Error:   &errStr,
		}
		return result
	}
	defer conn.Close()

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

// ScanAll scans all endpoints concurrently and returns results in order.
func ScanAll(ctx context.Context, endpoints []EndpointResult, timeout time.Duration) []ScanResult {
	results := make([]ScanResult, len(endpoints))
	done := make(chan int, len(endpoints))

	for i, ep := range endpoints {
		go func(idx int, endpoint EndpointResult) {
			r := ScanEndpoint(ctx, endpoint, timeout)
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
		Subject:            leaf.Subject.String(),
		SANs:               leaf.DNSNames,
		Issuer:             leaf.Issuer.String(),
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
