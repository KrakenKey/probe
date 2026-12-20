package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/krakenkey/probe/internal/netguard"
)

// newTestTLSServer starts a TLS listener with a self-signed certificate and
// returns the listener, the leaf certificate, and the port.
func newTestTLSServer(t *testing.T, opts ...func(*x509.Certificate)) (net.Listener, *x509.Certificate, int) {
	t.Helper()
	return newTestTLSServerWithConfig(t, nil, opts...)
}

// newTestTLSServerWithConfig is newTestTLSServer with a hook that can change
// the server's tls.Config (for example its CurvePreferences) before it
// starts listening.
func newTestTLSServerWithConfig(t *testing.T, configure func(*tls.Config), opts ...func(*x509.Certificate)) (net.Listener, *x509.Certificate, int) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test.example.com"},
		DNSNames:              []string{"test.example.com", "www.test.example.com"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true, // self-signed acts as its own root
		BasicConstraintsValid: true,
	}

	for _, opt := range opts {
		opt(tmpl)
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}

	serverCfg := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}
	if configure != nil {
		configure(serverCfg)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	// Accept connections in the background
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tlsConn := c.(*tls.Conn)
				_ = tlsConn.Handshake()
			}(conn)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	return ln, cert, port
}

func TestScanEndpointSuccess(t *testing.T) {
	_, cert, port := newTestTLSServer(t)

	ep := EndpointResult{
		Host: "127.0.0.1",
		Port: port,
		SNI:  "test.example.com",
	}

	result := ScanEndpoint(context.Background(), ep, Options{Timeout: 5 * time.Second})

	if !result.Connection.Success {
		t.Fatalf("expected success, got error: %v", result.Connection.Error)
	}
	if result.Connection.Error != nil {
		t.Errorf("expected nil error, got %q", *result.Connection.Error)
	}
	if result.Connection.LatencyMs < 0 {
		t.Errorf("expected non-negative latency, got %d", result.Connection.LatencyMs)
	}
	if result.Connection.TLSVersion == "" {
		t.Error("expected TLS version, got empty")
	}
	if result.Connection.CipherSuite == "" {
		t.Error("expected cipher suite, got empty")
	}

	if result.Certificate == nil {
		t.Fatal("expected certificate result, got nil")
	}

	c := result.Certificate
	if c.Subject == "" {
		t.Error("expected subject, got empty")
	}
	if len(c.SANs) != 2 {
		t.Errorf("expected 2 SANs, got %d: %v", len(c.SANs), c.SANs)
	}
	if c.Issuer == "" {
		t.Error("expected issuer, got empty")
	}
	if c.SerialNumber == "" {
		t.Error("expected serial number, got empty")
	}
	if c.NotBefore.IsZero() || c.NotAfter.IsZero() {
		t.Error("expected valid notBefore/notAfter")
	}
	if c.DaysUntilExpiry < 89 || c.DaysUntilExpiry > 91 {
		t.Errorf("expected ~90 days until expiry, got %d", c.DaysUntilExpiry)
	}
	if c.KeyType != "ECDSA" {
		t.Errorf("expected ECDSA key type, got %q", c.KeyType)
	}
	if c.KeySize != 256 {
		t.Errorf("expected 256-bit key, got %d", c.KeySize)
	}
	if c.SignatureAlgorithm == "" {
		t.Error("expected signature algorithm, got empty")
	}
	if c.Fingerprint == "" || c.Fingerprint[:7] != "SHA256:" {
		t.Errorf("expected SHA256: fingerprint, got %q", c.Fingerprint)
	}
	if c.ChainDepth != 1 {
		t.Errorf("expected chain depth 1, got %d", c.ChainDepth)
	}

	_ = cert
}

func TestScanEndpointExpiredCert(t *testing.T) {
	_, _, port := newTestTLSServer(t, func(tmpl *x509.Certificate) {
		tmpl.NotBefore = time.Now().Add(-365 * 24 * time.Hour)
		tmpl.NotAfter = time.Now().Add(-1 * 24 * time.Hour)
	})

	ep := EndpointResult{
		Host: "127.0.0.1",
		Port: port,
		SNI:  "test.example.com",
	}

	result := ScanEndpoint(context.Background(), ep, Options{Timeout: 5 * time.Second})

	// Should still connect (InsecureSkipVerify=true)
	if !result.Connection.Success {
		t.Fatalf("expected success even for expired cert, got error: %v", result.Connection.Error)
	}

	if result.Certificate == nil {
		t.Fatal("expected certificate result, got nil")
	}

	if result.Certificate.DaysUntilExpiry >= 0 {
		t.Errorf("expected negative days until expiry for expired cert, got %d", result.Certificate.DaysUntilExpiry)
	}

	// Self-signed expired cert should not be trusted
	if result.Certificate.Trusted {
		t.Error("expected expired cert to not be trusted")
	}
}

func TestScanEndpointConnectionRefused(t *testing.T) {
	// Use a port that (almost certainly) has nothing listening
	ep := EndpointResult{
		Host: "127.0.0.1",
		Port: 19999,
		SNI:  "test.example.com",
	}

	result := ScanEndpoint(context.Background(), ep, Options{Timeout: 2 * time.Second})

	if result.Connection.Success {
		t.Fatal("expected connection failure")
	}
	if result.Connection.Error == nil {
		t.Fatal("expected error message")
	}
	if result.Certificate != nil {
		t.Error("expected nil certificate on connection failure")
	}
}

func TestScanEndpointTimeout(t *testing.T) {
	// Create a TCP listener that accepts but never completes TLS handshake
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold connection open, never respond
			go func(c net.Conn) {
				buf := make([]byte, 1024)
				_, _ = c.Read(buf) // block until closed
				c.Close()
			}(conn)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	ep := EndpointResult{
		Host: "127.0.0.1",
		Port: port,
		SNI:  "test.example.com",
	}

	start := time.Now()
	result := ScanEndpoint(context.Background(), ep, Options{Timeout: 1 * time.Second})
	elapsed := time.Since(start)

	if result.Connection.Success {
		t.Fatal("expected timeout failure")
	}
	if result.Connection.Error == nil {
		t.Fatal("expected error message")
	}
	if elapsed > 3*time.Second {
		t.Errorf("timeout took too long: %v", elapsed)
	}
}

func TestScanEndpointTLSVersion(t *testing.T) {
	_, _, port := newTestTLSServer(t)

	ep := EndpointResult{
		Host: "127.0.0.1",
		Port: port,
		SNI:  "test.example.com",
	}

	result := ScanEndpoint(context.Background(), ep, Options{Timeout: 5 * time.Second})

	if !result.Connection.Success {
		t.Fatalf("expected success, got error: %v", result.Connection.Error)
	}

	// Go's TLS implementation should negotiate TLS 1.3 by default
	if result.Connection.TLSVersion != "TLS 1.3" {
		t.Errorf("expected TLS 1.3, got %q", result.Connection.TLSVersion)
	}
}

func TestScanEndpointSNIDefault(t *testing.T) {
	ep := EndpointResult{
		Host: "127.0.0.1",
		Port: 443,
		SNI:  "",
	}

	// Just verify EndpointFromConfig sets SNI
	from := EndpointFromConfig(struct {
		Host string `yaml:"host" json:"host"`
		Port int    `yaml:"port" json:"port"`
		SNI  string `yaml:"sni"  json:"sni,omitempty"`
	}{Host: "example.com", Port: 443})
	if from.SNI != "example.com" {
		t.Errorf("expected SNI to default to host, got %q", from.SNI)
	}

	_ = ep
}

func TestScanEndpointBlockPrivateRefusesLoopback(t *testing.T) {
	_, _, port := newTestTLSServer(t)
	ep := EndpointResult{Host: "127.0.0.1", Port: port, SNI: "test.example.com"}

	open := ScanEndpoint(context.Background(), ep, Options{Timeout: 5 * time.Second})
	if !open.Connection.Success {
		t.Fatalf("unguarded scan: expected success, got error: %v", *open.Connection.Error)
	}

	guarded := ScanEndpoint(context.Background(), ep, Options{Timeout: 5 * time.Second, BlockPrivate: true})
	if guarded.Connection.Success {
		t.Fatal("guarded scan of 127.0.0.1: expected failure, got success")
	}
	if guarded.Certificate != nil {
		t.Error("guarded scan of 127.0.0.1: expected no certificate details")
	}
	if guarded.Connection.Error == nil {
		t.Fatal("guarded scan of 127.0.0.1: expected an error")
	}
	if got, want := *guarded.Connection.Error, netguard.ErrDestinationNotAllowed.Error(); got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
}

func TestScanEndpointBlockPrivateRefusesNameResolvingToLoopback(t *testing.T) {
	_, _, port := newTestTLSServer(t)

	// "localhost" resolves to 127.0.0.1 and/or ::1. The guard runs on the
	// resolved address, so the name alone does not get past it.
	result := ScanEndpoint(context.Background(), EndpointResult{
		Host: "localhost",
		Port: port,
		SNI:  "test.example.com",
	}, Options{Timeout: 5 * time.Second, BlockPrivate: true})

	if result.Connection.Success {
		t.Fatal("expected failure, got success")
	}
	errStr := *result.Connection.Error
	if errStr != netguard.ErrDestinationNotAllowed.Error() {
		t.Errorf("error = %q, want %q", errStr, netguard.ErrDestinationNotAllowed.Error())
	}
	for _, leak := range []string{"127.0.0.1", "::1", strconv.Itoa(port)} {
		if strings.Contains(errStr, leak) {
			t.Errorf("error %q reveals the resolved address (%s)", errStr, leak)
		}
	}
}

func TestScanEndpointBlockPrivateClosedPortDoesNotRevealState(t *testing.T) {
	// With the guard on, a closed private port gives the same error as an
	// open one, so port state cannot be read from results.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	ln.Close()

	result := ScanEndpoint(context.Background(), EndpointResult{Host: "127.0.0.1", Port: port},
		Options{Timeout: time.Second, BlockPrivate: true})
	if result.Connection.Success {
		t.Fatal("expected failure")
	}
	if got, want := *result.Connection.Error, netguard.ErrDestinationNotAllowed.Error(); got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
}

func TestWithoutResolver(t *testing.T) {
	dnsErr := &net.DNSError{Err: "no such host", Name: "nope.invalid", Server: "10.0.0.2:53", IsNotFound: true}
	err := &net.OpError{Op: "dial", Net: "tcp", Err: dnsErr}
	if !strings.Contains(err.Error(), "10.0.0.2") {
		t.Fatalf("test setup: %q should name the resolver", err)
	}

	got := withoutResolver(err)
	if want := "dial tcp: lookup nope.invalid: no such host"; got.Error() != want {
		t.Errorf("withoutResolver() = %q, want %q", got, want)
	}
	if dnsErr.Server != "10.0.0.2:53" {
		t.Error("withoutResolver changed the original error")
	}

	other := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	if got := withoutResolver(other); got != other {
		t.Errorf("withoutResolver() of a non-DNS error = %v, want it unchanged", got)
	}
}

func TestScanEndpointInvalidSNI(t *testing.T) {
	_, _, port := newTestTLSServer(t)

	for _, sni := range []string{"test.example.com\r\nX-Injected: 1", "bad\x00name.example.com", strings.Repeat("a", 254)} {
		for _, block := range []bool{false, true} {
			result := ScanEndpoint(context.Background(), EndpointResult{
				Host: "127.0.0.1",
				Port: port,
				SNI:  sni,
			}, Options{Timeout: 5 * time.Second, BlockPrivate: block})

			if result.Connection.Success {
				t.Fatalf("SNI %q (BlockPrivate=%v): expected failure, got success", sni, block)
			}
			if got, want := *result.Connection.Error, netguard.ErrInvalidSNI.Error(); got != want {
				t.Errorf("SNI %q (BlockPrivate=%v): error = %q, want %q", sni, block, got, want)
			}
		}
	}
}

func TestScanAllConcurrent(t *testing.T) {
	_, _, port1 := newTestTLSServer(t)
	_, _, port2 := newTestTLSServer(t)

	endpoints := []EndpointResult{
		{Host: "127.0.0.1", Port: port1, SNI: "test.example.com"},
		{Host: "127.0.0.1", Port: port2, SNI: "test.example.com"},
		{Host: "127.0.0.1", Port: 19998, SNI: "unreachable.example.com"}, // will fail
	}

	results := ScanAll(context.Background(), endpoints, Options{Timeout: 2 * time.Second})

	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}

	// First two should succeed
	if !results[0].Connection.Success {
		t.Errorf("results[0] expected success, got error: %v", results[0].Connection.Error)
	}
	if !results[1].Connection.Success {
		t.Errorf("results[1] expected success, got error: %v", results[1].Connection.Error)
	}

	// Third should fail
	if results[2].Connection.Success {
		t.Error("results[2] expected failure for unreachable endpoint")
	}

	// Results should be in order
	if results[0].Endpoint.Port != port1 {
		t.Errorf("results[0] port = %d, want %d", results[0].Endpoint.Port, port1)
	}
	if results[1].Endpoint.Port != port2 {
		t.Errorf("results[1] port = %d, want %d", results[1].Endpoint.Port, port2)
	}
}

func TestTLSVersionString(t *testing.T) {
	tests := []struct {
		version uint16
		want    string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
		{tls.VersionTLS12, "TLS 1.2"},
		{tls.VersionTLS13, "TLS 1.3"},
		{0x0000, "unknown (0x0000)"},
	}

	for _, tt := range tests {
		got := tlsVersionString(tt.version)
		if got != tt.want {
			t.Errorf("tlsVersionString(0x%04x) = %q, want %q", tt.version, got, tt.want)
		}
	}
}

func TestFormatFingerprint(t *testing.T) {
	got := formatFingerprint([]byte{0xab, 0xcd, 0xef, 0x01})
	want := "ab:cd:ef:01"
	if got != want {
		t.Errorf("formatFingerprint = %q, want %q", got, want)
	}
}

func TestFormatSerial(t *testing.T) {
	got := formatSerial([]byte{0x04, 0xab, 0xcd})
	want := "04:ab:cd"
	if got != want {
		t.Errorf("formatSerial = %q, want %q", got, want)
	}
}

// scanWithServerCurves scans a local server that only accepts the given key
// exchange groups (and, when maxVersion is set, TLS versions up to it).
func scanWithServerCurves(t *testing.T, maxVersion uint16, curves ...tls.CurveID) *ScanResult {
	t.Helper()
	_, _, port := newTestTLSServerWithConfig(t, func(c *tls.Config) {
		c.CurvePreferences = curves
		c.MaxVersion = maxVersion
	})
	result := ScanEndpoint(context.Background(), EndpointResult{
		Host: "127.0.0.1",
		Port: port,
		SNI:  "test.example.com",
	}, Options{Timeout: 5 * time.Second})
	if !result.Connection.Success {
		t.Fatalf("expected success, got error: %v", *result.Connection.Error)
	}
	return result
}

func TestScanEndpointKeyExchange(t *testing.T) {
	tests := []struct {
		name        string
		maxVersion  uint16
		curves      []tls.CurveID
		want        string
		postQuantum bool
	}{
		// A server that only accepts a hybrid group fails the handshake
		// unless the probe offers it, so these also check that the probe's
		// default TLS config offers all three hybrid groups.
		{"X25519MLKEM768", 0, []tls.CurveID{tls.X25519MLKEM768}, "X25519MLKEM768", true},
		{"SecP256r1MLKEM768", 0, []tls.CurveID{tls.SecP256r1MLKEM768}, "SecP256r1MLKEM768", true},
		{"SecP384r1MLKEM1024", 0, []tls.CurveID{tls.SecP384r1MLKEM1024}, "SecP384r1MLKEM1024", true},
		{"X25519 only", 0, []tls.CurveID{tls.X25519}, "X25519", false},
		{"P-256 only", 0, []tls.CurveID{tls.CurveP256}, "P-256", false},
		{"P-384 only", 0, []tls.CurveID{tls.CurveP384}, "P-384", false},
		{"hybrid preferred over X25519", 0, []tls.CurveID{tls.X25519, tls.X25519MLKEM768}, "X25519MLKEM768", true},
		// Hybrid groups are TLS 1.3 only.
		{"TLS 1.2 ECDHE", tls.VersionTLS12, nil, "X25519", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := scanWithServerCurves(t, tt.maxVersion, tt.curves...)
			if result.Connection.KeyExchange != tt.want {
				t.Errorf("KeyExchange = %q, want %q", result.Connection.KeyExchange, tt.want)
			}
			if result.Connection.PostQuantum != tt.postQuantum {
				t.Errorf("PostQuantum = %v, want %v", result.Connection.PostQuantum, tt.postQuantum)
			}
		})
	}
}

func TestScanEndpointKeyExchangeJSON(t *testing.T) {
	result := scanWithServerCurves(t, 0, tls.X25519MLKEM768)
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Connection struct {
			KeyExchange string `json:"keyExchange"`
			PostQuantum bool   `json:"postQuantum"`
		} `json:"connection"`
		Certificate struct {
			KeyCurve string `json:"keyCurve"`
		} `json:"certificate"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Connection.KeyExchange != "X25519MLKEM768" || !decoded.Connection.PostQuantum {
		t.Errorf("connection = %+v, want keyExchange X25519MLKEM768 and postQuantum true", decoded.Connection)
	}
	if decoded.Certificate.KeyCurve != "P-256" {
		t.Errorf("certificate.keyCurve = %q, want P-256", decoded.Certificate.KeyCurve)
	}
}

func TestScanEndpointFailureOmitsKeyExchange(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	ln.Close()

	result := ScanEndpoint(context.Background(), EndpointResult{Host: "127.0.0.1", Port: port}, Options{Timeout: time.Second})
	if result.Connection.Success {
		t.Fatal("expected failure")
	}
	data, err := json.Marshal(result.Connection)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "keyExchange") || strings.Contains(string(data), "postQuantum") {
		t.Errorf("failed connection JSON should omit keyExchange and postQuantum: %s", data)
	}
}

func TestKeyExchangeName(t *testing.T) {
	tests := []struct {
		id   tls.CurveID
		want string
		pq   bool
	}{
		{tls.X25519MLKEM768, "X25519MLKEM768", true},
		{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768", true},
		{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", true},
		{tls.X25519, "X25519", false},
		{tls.CurveP256, "P-256", false},
		{tls.CurveP384, "P-384", false},
		{tls.CurveP521, "P-521", false},
		{tls.CurveID(0x1234), "CurveID(4660)", false},
	}
	for _, tt := range tests {
		if got := KeyExchangeName(tt.id); got != tt.want {
			t.Errorf("KeyExchangeName(%d) = %q, want %q", tt.id, got, tt.want)
		}
		if got := IsPostQuantumHybrid(tt.id); got != tt.pq {
			t.Errorf("IsPostQuantumHybrid(%d) = %v, want %v", tt.id, got, tt.pq)
		}
	}
}

func TestKeyInfo(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		cert      *x509.Certificate
		wantType  string
		wantSize  int
		wantCurve string
	}{
		{"ECDSA P-256", &x509.Certificate{PublicKey: &p256.PublicKey, PublicKeyAlgorithm: x509.ECDSA}, "ECDSA", 256, "P-256"},
		{"ECDSA P-384", &x509.Certificate{PublicKey: &p384.PublicKey, PublicKeyAlgorithm: x509.ECDSA}, "ECDSA", 384, "P-384"},
		{"Ed25519", &x509.Certificate{PublicKey: edPub, PublicKeyAlgorithm: x509.Ed25519}, "Ed25519", 256, ""},
		{"RSA", &x509.Certificate{PublicKey: &rsaKey.PublicKey, PublicKeyAlgorithm: x509.RSA}, "RSA", 2048, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotType, gotSize, gotCurve := keyInfo(tt.cert)
			if gotType != tt.wantType || gotSize != tt.wantSize || gotCurve != tt.wantCurve {
				t.Errorf("keyInfo = (%q, %d, %q), want (%q, %d, %q)",
					gotType, gotSize, gotCurve, tt.wantType, tt.wantSize, tt.wantCurve)
			}
		})
	}
}
