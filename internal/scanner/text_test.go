package scanner

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"CN=example.com":             "CN=example.com",
		"a\x00b\x1b[31m\u009b":       "a\ufffdb\ufffd[31m\ufffd",
		"bad \xff byte":              "bad \ufffd byte",
		"0123456789abcdefghijklmnop": "0123456789abcdefghij",
		"müller ünï":                 "müller ünï",
	} {
		if got := cleanText(in, 20); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
}

// What a server puts in its certificate is bounded and has no control
// characters by the time it is in a result.
func TestScanEndpointBoundsCertificateText(t *testing.T) {
	names := []string{"a\x00b.example.com"}
	for i := range 6000 {
		names = append(names, fmt.Sprintf("host%05d.example.com", i))
	}
	_, _, port := newTestTLSServer(t, func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: "x\x00" + strings.Repeat("y", 5000)}
		c.DNSNames = names
	})
	res := ScanEndpoint(context.Background(), EndpointResult{Host: "127.0.0.1", Port: port, SNI: "example.com"}, Options{Timeout: 5 * time.Second})
	if !res.Connection.Success || res.Certificate == nil {
		t.Fatalf("scan failed: %+v", res.Connection)
	}
	c := res.Certificate
	if len(c.SANs) != maxSANs || c.SANs[0] != "a\ufffdb.example.com" {
		t.Errorf("%d SANs, first %q", len(c.SANs), c.SANs[0])
	}
	for _, s := range []string{c.Subject, c.Issuer} {
		if len([]rune(s)) != maxTextLength || strings.Contains(s, "\x00") {
			t.Errorf("text of %d characters, NUL: %v", len([]rune(s)), strings.Contains(s, "\x00"))
		}
	}
}
