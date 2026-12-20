package netguard

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateSNI(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	// Four labels of 63 plus three dots is 255; trim to exactly 253.
	name253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("a", 61)
	if len(name253) != 253 {
		t.Fatalf("test setup: len(name253) = %d", len(name253))
	}

	tests := []struct {
		name  string
		sni   string
		valid bool
	}{
		{"empty", "", true},
		{"simple", "example.com", true},
		{"subdomain", "api.example.com", true},
		{"single label", "localhost", true},
		{"uppercase", "Example.COM", true},
		{"digits and hyphens", "my-host-01.example.com", true},
		{"punycode", "xn--bcher-kva.example", true},
		{"trailing dot", "example.com.", true},
		{"ipv4 literal", "192.0.2.1", true},
		{"ipv6 literal", "2001:db8::1", true},
		{"label of 63", label63 + ".example.com", true},
		{"253 chars", name253, true},
		{"253 chars and trailing dot", name253 + ".", true},

		{"only dot", ".", false},
		{"two trailing dots", "example.com..", false},
		{"leading dot", ".example.com", false},
		{"empty label", "a..b", false},
		{"label of 64", strings.Repeat("a", 64) + ".example.com", false},
		{"254 chars", name253 + "a", false},
		{"CRLF", "example.com\r\nHost: evil", false},
		{"LF", "example.com\n", false},
		{"NUL", "example.com\x00.evil", false},
		{"tab", "exa\tmple.com", false},
		{"DEL", "example\x7f.com", false},
		{"space", "example .com", false},
		{"underscore", "_dmarc.example.com", true},
		{"underscore in label", "my_host.corp.example", true},
		{"wildcard", "*.example.com", false},
		{"slash", "example.com/path", false},
		{"colon port", "example.com:443", false},
		{"at sign", "user@example.com", false},
		{"non-ASCII", "bücher.example", false},
		{"zoned ipv6", "fe80::1%eth0", false},
		{"bracketed ipv6", "[2001:db8::1]", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSNI(tt.sni)
			if tt.valid && err != nil {
				t.Errorf("ValidateSNI(%q) = %v, want nil", tt.sni, err)
			}
			if !tt.valid && !errors.Is(err, ErrInvalidSNI) {
				t.Errorf("ValidateSNI(%q) = %v, want ErrInvalidSNI", tt.sni, err)
			}
		})
	}
}
