package scanner

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits for text that comes from the scanned server, whose operator decides
// how long it is. They match what the KrakenKey API stores.
const (
	// maxTextLength is the most characters kept of a subject, issuer or
	// connection error.
	maxTextLength = 1000
	// maxSANLength is the most characters kept of one subject alternative
	// name. A DNS name has at most 253.
	maxSANLength = 253
	// maxSANs is the most subject alternative names kept per certificate.
	// Public CAs issue certificates with up to 100, and some large sites
	// have a few hundred.
	maxSANs = 500
)

// cleanText returns at most limit characters of s, with every control
// character and every byte that is not valid UTF-8 replaced by U+FFFD. They
// are replaced and not removed, so "a\x00b.example.com" can't read as
// "ab.example.com".
func cleanText(s string, limit int) string {
	clean := true
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			clean = false
		}
		n++
	}
	if clean && n <= limit {
		return s
	}
	var b strings.Builder
	n = 0
	for _, r := range s {
		if n == limit {
			break
		}
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// cleanSANs returns the names to report: at most maxSANs, each cleaned.
func cleanSANs(names []string) []string {
	if len(names) > maxSANs {
		names = names[:maxSANs]
	}
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = cleanText(name, maxSANLength)
	}
	return out
}
