package netguard

import (
	"errors"
	"net/netip"
)

// ErrInvalidSNI is returned by ValidateSNI for a server name that is not a
// valid DNS hostname.
var ErrInvalidSNI = errors.New("invalid SNI: must be a DNS hostname (letters, digits, hyphens, underscores and dots, at most 253 characters, labels at most 63)")

// ValidateSNI checks a server name before it goes into a TLS ClientHello.
//
// An empty name is allowed (no SNI is sent), and so is an IP address
// literal without a zone, because the SNI defaults to the endpoint's host
// and crypto/tls does not send an IP address as SNI. Anything else must be
// an ASCII DNS hostname: labels of letters, digits, hyphens and underscores
// (found in some internal names) separated by dots, each label 1 to 63 characters, at most 253 characters in total,
// with one optional trailing dot. Internationalized names must be given in their
// "xn--" form. Control characters, spaces, wildcards and other bytes are
// refused.
func ValidateSNI(sni string) error {
	if sni == "" {
		return nil
	}
	if ip, err := netip.ParseAddr(sni); err == nil && ip.Zone() == "" {
		return nil
	}

	name := sni
	if name[len(name)-1] == '.' {
		name = name[:len(name)-1]
	}
	if name == "" || len(name) > 253 {
		return ErrInvalidSNI
	}

	labelLen := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '.':
			if labelLen == 0 {
				return ErrInvalidSNI
			}
			labelLen = 0
			continue
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return ErrInvalidSNI
		}
		labelLen++
		if labelLen > 63 {
			return ErrInvalidSNI
		}
	}
	if labelLen == 0 {
		return ErrInvalidSNI
	}
	return nil
}
