// Package netguard keeps the probe's TLS scans away from addresses it must
// not reach and checks the server names it sends.
//
// A hosted probe runs on KrakenKey's network and scans endpoints that any
// customer configures through the API. Without a guard, a customer could
// point an endpoint at 127.0.0.1, a private address or a cloud metadata
// service and read port state and certificate details from the results.
// Checking the name when the endpoint is created is not enough, because
// the name can resolve to a different address by the time the probe scans
// it (DNS rebinding). The guard therefore runs in net.Dialer.Control, on
// the address the socket is about to connect to, after resolution.
package netguard

import (
	"errors"
	"net/netip"
	"syscall"
)

// ErrDestinationNotAllowed is returned by Control when the address being
// dialed is not a public unicast address. Its text does not include the
// address, so a scan result that carries it does not reveal what a name
// resolved to.
var ErrDestinationNotAllowed = errors.New("destination not allowed: address is not public")

// blockedV4 lists the IPv4 ranges that are never scanned when the guard is
// on. Sources: RFC 6890 and the IANA IPv4 Special-Purpose Address Registry.
var blockedV4 = mustPrefixes(
	"0.0.0.0/8",          // "this network" (RFC 791), includes 0.0.0.0
	"10.0.0.0/8",         // private (RFC 1918)
	"100.64.0.0/10",      // carrier-grade NAT shared space (RFC 6598)
	"127.0.0.0/8",        // loopback
	"169.254.0.0/16",     // link-local, includes 169.254.169.254 metadata
	"172.16.0.0/12",      // private (RFC 1918)
	"192.0.0.0/24",       // IETF protocol assignments (RFC 6890)
	"192.0.2.0/24",       // documentation TEST-NET-1 (RFC 5737)
	"192.88.99.0/24",     // deprecated 6to4 relay anycast (RFC 7526)
	"192.168.0.0/16",     // private (RFC 1918)
	"198.18.0.0/15",      // benchmarking (RFC 2544)
	"198.51.100.0/24",    // documentation TEST-NET-2 (RFC 5737)
	"203.0.113.0/24",     // documentation TEST-NET-3 (RFC 5737)
	"224.0.0.0/4",        // multicast
	"240.0.0.0/4",        // reserved (RFC 1112)
	"255.255.255.255/32", // limited broadcast (inside 240.0.0.0/4, listed for clarity)
)

// blockedV6 lists the IPv6 ranges that are never scanned when the guard is
// on. Sources: RFC 6890 and the IANA IPv6 Special-Purpose Address Registry.
// Anything outside 2000::/3 (global unicast) is refused as well, apart from
// NAT64 addresses that embed a public IPv4 address, so most of this list is
// documentation and a second line of defense.
var blockedV6 = mustPrefixes(
	"::/96",          // unspecified, loopback and deprecated IPv4-compatible addresses
	"64:ff9b:1::/48", // local-use NAT64 (RFC 8215)
	"100::/64",       // discard-only (RFC 6666)
	"2001::/23",      // IETF protocol assignments: Teredo, benchmarking, ORCHID
	"2001:db8::/32",  // documentation (RFC 3849)
	"3fff::/20",      // documentation (RFC 9637)
	"5f00::/16",      // SRv6 SIDs (RFC 9602)
	"fc00::/7",       // unique local, includes AWS metadata fd00:ec2::254
	"fe80::/10",      // link-local
	"fec0::/10",      // deprecated site-local
	"ff00::/8",       // multicast
)

var (
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")
	nat64WellKnown  = netip.MustParsePrefix("64:ff9b::/96") // RFC 6052
	sixToFour       = netip.MustParsePrefix("2002::/16")    // RFC 3056
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// IsPublic reports whether addr is a public unicast address the guard lets
// the probe connect to. IPv4-mapped IPv6 addresses are judged by the IPv4
// address they carry, and so are NAT64 (64:ff9b::/96) and 6to4 (2002::/16)
// addresses, so a private IPv4 address cannot be reached through an IPv6
// form of it.
func IsPublic(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return false
	}

	if addr.Is4() {
		return isPublicV4(addr)
	}

	b := addr.As16()
	if nat64WellKnown.Contains(addr) {
		return isPublicV4(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	if sixToFour.Contains(addr) && !isPublicV4(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})) {
		return false
	}

	if !globalUnicastV6.Contains(addr) {
		return false
	}
	for _, p := range blockedV6 {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func isPublicV4(addr netip.Addr) bool {
	for _, p := range blockedV4 {
		if p.Contains(addr) {
			return false
		}
	}
	// Belt and braces: the list above already covers everything the
	// standard library treats as non-global for IPv4.
	return addr.IsGlobalUnicast() && !addr.IsPrivate()
}

// Control is a net.Dialer.Control function that refuses connections to
// addresses that are not public (see IsPublic). The dialer calls it once
// for every address it tries, after the name has been resolved, so a name
// that resolves to a private address is refused even when it resolved to a
// public one earlier. It returns ErrDestinationNotAllowed, which net.Dialer
// wraps in a *net.OpError that names the address; callers that report the
// error should check for it with errors.Is and use its text alone.
func Control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !IsPublic(ap.Addr()) {
		return ErrDestinationNotAllowed
	}
	return nil
}
