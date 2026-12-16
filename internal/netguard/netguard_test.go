package netguard

import (
	"errors"
	"net/netip"
	"testing"
)

func TestIsPublic(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		// Public IPv4
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"93.184.215.14", true},
		{"100.63.255.255", true}, // just below CGNAT
		{"100.128.0.0", true},    // just above CGNAT
		{"172.15.255.255", true}, // just below 172.16/12
		{"172.32.0.0", true},     // just above 172.16/12
		{"192.0.1.1", true},
		{"198.17.255.255", true},
		{"198.20.0.0", true},
		{"223.255.255.255", true},

		// Non-public IPv4
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"10.0.0.1", false},
		{"10.255.255.255", false},
		{"100.64.0.1", false},
		{"100.127.255.255", false},
		{"127.0.0.1", false},
		{"127.255.255.254", false},
		{"169.254.169.254", false},
		{"169.254.0.1", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		{"192.0.0.8", false},
		{"192.0.2.1", false},
		{"192.88.99.1", false},
		{"192.168.1.1", false},
		{"198.18.0.1", false},
		{"198.19.255.255", false},
		{"198.51.100.7", false},
		{"203.0.113.9", false},
		{"224.0.0.1", false},
		{"239.255.255.250", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},

		// Public IPv6
		{"2606:4700:4700::1111", true},
		{"2001:4860:4860::8888", true},
		{"2a00:1450:4001:80b::200e", true},

		// Non-public IPv6
		{"::", false},
		{"::1", false},
		{"::a00:1", false}, // IPv4-compatible 10.0.0.1
		{"100::1", false},
		{"2001::1", false},       // Teredo
		{"2001:2::1", false},     // benchmarking
		{"2001:db8::1", false},   // documentation
		{"3fff::1", false},       // documentation
		{"5f00::1", false},       // SRv6
		{"fc00::1", false},       // unique local
		{"fd00:ec2::254", false}, // AWS metadata
		{"fe80::1", false},
		{"fe80::1%eth0", false},
		{"fec0::1", false},
		{"ff02::1", false},
		{"4000::1", false}, // outside 2000::/3
		{"64:ff9b:1::a00:1", false},

		// IPv4-mapped IPv6 is judged by the IPv4 address
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.1", false},
		{"::ffff:169.254.169.254", false},
		{"::ffff:8.8.8.8", true},

		// NAT64 well-known prefix is judged by the embedded IPv4 address
		{"64:ff9b::7f00:1", false},    // 127.0.0.1
		{"64:ff9b::a9fe:a9fe", false}, // 169.254.169.254
		{"64:ff9b::c0a8:101", false},  // 192.168.1.1
		{"64:ff9b::808:808", true},    // 8.8.8.8

		// 6to4 is refused when the embedded IPv4 address is not public
		{"2002:7f00:1::1", false}, // 127.0.0.1
		{"2002:a00:1::1", false},  // 10.0.0.1
		{"2002:808:808::1", true}, // 8.8.8.8
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.addr)
			if got := IsPublic(addr); got != tt.want {
				t.Errorf("IsPublic(%s) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

func TestIsPublicInvalid(t *testing.T) {
	if IsPublic(netip.Addr{}) {
		t.Error("IsPublic(zero Addr) = true, want false")
	}
}

func TestControl(t *testing.T) {
	tests := []struct {
		address string
		allowed bool
	}{
		{"8.8.8.8:443", true},
		{"[2606:4700:4700::1111]:443", true},
		{"127.0.0.1:443", false},
		{"10.0.1.5:6379", false},
		{"169.254.169.254:80", false},
		{"[::1]:443", false},
		{"[fd00:ec2::254]:80", false},
		{"[::ffff:127.0.0.1]:443", false},
		{"[fe80::1%eth0]:443", false},
		{"not-an-address", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.address, func(t *testing.T) {
			err := Control("tcp", tt.address, nil)
			if tt.allowed && err != nil {
				t.Errorf("Control(%q) = %v, want nil", tt.address, err)
			}
			if !tt.allowed && !errors.Is(err, ErrDestinationNotAllowed) {
				t.Errorf("Control(%q) = %v, want ErrDestinationNotAllowed", tt.address, err)
			}
		})
	}
}

func TestErrDestinationNotAllowedIsGeneric(t *testing.T) {
	// The message is reported to the API as is, so it must not carry an
	// address.
	if got, want := ErrDestinationNotAllowed.Error(), "destination not allowed: address is not public"; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
}
