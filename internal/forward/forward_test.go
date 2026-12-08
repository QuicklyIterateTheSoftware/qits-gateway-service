package forward

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestRules(t *testing.T) {
	up := map[string]bool{"dev-qits-dns": true, "dev-qits-edge-private": true}
	f := &Forwarder{
		Rules: Rules{
			Self: netip.MustParseAddr("100.96.0.1"), Routed: []netip.Prefix{netip.MustParsePrefix("10.231.0.0/20")},
			DNSAlias: "dev-qits-dns", DNSPort: 5300,
		},
		AliasTTL: -1,
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch {
			case host == "dev-qits-dns" && up[host]:
				return []netip.Addr{netip.MustParseAddr("10.231.1.53")}, nil
			case host == "dev-qits-edge-private" && up[host]:
				return []netip.Addr{netip.MustParseAddr("10.231.1.80")}, nil
			}
			return nil, errors.New("no such host")
		},
	}
	check := func(proto, dst, want string, wantErr error) {
		t.Helper()
		got, err := f.Resolve(context.Background(), proto, netip.MustParseAddrPort(dst))
		if !errors.Is(err, wantErr) || (err == nil && got.String() != want) {
			t.Fatalf("%s %s: %s, %v; want %s, %v", proto, dst, got, err, want, wantErr)
		}
	}
	check("udp", "100.96.0.1:53", "dev-qits-dns(10.231.1.53:5300)", nil)
	check("tcp", "100.96.0.1:53", "dev-qits-dns(10.231.1.53:5300)", nil)
	// 80 and 443 are refused, even while the private edge's alias resolves.
	check("tcp", "100.96.0.1:443", "", errRefused)
	check("tcp", "100.96.0.1:80", "", errRefused)
	check("udp", "100.96.0.1:443", "", errRefused)
	check("tcp", "100.96.0.1:8080", "", errRefused)
	check("tcp", "10.231.15.255:5432", "10.231.15.255:5432", nil)
	check("tcp", "10.231.16.1:80", "", errRefused)
	check("udp", "1.1.1.1:53", "", errRefused)
	// No qits-dns (a cold boot): no fallback to the private edge.
	up["dev-qits-dns"] = false
	check("udp", "100.96.0.1:53", "", errUnresolved)
	check("tcp", "100.96.0.1:53", "", errUnresolved)
}
