package wire

import (
	connectip "github.com/quic-go/connect-ip-go"
	"net/netip"
)

func IPConfig(v6 bool) ([]netip.Prefix, []connectip.IPRoute) {
	prefixes := []netip.Prefix{netip.MustParsePrefix(IPv4 + "/32")}
	routes := []connectip.IPRoute{{StartIP: netip.IPv4Unspecified(), EndIP: netip.MustParseAddr("255.255.255.255")}}
	if v6 {
		prefixes = append(prefixes, netip.MustParsePrefix(IPv6+"/128"))
		routes = append(routes, connectip.IPRoute{StartIP: netip.IPv6Unspecified(), EndIP: netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")})
	}
	return prefixes, routes
}
