package httpapi

import (
	"net/http"
	"net/netip"
	"strings"
)

// maxForwardedHops bounds how much of X-Forwarded-For is read.
const maxForwardedHops = 16

// clientIP returns the address a request came from. X-Forwarded-For is
// believed only when the connection comes from a trusted proxy, and then
// only back to the first address that is not itself a trusted proxy, so a
// client cannot forge its address to slip past rate limits (server.md
// section 8). The address is used in memory for rate limiting and never
// logged.
func clientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	remote := ap.Addr().Unmap()
	if !isTrusted(remote, trusted) {
		return remote
	}
	// Collect the hops, all headers in order, bounded.
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, h := range strings.Split(v, ",") {
			hops = append(hops, strings.TrimSpace(h))
			if len(hops) > maxForwardedHops {
				return remote
			}
		}
	}
	client := remote
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil {
			// Something the proxies did not write; trust nothing left of it.
			return client
		}
		client = a.Unmap()
		if !isTrusted(client, trusted) {
			return client
		}
	}
	return client
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ipKey is the rate-limit key for an address. IPv6 is keyed by its /64,
// since one host usually holds a whole /64.
func ipKey(a netip.Addr) string {
	if !a.IsValid() {
		return "invalid"
	}
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}
