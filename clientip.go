package authkit

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIP returns the client address, honouring X-Forwarded-For only when the peer is a trusted proxy.
func (a *Auth) ClientIP(r *http.Request) netip.Addr {
	return clientIP(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), a.cfg.TrustedProxyCIDRs)
}

func clientIP(remote string, xff []string, trusted []netip.Prefix) netip.Addr {
	peer := parseAddr(remote)
	if !isTrusted(peer, trusted) {
		return peer
	}
	var hops []string
	for _, h := range xff {
		hops = append(hops, strings.Split(h, ",")...)
	}
	// Walk right to left: the first hop that is not a trusted proxy is the client.
	for i := len(hops) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer
		}
		ip = ip.Unmap()
		if !isTrusted(ip, trusted) {
			return ip
		}
		peer = ip
	}
	return peer
}

func parseAddr(s string) netip.Addr {
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.IPv4Unspecified()
	}
	return ip.Unmap()
}

func isTrusted(ip netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
