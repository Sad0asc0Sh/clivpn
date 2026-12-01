package geoip

import "net"

// MaskIP returns a copy of ip truncated to /24 (IPv4) or /48 (IPv6).
// It MUST be applied before any IP-derived data leaves the parser; raw
// addresses are never persisted or logged anywhere in xui-insight.
func MaskIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		out := make(net.IP, 4)
		copy(out, v4)
		out[3] = 0
		return out
	}
	v6 := ip.To16()
	if v6 == nil {
		return nil
	}
	out := make(net.IP, 16)
	copy(out, v6)
	for i := 6; i < 16; i++ {
		out[i] = 0
	}
	return out
}

// MaskString returns the masked prefix in string form, e.g. "203.0.113.0"
// or "2001:db8:abcd::". This is the only IP-derived key allowed in memory
// caches; it never reaches disk.
func MaskString(ip net.IP) string {
	m := MaskIP(ip)
	if m == nil {
		return ""
	}
	return m.String()
}