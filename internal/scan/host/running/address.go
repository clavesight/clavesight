package running

// Where this machine connects to reach a port it listens on.

import "net"

// noteAddress records in addresses how to connect to a port that listens on
// ip, and returns the map (made if nil). A port open on every address is
// reached on the loopback address. An IPv4 address is kept in preference to
// an IPv6 one.
func noteAddress(addresses map[int]string, port int, ip net.IP) map[int]string {
	if ip == nil {
		return addresses
	}
	if ip.IsUnspecified() {
		if ip.To4() != nil {
			ip = net.IPv4(127, 0, 0, 1)
		} else {
			ip = net.IPv6loopback
		}
	}
	if addresses == nil {
		addresses = map[int]string{}
	}
	old := net.ParseIP(addresses[port])
	// Between two of one family, the lower: the same choice every scan.
	if old == nil || (old.To4() == nil && ip.To4() != nil) ||
		((old.To4() == nil) == (ip.To4() == nil) && ip.String() < old.String()) {
		addresses[port] = ip.String()
	}
	return addresses
}
