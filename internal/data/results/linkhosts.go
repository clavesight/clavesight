package results

// This file works out which scanned machine ("clavesight host") a server
// or client seen on the network runs on. The environment CBOM and the
// readiness report both use it.
//
// A server or client is on a machine when:
//
//   - it is local (localhost, 127.0.0.1) and was scanned from, or
//     connected to, that machine: the machine IDs are the same; or
//   - its IP address is one of that machine's addresses, and both were
//     saved with the same site (or both without one).
//
// When several machines have the address, the one the scan was run from is
// the one it reached. An address on a network inside a machine (Docker's
// 172.17.0.1 and the like, hostscan/bridges.go) links only to that machine.
// Otherwise an address several machines have (a reused private address)
// links to none of them. A server behind a load balancer or address
// translation has an address no machine has, and is not linked.

import (
	"net"
	"strings"
)

// HostMatch is the answer to "which machine is this on?".
type HostMatch struct {
	Host *Record // the machine's host record, or nil if not known
	How  string  // if found: how it was matched
	Why  string  // if not found: why not, when there is something to say
}

// MatchHost finds the machine for a server or client record, whose address
// is given, among the host records. local says the address is a local one.
func MatchHost(record Record, address string, local bool, hosts []Record) HostMatch {
	matches := []Record{}
	insideOthers := []string{} // hosts where the address is inside them
	how := "same address " + address
	for _, host := range hosts {
		// HostKey of a server's record names the site and the machine it
		// was scanned from.
		ranThere := HostKey(record) == HostKey(host)
		if local {
			if ranThere {
				matches = []Record{host}
				how = "a local address, scanned from that machine"
			}
			continue
		}
		if !strings.EqualFold(record.Site, host.Site) || !hasAddress(host.Host.Machine.Addresses, address) {
			continue
		}
		if ranThere {
			// A machine's own address always reaches itself.
			matches, insideOthers = []Record{host}, nil
			how = "its own address " + address + ", scanned from that machine"
			break
		}
		if hasAddress(host.Host.Machine.InternalAddresses, address) {
			insideOthers = append(insideOthers, HostLabel(host))
		} else {
			matches = append(matches, host)
		}
	}

	switch {
	case len(matches) == 1:
		return HostMatch{Host: &matches[0], How: how}
	case len(matches) > 1:
		names := []string{}
		for _, host := range matches {
			names = append(names, HostLabel(host))
		}
		return HostMatch{Why: "address " + address + " belongs to several hosts (" + strings.Join(names, ", ") + ")"}
	case len(insideOthers) > 0:
		return HostMatch{Why: "address " + address + " is on a network inside " +
			strings.Join(insideOthers, ", ") + ", and the scan was run from another machine"}
	}
	return HostMatch{}
}

// hasAddress says whether an address is in a list. Addresses are compared
// as numbers, as IPv6 ones can be written several ways.
func hasAddress(addresses []string, address string) bool {
	wanted := net.ParseIP(address)
	if wanted == nil {
		return false
	}
	for _, a := range addresses {
		if wanted.Equal(net.ParseIP(a)) {
			return true
		}
	}
	return false
}
