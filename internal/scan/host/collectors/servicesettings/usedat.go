package servicesettings

// Which ports a setting is used on, for the programs whose sites or ports each have
// settings of their own: HAProxy, Caddy and lighttpd. (nginx and Apache, where one site can
// decide for another, are in webserver.go.)

import (
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// listening is an address, or several on one line, that a program takes TLS on.
type listening struct {
	ports  []int
	unsure bool // it has a port that was not understood
	local  bool // only this machine can reach it
}

// placedSetting is a setting and the addresses that use it.
type placedSetting struct {
	servicereport.Setting
	usedAt []listening
}

// place records the ports in the setting. unused is why there are none, if there are
// none; "" where that is not sure.
func (s *placedSetting) place(unused string) {
	if len(s.usedAt) == 0 {
		s.Unused = unused
		return
	}
	s.LocalOnly = true
	unsure := false
	for _, at := range s.usedAt {
		s.Ports = append(s.Ports, at.ports...)
		s.LocalOnly = s.LocalOnly && at.local
		unsure = unsure || at.unsure
	}
	slices.Sort(s.Ports)
	s.Ports = slices.Compact(s.Ports)
	if unsure {
		s.Ports = nil // some would be missing: better none than too few
	}
}

// listeningOn reads the addresses to listen on of HAProxy and lighttpd: "*:443",
// "[::1]:443,:8443", "/run/x.sock".
func listeningOn(addresses string) listening {
	at := listening{local: localBind(addresses)}
	for _, one := range strings.Split(addresses, ",") {
		one, socket := haproxyAddress(one)
		if socket {
			continue
		}
		port, err := strconv.Atoi(one[strings.LastIndex(one, ":")+1:])
		if err != nil || port < 1 || port > 65535 || !strings.Contains(one, ":") {
			at.unsure = true // a range, a variable
			continue
		}
		at.ports = append(at.ports, port)
	}
	return at
}

// joinCopies makes one setting of those that are the same line, read for each of the sites
// that share it: "include tls.conf;" in several, or a piece of a Caddyfile. It is used
// where any of them is.
func joinCopies(settings []servicereport.Setting) []servicereport.Setting {
	type line struct {
		file, name, value string
		number            int
	}
	joined, at := []servicereport.Setting{}, map[line]int{}
	for _, s := range settings {
		key := line{s.File, s.Name, s.Value, s.Line}
		i, again := at[key]
		switch {
		case !again:
			at[key] = len(joined)
			joined = append(joined, s)
		case s.Unused != "":
			// It adds nothing to the ones before.
		case joined[i].Unused != "":
			joined[i] = s
		default:
			one := &joined[i]
			one.LocalOnly = one.LocalOnly && s.LocalOnly
			if len(one.Ports) == 0 || len(s.Ports) == 0 {
				one.Ports = nil // some are not known: better none than too few
				continue
			}
			ports := slices.Concat(one.Ports, s.Ports)
			slices.Sort(ports)
			one.Ports = slices.Compact(ports)
		}
	}
	return joined
}
