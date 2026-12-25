package servicesettings

// lighttpd. What its TLS allows is given to OpenSSL in one setting, a list of commands
// and values, and each is listed as a setting. The older "ssl.ec-curve" changes nothing
// (tried with 1.4.76 and 1.4.85), so it is not read.
//
// Settings are for every port, or for one, in `$SERVER["socket"] == ":443" { }`. Tried
// 2026-12-25 with 1.4.69 and 1.4.85:
//
//   - the list of commands for one port takes the place of the whole one for all, even
//     where it does not name the same commands. One that is added ("+=") keeps them;
//   - a block with none of its own uses those for all. So does an empty one, which takes TLS
//     in 1.4.85 and not in 1.4.69: it is taken to;
//   - several blocks for the same address are one;
//   - in any other condition, such as `$HTTP["host"]`, these settings are ignored, with a
//     warning. "global { }" in one puts them back among those for all.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readLighttpd gives the TLS settings of a lighttpd that has TLS on.
func readLighttpd(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Lighttpd
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		lines := config.InOrder()
		kept := []*lighttpdSetting{}
		for _, line := range lines {
			add := func(kind, value string) {
				s := &lighttpdSetting{placedSetting: placedSetting{Setting: settingOf(line)}, kind: kind, scope: lighttpdScope(line.Block), adds: line.Adds}
				s.Service, s.Programs, s.Value = layout.Name, layout.Programs, value
				kept = append(kept, s)
			}
			switch {
			case len(line.Values) == 0:
			case line.Word == lighttpdCiphers:
				add(line.Word, lineValue(line.Line))
			case line.Word == servicereport.LighttpdCommand:
				// Pairs: a command and its value.
				for i := 0; i+1 < len(line.Values); i += 2 {
					name := strings.ToLower(line.Values[i])
					if !slices.Contains(commands, name) && name != "protocol" {
						continue
					}
					if name == "curves" { // the same by its older name
						name = "groups"
					}
					add(commandKind+name, line.Values[i]+" "+line.Values[i+1])
				}
			}
		}
		sockets, unsure := lighttpdSockets(lines)
		if len(sockets) == 0 && !unsure {
			continue // no TLS
		}
		for _, socket := range sockets {
			for _, s := range lighttpdUsed(kept, socket.scope) {
				s.usedAt = append(s.usedAt, socket.listening)
			}
		}
		for _, s := range kept {
			if !unsure { // otherwise it counts, without ports
				s.place(s.unused(sockets))
			}
			found = append(found, s.Setting)
		}
	}
	return found
}

// lighttpdCiphers is the older setting for the cipher suites.
const lighttpdCiphers = "ssl.cipher-list"

// Where a setting of lighttpd stands, as lighttpdScope gives it. For one port it is the
// address, as written.
const (
	lighttpdAll     = ""
	lighttpdIgnored = "$" // under a condition that these settings do not work in
	lighttpdUnknown = "?"
)

// lighttpdScope says what the settings in a block are for.
func lighttpdScope(block *serviceconf.Block) string {
	switch {
	case block == nil || block.Name == "global":
		return lighttpdAll
	case block.Name == lighttpdSocketWord && len(block.Args) == 1 && lighttpdScope(block.Parent) == lighttpdAll:
		return block.Args[0]
	case block.Name != lighttpdSocketWord && strings.HasPrefix(block.Name, "$"):
		return lighttpdIgnored
	}
	return lighttpdUnknown // "else" alone, or something new
}

// lighttpdSocketWord is the condition for one port.
const lighttpdSocketWord = `$server["socket"]`

// lighttpdSetting is a setting and what it is for.
type lighttpdSetting struct {
	placedSetting
	kind  string // what it sets: its word, or the command it hands over
	scope string
	adds  bool // it keeps the commands for all ports
}

// unused says why no port uses the setting, "" if that is not sure.
func (s *lighttpdSetting) unused(sockets []lighttpdSocket) string {
	switch {
	case s.scope == lighttpdUnknown:
		return ""
	case s.scope == lighttpdIgnored:
		return servicereport.UnusedPlace
	case s.scope != lighttpdAll && !slices.ContainsFunc(sockets, func(socket lighttpdSocket) bool { return socket.scope == s.scope }):
		return servicereport.UnusedNoTLS
	}
	return servicereport.UnusedReplaced
}

// lighttpdSocket is somewhere lighttpd takes TLS connections.
type lighttpdSocket struct {
	listening
	scope string // lighttpdAll for the main one
}

// lighttpdSockets finds the ports with TLS: the main one (server.bind and server.port), and
// those with a block. "ssl.engine" for all is for these too, if they have none. unsure
// says that TLS is turned on somewhere that is not understood.
func lighttpdSockets(lines []serviceconf.PlacedLine) (sockets []lighttpdSocket, unsure bool) {
	engines, blocks := map[string]bool{}, []string{}
	address, port := "", ""
	for _, line := range lines {
		if len(line.Values) == 0 {
			continue
		}
		scope := lighttpdScope(line.Block)
		switch line.Word {
		case lighttpdSocketWord:
			// The condition itself, so that an empty block is seen as well.
			if scope == lighttpdAll && len(line.Values) == 1 && !slices.Contains(blocks, line.Values[0]) {
				blocks = append(blocks, line.Values[0])
			}
		case "ssl.engine":
			engines[scope] = strings.EqualFold(line.Values[0], "enable")
			unsure = unsure || engines[scope] && scope == lighttpdUnknown
		case "server.bind":
			address = line.Values[0]
		case "server.port":
			port = line.Values[0]
		}
	}
	if engines[lighttpdAll] {
		if !strings.HasPrefix(address, "/") { // not a socket file
			if strings.Contains(address, ":") && !strings.HasPrefix(address, "[") {
				address = "[" + address + "]"
			}
			address += ":" + port // with no port set, it is not known: releases differ
		}
		sockets = append(sockets, lighttpdSocket{listening: listeningOn(address)})
	}
	for _, block := range blocks {
		on, set := engines[block]
		if on || !set && engines[lighttpdAll] {
			sockets = append(sockets, lighttpdSocket{listeningOn(block), block})
		}
	}
	return sockets, unsure
}

// lighttpdUsed gives the settings that a port uses, whose scope this is.
func lighttpdUsed(kept []*lighttpdSetting, scope string) []*lighttpdSetting {
	isCommand := func(s *lighttpdSetting) bool { return strings.HasPrefix(s.kind, commandKind) }
	// Does the port's own list of commands take the place of the one for all?
	replaces := slices.ContainsFunc(kept, func(s *lighttpdSetting) bool {
		return s.scope == scope && !s.adds && isCommand(s)
	})
	used, decided := []*lighttpdSetting{}, map[string]bool{}
	for _, level := range []string{scope, lighttpdAll} {
		for _, s := range slices.Backward(kept) {
			if s.scope != level || decided[s.kind] || level != scope && replaces && isCommand(s) {
				continue
			}
			decided[s.kind] = true // the last one counts
			used = append(used, s)
		}
	}
	return used
}
