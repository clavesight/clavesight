package servicesettings

// The connections HAProxy makes to the servers behind it. It opens them with TLS where
// the server's line says "ssl", and the TLS settings come from three places, each
// winning over the one before:
//
//	global
//	    ssl-default-server-curves X25519MLKEM768:X25519     (every server)
//	backend shop
//	    default-server ssl ssl-min-ver TLSv1.2              (the servers after it)
//	    server web1 192.0.2.1:443 curves prime256v1         (one server)
//
// A "default-server" line in a "defaults" section is for the servers of the frontend,
// listen and backend sections that take their settings from it, but not for those of
// "peers" and "ring" sections. Only settings that some server with TLS uses are kept.
//
// All of this was tried 2026-12-25 with HAProxy 3.4, and most of it with 3.0 and 3.2. Not
// read: "from" on a server's own line (new in HAProxy 3.6), and health checks
// that use TLS alone ("check-ssl"), which carry no one's data.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// haproxyServerAddress is where each line that names a server has its address, among
// the values after its first word. "server-template" has a number of servers before it.
var haproxyServerAddress = map[string]int{"server": 1, "peer": 1, "server-template": 2}

// haproxyServerWord is a TLS setting for servers, and what is known of its use.
type haproxyServerWord struct {
	setting servicereport.Setting
	word    string // the setting's own word ("curves"), wherever it was written
	used    bool   // by a server with TLS
	away    bool   // by one on another machine
}

// haproxyServerState is what a server line starts from.
type haproxyServerState struct {
	tls   bool
	words []*haproxyServerWord
}

// with gives the state after the words of a line. One that is set again replaces the
// earlier one. The state it starts from is left as it is, as others may start from it too.
func (s haproxyServerState) with(values []string, words []*haproxyServerWord) haproxyServerState {
	for _, value := range values {
		switch value {
		case "ssl":
			s.tls = true
		case "no-ssl":
			s.tls = false
		}
	}
	s.words = append(without(s.words, words), words...)
	return s
}

// without gives the words that are not set again by the later ones, in a new list.
func without(words, later []*haproxyServerWord) []*haproxyServerWord {
	kept := []*haproxyServerWord{}
	for _, word := range words {
		if !slices.ContainsFunc(later, func(l *haproxyServerWord) bool { return l.word == word.word }) {
			kept = append(kept, word)
		}
	}
	return kept
}

// haproxyServers follows the lines of one configuration.
type haproxyServers struct {
	all      []*haproxyServerWord // every setting seen, in the order of the files
	global   []*haproxyServerWord // those for every server
	servers  []haproxyServer      // the servers with TLS
	defaults map[string]haproxyServerState
	latest   string // the name of the latest "defaults" section
	// inDefaults is that name while its lines are read, and nil in other sections.
	inDefaults *string
	current    haproxyServerState // of the section being read
}

// haproxyServer is a server that HAProxy connects to with TLS.
type haproxyServer struct {
	local bool // it is on this machine
	words []*haproxyServerWord
}

// line takes in one line. setting makes a setting of that line.
func (h *haproxyServers) line(line serviceconf.Line, setting func(name, value string) servicereport.Setting) {
	add := func(prefix string, options [][2]string) []*haproxyServerWord {
		words := []*haproxyServerWord{}
		for _, option := range options {
			words = append(words, &haproxyServerWord{word: option[0], setting: setting(prefix+option[0], option[1])})
		}
		h.all = append(h.all, words...)
		return words
	}
	address, isServer := haproxyServerAddress[line.Word]
	switch {
	case serviceconf.HAProxySection(line.Word):
		h.section(line)
	case line.Word == "ssl-default-server-options":
		h.global = append(h.global, add(line.Word+" ", haproxyOptions(line.Values))...)
	case strings.HasPrefix(line.Word, "ssl-default-server-") && len(line.Values) > 0:
		word := strings.TrimPrefix(line.Word, "ssl-default-server-")
		if slices.Contains(haproxyWords, word) {
			h.global = append(h.global, add("ssl-default-server-", [][2]string{{word, line.Values[0]}})...)
		}
	case line.Word == "default-server":
		// HAProxy complains of this one here, and goes on without it.
		values := slices.DeleteFunc(slices.Clone(line.Values), func(v string) bool { return v == "no-tlsv13" })
		h.current = h.current.with(values, add(line.Word+" ", haproxyOptions(values)))
		if h.inDefaults != nil {
			h.defaults[*h.inDefaults] = h.current
		}
	case isServer && len(line.Values) > address:
		values := line.Values[address+1:]
		server := h.current.with(values, add(line.Word+" ", haproxyOptions(values)))
		if server.tls {
			h.servers = append(h.servers, haproxyServer{local: localServer(line.Values[address]), words: server.words})
		}
	}
}

// section starts a section: "backend shop", "backend shop from secure", "defaults",
// "defaults secure from plain".
func (h *haproxyServers) section(line serviceconf.Line) {
	from, named := "", false
	if i := slices.Index(line.Values, "from"); i >= 0 && i+1 < len(line.Values) {
		from, named = line.Values[i+1], true
	}
	h.current, h.inDefaults = haproxyServerState{}, nil
	switch line.Word {
	case "defaults":
		// One that names no other starts afresh.
		if named {
			h.current = h.defaults[from]
		}
		h.latest = ""
		if len(line.Values) > 0 && line.Values[0] != "from" {
			h.latest = line.Values[0]
		}
		name := h.latest
		h.inDefaults = &name
		h.defaults[name] = h.current
	case "frontend", "listen", "backend":
		if !named {
			from = h.latest
		}
		h.current = h.defaults[from]
	}
}

// settings gives the settings that servers with TLS use, once every line is read: a
// "global" section may come last. One used only for servers on this machine is marked so.
func (h *haproxyServers) settings() []servicereport.Setting {
	for _, server := range h.servers {
		for _, word := range append(without(h.global, server.words), server.words...) {
			word.used, word.away = true, word.away || !server.local
		}
	}
	found := []servicereport.Setting{}
	for _, word := range h.all {
		if word.used {
			word.setting.LocalOnly = !word.away
			found = append(found, word.setting)
		}
	}
	return found
}

// haproxyOptions picks the kept words out of a line, each with its value
// ("" for one that has none).
func haproxyOptions(values []string) [][2]string {
	found := [][2]string{}
	for i, word := range values {
		switch {
		case slices.Contains(servicesettings.HAProxyFlags, word), word == "force-tlsv13":
			found = append(found, [2]string{word, ""})
		case slices.Contains(haproxyWords, word) && i+1 < len(values):
			found = append(found, [2]string{word, values[i+1]})
		}
	}
	return found
}

// localServer says whether a server's address is on this machine. Unlike one to listen
// on, it may have no port ("127.0.0.1"), and never stands for every address.
func localServer(address string) bool {
	address, socket := haproxyAddress(address)
	if socket {
		return true
	}
	if address == "" {
		return false
	}
	if localOnly(strings.Trim(address, "[]")) {
		return true
	}
	colon := strings.LastIndex(address, ":")
	return colon > 0 && localOnly(strings.Trim(address[:colon], "[]"))
}

// haproxyAddress takes the kind of address off its front ("ipv4@127.0.0.1:443"), and
// says whether it is a socket of this machine.
func haproxyAddress(address string) (rest string, socket bool) {
	if kind, after, named := strings.Cut(address, "@"); named {
		if slices.Contains([]string{"unix", "uxst", "abns", "abnsz"}, kind) {
			return after, true
		}
		address = after
	}
	return address, strings.HasPrefix(address, "/")
}
