package serviceconf

// Traefik's TLS settings for the servers behind it. Each is in a "servers transport", which
// the services name:
//
//	http:
//	  services:
//	    shop:
//	      loadBalancer:
//	        serversTransport: strict
//	        servers:
//	          - url: https://192.0.2.1
//	  serversTransports:
//	    strict:
//	      curvePreferences: [X25519MLKEM768, X25519]
//
// Services for plain TCP have the same under "tcp", with the settings one level further
// down, in "tls". What a service uses that names no transport is in the static
// configuration, under "serversTransport" and "tcpServersTransport".
//
// Tried 2026-12-25 with 3.8.3, by asking the server behind it. By its source, minVersion,
// maxVersion and cipherSuites are there from 3.7.0, and curvePreferences came later (3.7.23
// has it, 3.8.0 does not).
//
// A transport that no file is seen to use is given all the same, as services can come from
// elsewhere (Docker's labels). So is one used for servers without TLS alone.

import (
	"net/url"
	"strings"
)

// traefikTransport is a servers transport.
type traefikTransport struct {
	kind   string // "http" or "tcp"
	name   string // in lower case, "" for the static one
	prefix string // of its settings' names in the report
}

// keysAre says whether keys are these, in any capitals. "*" is any key.
func keysAre(keys []string, want ...string) bool {
	if len(keys) != len(want) {
		return false
	}
	for i, key := range keys {
		if want[i] != "*" && !strings.EqualFold(key, want[i]) {
			return false
		}
	}
	return true
}

// transportOf gives the servers transport whose settings are under these keys.
func transportOf(keys []string) (transport traefikTransport, ok bool) {
	const prefix = "serversTransports."
	switch {
	case keysAre(keys, "http", "serversTransports", "*"):
		return traefikTransport{kind: "http", name: strings.ToLower(keys[2]), prefix: prefix}, true
	case keysAre(keys, "tcp", "serversTransports", "*", "tls"):
		return traefikTransport{kind: "tcp", name: strings.ToLower(keys[2]), prefix: prefix}, true
	case keysAre(keys, "serversTransport"):
		return traefikTransport{kind: "http", prefix: "serversTransport."}, true
	case keysAre(keys, "tcpServersTransport", "tls"):
		return traefikTransport{kind: "tcp", prefix: "tcpServersTransport."}, true
	}
	return traefikTransport{}, false
}

// traefikService is a service as it is written in one file.
type traefikService struct{ file, kind, name string }

// traefikServers collects which servers each transport is used for.
type traefikServers struct {
	services map[traefikService]*traefikUse
	options  map[int]traefikTransport // by the place of its option
}

// traefikUse is what a service says.
type traefikUse struct {
	transport string // the name in lower case
	servers   []string
	unsure    bool // a server is not known, or the transport's name is not
}

// read takes in a setting, if it is one of a service.
func (t *traefikServers) read(file string, s keyedSetting) {
	if len(s.keys) < 5 || !keysAre(s.keys[1:2], "services") || !keysAre(s.keys[3:4], "loadBalancer") {
		return
	}
	key := traefikService{file, strings.ToLower(s.keys[0]), s.keys[2]}
	use := t.services[key]
	if use == nil {
		use = &traefikUse{}
		if t.services == nil {
			t.services = map[traefikService]*traefikUse{}
		}
		t.services[key] = use
	}
	value := strings.Join(s.values, "")
	unknown := s.unread || strings.Contains(value, "{{") // an alias, or a template
	switch rest := s.keys[4:]; {
	case keysAre(rest, "serversTransport"):
		name, _, _ := strings.Cut(strings.ToLower(value), "@") // "strict@file"
		use.transport, use.unsure = name, use.unsure || unknown
	case keysAre(rest, "servers", "url"):
		address, err := url.Parse(value)
		if unknown || err != nil || address.Host == "" {
			use.unsure = true
		} else if strings.EqualFold(address.Scheme, "https") {
			use.servers = append(use.servers, address.Host)
		}
	case keysAre(rest, "servers", "address"):
		// Whether it is one with TLS ("tls: true") makes no difference here.
		use.servers, use.unsure = append(use.servers, value), use.unsure || unknown
	case keysAre(rest, "servers"):
		use.unsure = true // written in a way that is not understood
	}
}

// wanted notes that the option at this place is one of a transport.
func (t *traefikServers) wanted(option int, transport traefikTransport) {
	if t.options == nil {
		t.options = map[int]traefikTransport{}
	}
	t.options[option] = transport
}

// fill gives each option the servers its transport is used for, once every file is read.
// The static one gets none, as it is for services from anywhere.
func (t *traefikServers) fill(options []TraefikOption) {
	for i, transport := range t.options {
		if transport.name == "" {
			continue
		}
		servers, unsure := []string{}, false
		for service, use := range t.services {
			if service.kind != transport.kind {
				continue
			}
			if use.transport == transport.name {
				servers = append(servers, use.servers...)
				unsure = unsure || use.unsure
			} else if strings.Contains(use.transport, "{{") {
				unsure = true // it may be this one
			}
		}
		if !unsure {
			options[i].Servers = servers
		}
	}
}
