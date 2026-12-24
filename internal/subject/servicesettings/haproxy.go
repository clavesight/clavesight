package servicesettings

// HAProxy. A setting is either a default for every "bind" line with TLS
// ("ssl-default-bind-curves") or a word on one of those lines ("curves"),
// which is recorded as "bind curves". The connections HAProxy makes to the
// servers behind it are not read.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var haproxy = service{
	names:       []string{serviceconf.HAProxy.Name},
	read:        readHAProxy,
	restriction: haproxyRestriction,
	versions: func(s servicereport.Setting) []string {
		if strings.TrimPrefix(s.Name, "bind ") == "ssl-min-ver" {
			return []string{s.Value}
		}
		return nil
	},
}

// haproxyDefaults are the settings for every bind line that are kept.
var haproxyDefaults = []string{"ssl-default-bind-curves", "ssl-default-bind-ciphers", "ssl-default-bind-ciphersuites"}

// haproxyWords are the words of a bind line that are kept, with their value.
var haproxyWords = []string{"curves", "ciphers", "ciphersuites", "ssl-min-ver", "ssl-max-ver"}

// readHAProxy gives the TLS settings of an HAProxy that takes TLS
// connections.
func readHAProxy(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.HAProxy
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		defaults, binds := []servicereport.Setting{}, []servicereport.Setting{}
		tls, reachable := false, false
		config.Read(func(file string, lines []serviceconf.Line) {
			for _, line := range lines {
				setting := func(name, value string) servicereport.Setting {
					return servicereport.Setting{Service: layout.Name, Programs: layout.Programs,
						File: file, Line: line.Number, Name: name, Value: value}
				}
				switch {
				case slices.Contains(haproxyDefaults, line.Word) && len(line.Values) > 0:
					defaults = append(defaults, setting(line.Word, line.Values[0]))
				case line.Word == "ssl-default-bind-options":
					for _, word := range haproxyOptions(line.Values) {
						defaults = append(defaults, setting(word[0], word[1]))
					}
				case line.Word == "bind" && slices.Contains(line.Values, "ssl"):
					local := localBind(line.Values[0])
					tls, reachable = true, reachable || !local
					for _, word := range haproxyOptions(line.Values[1:]) {
						s := setting("bind "+word[0], word[1])
						s.LocalOnly = local
						binds = append(binds, s)
					}
				}
			}
		})
		if !tls {
			continue
		}
		for i := range defaults {
			defaults[i].LocalOnly = !reachable
		}
		found = append(append(found, defaults...), binds...)
	}
	return found
}

// haproxyFlags are the words with no value that switch TLS 1.3 off.
var haproxyFlags = []string{"no-tlsv13", "force-sslv3", "force-tlsv10", "force-tlsv11", "force-tlsv12"}

// haproxyOptions picks the kept words out of a line, each with its value
// ("" for one that has none).
func haproxyOptions(values []string) [][2]string {
	found := [][2]string{}
	for i, word := range values {
		switch {
		case slices.Contains(haproxyFlags, word):
			found = append(found, [2]string{word, ""})
		case slices.Contains(haproxyWords, word) && i+1 < len(values):
			found = append(found, [2]string{word, values[i+1]})
		}
	}
	return found
}

// localBind says whether a bind address ("127.0.0.1:443", "*:443",
// "[::1]:443,:8443") is reached from this machine only. A socket file is, and
// a kind of address can be named before it ("ipv4@127.0.0.1:443").
func localBind(address string) bool {
	for _, one := range strings.Split(address, ",") {
		if kind, rest, named := strings.Cut(one, "@"); named {
			if slices.Contains([]string{"unix", "uxst", "abns", "abnsz"}, kind) {
				continue // a socket of this machine
			}
			one = rest
		}
		if strings.HasPrefix(one, "/") {
			continue
		}
		host := ""
		if colon := strings.LastIndex(one, ":"); colon >= 0 {
			host = strings.Trim(one[:colon], "[]")
		}
		if host == "" || !localOnly(host) {
			return false
		}
	}
	return true
}

// haproxyBelowTLS13 are the versions before TLS 1.3 as HAProxy spells them.
var haproxyBelowTLS13 = []string{"sslv3", "tlsv1.0", "tlsv1.1", "tlsv1.2"}

// haproxyRestriction is the restriction of HAProxy's settings.
func haproxyRestriction(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
	name, onBind := strings.CutPrefix(s.Name, "bind ")
	switch {
	case name == "ssl-default-bind-curves" || onBind && name == "curves":
		if !opensslrules.AllowsMLKEM(s.Value) {
			return noMLKEM, "remove it, or " + addMLKEM
		}
	case slices.Contains(haproxyFlags, name),
		name == "ssl-max-ver" && slices.Contains(haproxyBelowTLS13, strings.ToLower(s.Value)):
		return noTLS13, "remove it"
	}
	return "", ""
}
