package servicesettings

// HAProxy. A setting is either a default for every "bind" line with TLS
// ("ssl-default-bind-curves") or a word on one of those lines ("curves"),
// which is recorded as "bind curves". The connections HAProxy makes to the
// servers behind it have settings of their own: see haproxyservers.go.
//
// Which one a bind line uses was tried 2026-12-25 with HAProxy 2.8 and 3.2:
//
//   - its own word wins over the default, and a later one over an earlier one;
//   - the lowest and the highest version are chosen apart, each in that way. "force-tlsv12"
//     sets both;
//   - "no-tlsv13" counts only if no lowest or highest version is set in either place.
//     HAProxy warns of that when it starts.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// haproxyDefaults are the settings for every bind line that are kept.
var haproxyDefaults = []string{"ssl-default-bind-curves", "ssl-default-bind-ciphers", "ssl-default-bind-ciphersuites"}

// haproxyWords are the words of a bind or server line that are kept, with their value.
var haproxyWords = []string{"curves", "ciphers", "ciphersuites", "ssl-min-ver", "ssl-max-ver"}

// readHAProxy gives the TLS settings of an HAProxy that takes TLS
// connections, or makes them.
func readHAProxy(root string, layout serviceconf.Layout) []servicereport.Setting {
	found := []servicereport.Setting{}
	if len(programFilesOf(root, layout)) == 0 {
		return found
	}
	for _, config := range layout.Open(root) {
		defaults, binds := []*haproxyWord{}, []haproxyBind{}
		servers := haproxyServers{defaults: map[string]haproxyServerState{}}
		config.Read(func(file string, lines []serviceconf.Line) {
			for _, line := range lines {
				setting := func(name, value string) servicereport.Setting {
					return servicereport.Setting{Service: layout.Name, Programs: layout.Programs,
						File: file, Line: line.Number, Name: name, Value: value}
				}
				// words makes settings of the options on the line.
				words := func(prefix string, values []string) []*haproxyWord {
					made := []*haproxyWord{}
					for _, option := range haproxyOptions(values) {
						made = append(made, &haproxyWord{word: option[0], placedSetting: placedSetting{Setting: setting(prefix+option[0], option[1])}})
					}
					return made
				}
				servers.line(line, setting)
				switch {
				case slices.Contains(haproxyDefaults, line.Word) && len(line.Values) > 0:
					defaults = append(defaults, &haproxyWord{word: strings.TrimPrefix(line.Word, "ssl-default-bind-"),
						placedSetting: placedSetting{Setting: setting(line.Word, line.Values[0])}})
				case line.Word == "ssl-default-bind-options":
					defaults = append(defaults, words("", line.Values)...)
				case line.Word == "bind" && slices.Contains(line.Values, "ssl"):
					binds = append(binds, haproxyBind{at: listeningOn(line.Values[0]), words: words("bind ", line.Values[1:])})
				}
			}
		})
		all := []*haproxyWord{}
		if len(binds) > 0 {
			all = defaults
		}
		for _, bind := range binds {
			bind.use(defaults)
			all = append(all, bind.words...)
		}
		for _, word := range all {
			word.place(servicereport.UnusedReplaced)
			found = append(found, word.Setting)
		}
		found = append(found, servers.settings()...)
	}
	return found
}

// haproxyWord is a setting for bind lines.
type haproxyWord struct {
	placedSetting
	word string // the setting's own word ("curves"), wherever it was written
}

// haproxyBind is a bind line with TLS.
type haproxyBind struct {
	at    listening
	words []*haproxyWord
}

// use marks the settings that the line uses: of its own words and of the defaults.
func (b haproxyBind) use(defaults []*haproxyWord) {
	// last is the word that decides something: the line's last about it, or the defaults'.
	last := func(about func(word string) bool) *haproxyWord {
		for _, words := range [][]*haproxyWord{b.words, defaults} {
			for _, word := range slices.Backward(words) {
				if about(word.word) {
					return word
				}
			}
		}
		return nil
	}
	mark := func(word *haproxyWord) {
		if word != nil {
			word.usedAt = append(word.usedAt, b.at)
		}
	}
	for _, name := range []string{"curves", "ciphers", "ciphersuites"} {
		mark(last(func(word string) bool { return word == name }))
	}
	forced := func(word string) bool { return strings.HasPrefix(word, "force-") }
	lowest := last(func(word string) bool { return word == "ssl-min-ver" || forced(word) })
	highest := last(func(word string) bool { return word == "ssl-max-ver" || forced(word) })
	mark(highest)
	// A forced version that gives the lowest alone holds nothing back, so it is not
	// marked for that.
	if lowest != nil && lowest != highest && !forced(lowest.word) {
		mark(lowest)
	}
	if lowest == nil && highest == nil {
		mark(last(func(word string) bool { return word == "no-tlsv13" }))
	}
}

// localBind says whether a bind address ("127.0.0.1:443", "*:443",
// "[::1]:443,:8443") is reached from this machine only. A socket file is, and
// a kind of address can be named before it ("ipv4@127.0.0.1:443").
func localBind(address string) bool {
	for _, one := range strings.Split(address, ",") {
		one, socket := haproxyAddress(one)
		if socket {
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
