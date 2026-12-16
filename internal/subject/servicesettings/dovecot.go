package servicesettings

// Dovecot. Its own defaults leave ML-KEM to OpenSSL, so only what is written
// can rule it out. A setting given twice takes its last value; one made for a
// single address or name in a block is treated the same way.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var dovecot = service{
	names: []string{serviceconf.Dovecot.Name},
	read:  readDovecot,
	restriction: func(s hostreport.ServiceSetting, _ []hostreport.ServiceSetting) (why, fix string) {
		if s.Name == "ssl_curve_list" {
			return groupList(s.Value)
		}
		return "", ""
	},
	versions: func(s hostreport.ServiceSetting) []string {
		if s.Name == "ssl_min_protocol" {
			return []string{s.Value}
		}
		return nil
	},
}

// dovecotSettings are the settings that are kept.
var dovecotSettings = []string{"ssl_curve_list", "ssl_min_protocol", "ssl_cipher_list"}

// readDovecot gives the TLS settings of a Dovecot that has TLS on. A setting
// inside a block ("local_name x {") is for part of the server: it is listed
// beside the general one and does not take its place.
func readDovecot(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	layout := serviceconf.Dovecot
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		general, inBlocks, onInBlock := effective{}, []hostreport.ServiceSetting{}, false
		config.Read(func(file string, lines []serviceconf.Line) {
			depth := 0
			for _, line := range lines {
				value := lineValue(line)
				setting := hostreport.ServiceSetting{File: file, Line: line.Number, Name: line.Word, Value: value}
				switch {
				case line.Word == "}":
					depth--
				case line.Word == "{" || strings.HasSuffix(value, "{"):
					depth++
				case depth <= 0:
					general[line.Word] = setting
				case line.Word == "ssl":
					onInBlock = onInBlock || !strings.EqualFold(value, "no")
				case slices.Contains(dovecotSettings, line.Word):
					inBlocks = append(inBlocks, setting)
				}
			}
		})
		if strings.EqualFold(general["ssl"].Value, "no") && !onInBlock {
			continue
		}
		listen, set := general["listen"]
		local := set && localOnly(listen.Value)
		settings := []hostreport.ServiceSetting{}
		for _, name := range dovecotSettings {
			if s, set := general[name]; set {
				settings = append(settings, s)
			}
		}
		for _, s := range append(settings, inBlocks...) {
			// Set to nothing means the default.
			if s.Value != "" {
				s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
				found = append(found, s)
			}
		}
	}
	return found
}
