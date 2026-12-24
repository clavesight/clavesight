package servicesettings

// Prosody, a chat (XMPP) server. Its settings are Lua tables:
//
//	ssl = { curveslist = { "X25519MLKEM768", "X25519" }, protocol = "tlsv1_2+" }
//
// "ssl" is for every port, and the likes of "c2s_direct_tls_ssl" and "https_ssl"
// are for one kind of port. Its own list of groups is read from its code.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// prosodyCode are where that list is.
var prosodyCode = []string{"/usr/lib/prosody/core/certmanager.lua", "/usr/lib64/prosody/core/certmanager.lua",
	"/usr/share/prosody/core/certmanager.lua", "/usr/local/lib/prosody/core/certmanager.lua"}

// readProsody gives the TLS settings, and Prosody's own list where no setting
// for every port replaces it.
func readProsody(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	if !installed(root, []string{"prosody"}) {
		return found
	}
	for _, config := range serviceconf.Prosody.Open(root) {
		kept := []servicereport.Setting{}
		replaced := false
		addresses := []string{}       // where it listens, if told
		hostOnly := map[string]bool{} // files that have come to a host's own settings
		for _, line := range config.InOrder() {
			table := ""
			if line.Block != nil {
				table = line.Block.Name
			}
			switch {
			case line.Word == "virtualhost" || line.Word == "component":
				hostOnly[line.Path] = true
			case table == "" && (line.Word == "interfaces" || strings.HasSuffix(line.Word, "_interfaces")):
				addresses = append(addresses, line.Values...)
			case (table == "ssl" || strings.HasSuffix(table, "_ssl")) && slices.Contains([]string{"curveslist", "protocol", "options", "ciphers", "ciphersuites"}, line.Word):
				if line.Word == "options" && !strings.Contains(strings.Join(line.Values, " "), "no_") {
					continue // none about versions
				}
				s := settingOf(line)
				s.Name = table + "." + line.Word
				if line.Word != "options" {
					s.Value = strings.Join(line.Values, ":")
				}
				kept = append(kept, s)
				replaced = replaced || (table == "ssl" && line.Word == "curveslist" && !hostOnly[line.Path])
			}
		}
		if !replaced {
			if file := prosodyWithoutMLKEM(root); file != "" {
				kept = append(kept, servicereport.Setting{File: file, Name: servicereport.ProsodyList, Value: "classical only", Default: true})
			}
		}
		for _, s := range kept {
			s.Service, s.Programs = servicereport.Prosody, []string{"prosody"}
			s.LocalOnly = len(addresses) > 0 && localOnly(strings.Join(addresses, " "))
			found = append(found, s)
		}
	}
	return found
}

// prosodyWithoutMLKEM gives the file with Prosody's own list, if there is no
// ML-KEM in it; "" if there is, or if the file is not found.
func prosodyWithoutMLKEM(root string) string {
	for _, file := range prosodyCode {
		code, err := rootfs.ReadFile(root, file, 1<<20)
		if err == nil && strings.Contains(string(code), "curveslist") && !opensslrules.AllowsMLKEM(luaTexts(string(code))) {
			return file
		}
	}
	return ""
}

// luaTexts gives the words of a Lua file as one list of groups, to look for a
// name in it.
func luaTexts(code string) string {
	return strings.Join(strings.FieldsFunc(code, func(r rune) bool { return strings.ContainsRune("\"' \t\r\n,;:{}=", r) }), ":")
}
