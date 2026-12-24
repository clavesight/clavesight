package servicesettings

// Prosody, a chat (XMPP) server. Its settings are Lua tables:
//
//	ssl = { curveslist = { "X25519MLKEM768", "X25519" }, protocol = "tlsv1_2+" }
//
// "ssl" is for every port, and the likes of "c2s_direct_tls_ssl" and "https_ssl"
// are for one kind of port.
//
// Tried 2026-12-24 with 13.0.8 on OpenSSL 3.5 (FreeBSD). Prosody gives OpenSSL a
// list of groups of its own, which has no ML-KEM: with no setting there is no
// post-quantum key exchange, whatever tls_profile says. A curveslist with
// X25519MLKEM768 puts it right, as a table or as a text. "curve" changes nothing.
// A protocol without "+" is that version alone, and the option "no_tlsv1_3"
// switches TLS 1.3 off.
//
// On AlmaLinux 10 in FIPS mode OpenSSL refuses the whole list for the X25519 in it,
// and there is no TLS at all until curveslist names only what FIPS allows.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

const (
	// prosodyList names what is not a setting: the list in Prosody's own code.
	prosodyList = "Prosody's own list of groups"
	prosodyFix  = "set `curveslist = { \"X25519MLKEM768\", \"X25519\", \"P-256\", \"P-384\" }` in the global `ssl` table (in FIPS mode, `{ \"SecP256r1MLKEM768\", \"P-256\", \"P-384\" }`), " + needsNewSSL
)

// prosodyCode are where that list is.
var prosodyCode = []string{"/usr/lib/prosody/core/certmanager.lua", "/usr/lib64/prosody/core/certmanager.lua",
	"/usr/share/prosody/core/certmanager.lua", "/usr/local/lib/prosody/core/certmanager.lua"}

var prosody = service{
	names:   []string{serviceconf.Prosody.Name},
	builtIn: prosodyList,
	read:    readProsody,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if s.Name == prosodyList {
			return "has no ML-KEM group", prosodyFix
		}
		switch path.Ext(s.Name) {
		case ".curveslist":
			if why, _ := groupList(s.Value); why != "" {
				return why, addMLKEM
			}
		case ".protocol":
			if slices.Contains([]string{"sslv2", "sslv3", "tlsv1", "tlsv1_1", "tlsv1_2"}, s.Value) {
				return noTLS13, "set it to `tlsv1_2+`, or remove it"
			}
		case ".options":
			if slices.Contains(strings.Fields(s.Value), "no_tlsv1_3") {
				return noTLS13, "take `no_tlsv1_3` out of it"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if path.Ext(s.Name) != ".protocol" {
			return nil
		}
		return []string{strings.ReplaceAll(strings.TrimSuffix(s.Value, "+"), "_", ".")}
	},
}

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
				kept = append(kept, servicereport.Setting{File: file, Name: prosodyList, Value: "classical only", Default: true})
			}
		}
		for _, s := range kept {
			s.Service, s.Programs = serviceconf.Prosody.Name, []string{"prosody"}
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
