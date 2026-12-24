package servicesettings

// Squid, where it takes TLS connections itself: the options of an "https_port"
// line, or of an "http_port" line that opens up TLS ("ssl-bump"). What it sends
// on to other servers is not read.
//
// Tried with 6.10 (AlmaLinux 10) and 7.7 (FreeBSD 15.1): both accept ML-KEM
// with no option. "options=NO_TLSv1_3" rules it out, and so does a curve in
// "tls-dh=" ("tls-dh=prime256v1:/etc/squid/dh.pem"). A file alone there does
// not: it is for the older kind of key exchange.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// squidOptions are the options of a port line that are kept.
var squidOptions = []string{"options", "tls-dh", "tls-min-version", "cipher"}

var squid = service{
	names: []string{serviceconf.Squid.Name},
	read:  readSquid,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		_, option, _ := strings.Cut(s.Name, " ")
		switch option {
		case "options":
			words := strings.FieldsFunc(s.Value, func(r rune) bool { return r == ':' || r == ',' })
			if slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(w, "NO_TLSv1_3") }) {
				return noTLS13, "remove `NO_TLSv1_3` from it"
			}
		case "tls-dh":
			if curve, _, named := strings.Cut(s.Value, ":"); named && curve != "" && !opensslrules.AllowsMLKEM(curve) {
				return noMLKEM, "remove the curve and the colon after it"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if strings.HasSuffix(s.Name, " tls-min-version") {
			return []string{"TLSv" + s.Value}
		}
		return nil
	},
}

// readSquid gives the TLS options of Squid's ports. One built with GnuTLS
// (Debian's ordinary package) reads them in its own way, so it is left out.
func readSquid(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Squid
	programs := programFiles(root, layout.Programs)
	if len(programs) == 0 || usesGnuTLS(root, programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		for _, line := range config.InOrder() {
			tls := line.Word == "https_port" || line.Word == "http_port" && slices.Contains(line.Values, "ssl-bump")
			if !tls || len(line.Values) == 0 {
				continue
			}
			for _, value := range line.Values[1:] {
				name, value, given := strings.Cut(value, "=")
				if !given || !slices.Contains(squidOptions, name) {
					continue
				}
				s := settingOf(line)
				s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, localBind(line.Values[0])
				s.Name, s.Value = line.Word+" "+name, value
				found = append(found, s)
			}
		}
	}
	return found
}
