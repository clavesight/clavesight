package servicesettings

// Exim. What it does with a setting depends on the library it is built with, and on the way
// the mail goes. Tried 2026-12-25 with 4.100 (OpenSSL, Alpine) and 4.98 (GnuTLS, Debian 13), by
// sending mail to a server that recorded what it was offered:
//
//   - openssl_options, for the whole of Exim, counts for the mail it sends too. With GnuTLS,
//     Exim does not start with it.
//   - tls_eccurve is for the mail it takes only, and only with OpenSSL.
//   - tls_require_ciphers in the main section is for the mail it takes, and in a transport for
//     the mail that one sends. With OpenSSL it is a list of cipher suites; with GnuTLS it is a
//     priority string, which decides the versions and groups too.
//
// With GnuTLS and nothing set, or an empty value, Exim asks for "NORMAL" by name, which has no
// ML-KEM. That is listed too (4.98 to 4.100, Debian and Ubuntu).

import (
	"errors"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

const (
	eximOptions = "openssl_options"
	eximCiphers = "tls_require_ciphers"
	// eximTransport starts the name of a setting for the mail that Exim sends.
	eximTransport = "transport "
)

// readExim gives the TLS settings of an Exim, for the mail it takes if it offers TLS, and
// for the mail it sends to other servers.
func readExim(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Exim
	if !installed(root, layout.Programs) {
		return found
	}
	programs := programFiles(root, layout.Programs)
	gnuTLS := usesGnuTLS(root, programs)
	if gnuTLS || usesLibrary(root, programs, "libssl") {
		// The configuration that comes with Exim has a cipher list for each library.
		layout.Own = map[string]bool{"_HAVE_TLS": true, "_HAVE_GNUTLS": gnuTLS, "_HAVE_OPENSSL": !gnuTLS}
	}
	for _, config := range layout.Open(root) {
		exim := eximSections(root, config.InOrder())
		add := func(s servicereport.Setting, local bool) {
			if s.Value != "" {
				s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
				found = append(found, s)
			}
		}
		// Offered to every client unless the list of hosts is emptied.
		hosts, set := exim.main["tls_advertise_hosts"]
		offers := !set || hosts.Value != ""
		listen, set := exim.main["local_interfaces"]
		local := set && eximLocalOnly(listen.Value)
		sending := exim.sending()
		if offers && !gnuTLS {
			add(exim.main["tls_eccurve"], local)
		}
		if (offers || len(sending) > 0) && !gnuTLS {
			add(exim.main[eximOptions], local && len(sending) == 0)
		}
		if offers {
			add(exim.main[eximCiphers], local)
			if gnuTLS && exim.main[eximCiphers].Value == "" {
				add(servicereport.Setting{File: config.Main, Name: eximCiphers, Value: servicereport.EximDefault, Default: true}, local)
			}
		}
		own := false // a transport that leaves the choice to Exim
		for _, transport := range sending {
			s := transport[eximCiphers]
			own = own || s.Value == ""
			s.Name = eximTransport + s.Name
			add(s, false)
		}
		if gnuTLS && own { // once, however many there are
			add(servicereport.Setting{File: config.Main, Name: eximTransport + eximCiphers, Value: servicereport.EximDefault, Default: true}, false)
		}
	}
	return found
}

// eximConfig is an Exim's configuration by section: the main one, up to the first "begin",
// and the transports, which routers choose.
type eximConfig struct {
	main       effective
	transports map[string]effective
	order      []string // the transports' names
	routed     []string // the transports that routers name
}

// needsFile is a router's list of domains that is empty while a file is not there. Debian's
// configuration always has such a router, for a file (hubbed_hosts) that few make:
//
//	domains = "${if exists{/etc/exim4/hubbed_hosts}{partial-lsearch;/etc/exim4/hubbed_hosts}fail}"
var needsFile = regexp.MustCompile(`^\$\{if exists\{(/[^{}$]+)\} ?\{[^{}]*\} ?fail\}$`)

// eximSections sorts the lines. A router or transport starts with its name and a colon.
func eximSections(root string, lines []serviceconf.PlacedLine) eximConfig {
	exim := eximConfig{main: effective{}, transports: map[string]effective{}}
	section, transport := "", effective{}
	routed := []string{} // by the router that is being read
	endRouter := func() {
		exim.routed = append(exim.routed, routed...)
		routed = nil
	}
	off := false // whether that router is never used
	for _, line := range lines {
		if line.Word == "begin" {
			section = "other"
			if len(line.Values) > 0 {
				section = strings.ToLower(line.Values[0])
			}
			continue
		}
		switch section {
		case "":
			exim.main[line.Word] = settingOf(line)
		case "routers":
			if strings.HasSuffix(line.Word, ":") && len(line.Values) == 0 {
				endRouter()
				off = false
				continue
			}
			if file := needsFile.FindStringSubmatch(lineValue(line.Line)); line.Word == "domains" && file != nil {
				_, err := rootfs.Stat(root, file[1])
				off = errors.Is(err, fs.ErrNotExist)
			}
			if off {
				routed = nil
				continue
			}
			switch value := strings.ToLower(lineValue(line.Line)); line.Word {
			case "transport":
				routed = append(routed, value)
			case "route_list", "route_data": // a route may end with a transport's name
				for _, word := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ';' }) {
					if !strings.Contains(word, "$") {
						routed = append(routed, word)
					}
				}
			}
		case "transports":
			if name, starts := strings.CutSuffix(line.Word, ":"); starts && len(line.Values) == 0 {
				transport = effective{}
				exim.transports[name] = transport
				exim.order = append(exim.order, name)
				continue
			}
			transport[line.Word] = settingOf(line)
		}
	}
	endRouter()
	return exim
}

// sending gives the transports that send mail to other servers, with TLS where those have it.
// One that no router names is not used. A name that is worked out for each message may be
// any of them.
func (e eximConfig) sending() []effective {
	anyOne := slices.ContainsFunc(e.routed, func(name string) bool { return strings.Contains(name, "$") })
	found := []effective{}
	for _, name := range e.order {
		transport := e.transports[name]
		if transport["driver"].Value == "smtp" && transport["hosts_avoid_tls"].Value != "*" && (anyOne || slices.Contains(e.routed, name)) {
			found = append(found, transport)
		}
	}
	return found
}

// eximLocalOnly is localOnly for Exim's lists, which are separated by ":",
// or by another character named first ("<; 127.0.0.1 ; ::1"). The reader has
// taken the "<" off; ";" is the character in use.
func eximLocalOnly(value string) bool {
	separator := ":"
	if rest, found := strings.CutPrefix(value, ";"); found {
		separator, value = ";", rest
	}
	addresses := slices.DeleteFunc(strings.Split(value, separator), func(a string) bool { return strings.TrimSpace(a) == "" })
	for i := range addresses {
		addresses[i] = strings.TrimSpace(addresses[i])
	}
	return len(addresses) > 0 && localOnly(strings.Join(addresses, ","))
}
