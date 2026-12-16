package servicesettings

// Reading the settings. Only the settings that can change what key exchange
// or which TLS versions a service offers, and its cipher list, are kept.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// commands are the OpenSSL commands kept from a setting that hands one over
// ("SSLOpenSSLConfCmd Groups X25519").
var commands = []string{"groups", "curves", "maxprotocol", "minprotocol", "ciphersuites", "cipherstring"}

// service says which settings of one service are read.
type service struct {
	layout   serviceconf.Layout
	settings []string // the words (lower case) that are kept
	command  string   // the word that hands a command to OpenSSL
}

var services = []service{
	{layout: serviceconf.Nginx, settings: []string{"ssl_protocols", "ssl_ecdh_curve", "ssl_ciphers"}, command: "ssl_conf_command"},
	{layout: serviceconf.Apache, settings: []string{"sslprotocol", "sslciphersuite"}, command: "sslopensslconfcmd"},
}

// programFolders are where a service's program is, if it is installed.
var programFolders = []string{"/usr/sbin", "/usr/local/sbin", "/usr/bin", "/usr/local/bin", "/sbin",
	"/usr/libexec", "/usr/local/libexec", "/usr/lib"}

// installed says whether one of the programs is there: a configuration left
// behind by a removed service is not read.
func installed(root string, programs []string) bool {
	return slices.ContainsFunc(programs, func(program string) bool {
		return slices.ContainsFunc(programFolders, func(folder string) bool {
			_, err := rootfs.Stat(root, folder+"/"+program)
			return err == nil
		})
	})
}

// Read lists the TLS settings of the installed services under root.
func Read(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	for _, s := range services {
		if !installed(root, s.layout.Programs) {
			continue
		}
		for _, config := range s.layout.Open(root) {
			config.Read(func(path string, lines []serviceconf.Line) {
				for _, line := range lines {
					if setting, ok := s.setting(line); ok {
						setting.File = path
						found = append(found, setting)
					}
				}
			})
		}
	}
	for _, read := range []func(string) []hostreport.ServiceSetting{
		readPostgreSQL, readMySQL, readPostfix, readDovecot, readHAProxy,
		readExim, readProFTPD, readOpenLDAP,
	} {
		found = append(found, read(root)...)
	}
	return found
}

// setting makes a report's setting of a line, if it is one that is kept.
func (s service) setting(line serviceconf.Line) (hostreport.ServiceSetting, bool) {
	// nginx allows more than one directive on a line: stop at the first ";".
	values := []string{}
	for _, value := range line.Values {
		before, _, ended := strings.Cut(value, ";")
		if before = strings.Trim(before, `"'`); before != "" {
			values = append(values, before)
		}
		if ended {
			break
		}
	}
	kept := slices.Contains(s.settings, line.Word) ||
		line.Word == s.command && len(values) > 1 && slices.Contains(commands, strings.ToLower(values[0]))
	if !kept || len(values) == 0 {
		return hostreport.ServiceSetting{}, false
	}
	return hostreport.ServiceSetting{Service: s.layout.Name, Programs: s.layout.Programs,
		Line: line.Number, Name: line.Word, Value: strings.Join(values, " ")}, true
}
