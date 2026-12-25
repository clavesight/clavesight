package certificates

// The certificates that a MySQL administrator chose with SQL (SET PERSIST), which are
// kept in the data folder and win over those of the configuration files. Tried with
// MySQL 8.4.13 and 26.10: each serves the saved certificate once restarted.

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// withSavedMySQL puts the saved certificate and key of one of MySQL's ports in the place
// of those that its configuration names. spec.saved is the certificate's setting.
func withSavedMySQL(root string, spec serviceSpec, uses []ServiceUse) []ServiceUse {
	cert, key := spec.saved, strings.TrimSuffix(spec.saved, "cert")+"key"
	datadir, load := "", ""
	for _, config := range spec.layout.Open(root) {
		for _, line := range config.InOrder() {
			switch {
			case len(line.Values) == 0:
			case slices.Contains(mysqlWords("datadir"), line.Word):
				datadir = line.Values[0]
			case slices.Contains(mysqlWords("persisted_globals_load"), line.Word):
				load = strings.ToLower(line.Values[0])
			}
		}
	}
	if load == "off" || load == "0" || load == "false" {
		return uses // MySQL is told to leave the saved settings alone
	}
	for _, folder := range serviceconf.MySQLDataFolders(datadir) {
		file, saved := serviceconf.MySQLSaved(root, folder, []string{cert, key})
		absolute := func(name string) string { // a short name is in the data folder
			if name == "" || strings.HasPrefix(name, "/") {
				return name
			}
			return filepath.ToSlash(filepath.Join(folder, name))
		}
		certificate, named := saved[cert]
		if named && certificate != "" {
			use := ServiceUse{Service: spec.layout.Name, Programs: spec.layout.Programs, Port: spec.layout.Port}
			if len(uses) > 0 {
				use.Key = uses[len(uses)-1].Key // still the configuration's, unless saved too
			}
			use.Config, use.Certificate = file, absolute(certificate)
			uses = []ServiceUse{use}
		} else if named && len(spec.existing) == 0 {
			uses = nil // saved as none: that port has no certificate of its own
		}
		if name := saved[key]; name != "" {
			for i := range uses {
				uses[i].Key = absolute(name)
			}
		}
		if len(saved) > 0 {
			break
		}
	}
	return uses
}
