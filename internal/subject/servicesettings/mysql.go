package servicesettings

// MariaDB and MySQL, which share their configuration. As for PostgreSQL, the
// last value of a setting counts. MySQL 8 has key exchange groups built in
// that rule ML-KEM out, so its version is read too.

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

var mySQL = service{
	names:   []string{"MariaDB", "MySQL"},
	read:    readMySQL,
	builtIn: builtInGroups,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch s.Name {
		case builtInGroups:
			return "has classical groups only, and MySQL 8 has no setting for them", "use a release that can (not MySQL 8)"
		case "tls_version":
			if !slices.ContainsFunc(strings.Split(s.Value, ","), func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "TLSv1.3") }) {
				return noTLS13, "add `TLSv1.3` to it, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "tls_version" {
			return strings.Split(s.Value, ",")
		}
		return nil
	},
}

// builtInGroups names what is not a setting at all: the key exchange groups
// MySQL 8 has built in, listed as one so that it is shown and counted.
const builtInGroups = "key_exchange_groups"

// maxVersionFile is the largest version file read.
const maxVersionFile = 64 << 10

// mysqlName spells an option the one way: MySQL takes "-" and "_" alike.
func mysqlName(word string) string { return strings.ReplaceAll(word, "-", "_") }

// mysqlDataFolders are the usual data folders.
var mysqlDataFolders = []string{"/var/lib/mysql", "/var/db/mysql"}

// readMySQL gives the TLS settings of MariaDB or MySQL.
func readMySQL(root string) []servicereport.Setting {
	layout := serviceconf.MariaDB // the configuration of both
	mariaDB := installed(root, []string{"mariadbd"})
	if !mariaDB && !installed(root, []string{"mysqld"}) {
		return nil
	}
	values, main := effective{}, ""
	// The usual files are alternatives read one after the other.
	for _, config := range layout.Open(root) {
		if main == "" {
			main = config.Main
		}
		values.add(config, mysqlName)
	}
	bind, bound := values["bind_address"]
	skip, set := values["skip_networking"]
	noNetwork := set && !isOff(skip.Value) // on when named alone
	local := noNetwork || bound && localOnly(bind.Value)

	service, version := "MariaDB", ""
	if !mariaDB {
		service = "MySQL"
		folders := mysqlDataFolders
		if data := values["datadir"].Value; strings.HasPrefix(data, "/") {
			folders = []string{data}
		}
		for _, folder := range folders {
			if version = mysqlVersion(root, folder); version != "" {
				if main == "" {
					main = folder
				}
				break
			}
		}
	}
	found := []servicereport.Setting{}
	add := func(s servicereport.Setting) {
		s.Service, s.Programs, s.Version, s.LocalOnly = service, layout.Programs, version, local
		found = append(found, s)
	}
	for _, name := range []string{"tls_version", "ssl_cipher", "tls_ciphersuites"} {
		if s, set := values[name]; set {
			s.Name = name // written with "-" or "_"
			add(s)
		}
	}
	// MySQL 8 chooses its key exchange groups itself, with no setting.
	if !mariaDB && vercmp.Major(version) == 8 {
		add(servicereport.Setting{File: main, Name: builtInGroups, Value: "P-256, P-384, P-521", Default: true})
	}
	return found
}

// mysqlVersion is the version that last started on a data folder, from the
// history MySQL 8 keeps there. "" if it cannot be read.
func mysqlVersion(root, folder string) string {
	text, err := rootfs.ReadFile(root, folder+"/mysql_upgrade_history", maxVersionFile)
	if err != nil {
		return ""
	}
	var history struct {
		Upgrades []struct {
			Version string `json:"version"`
		} `json:"upgrade_history"`
	}
	if json.Unmarshal(text, &history) != nil || len(history.Upgrades) == 0 {
		return ""
	}
	return history.Upgrades[len(history.Upgrades)-1].Version
}
