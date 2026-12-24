package servicesettings

// MariaDB and MySQL, which share their configuration. As for PostgreSQL, the
// last value of a setting counts. MySQL 8 and 9 have key exchange groups built in
// that rule ML-KEM out, so its version is read too.
//
// Tried 2026-12-24 with the official images: 8.4.13, 9.1, 9.5 and 9.7.4 accept P-256
// and P-384 only and have no setting for it. 26.7 and 26.10 accept X25519MLKEM768 and
// have "tls_kex" (no value: OpenSSL's own list). With a name in it that MySQL does not
// know, such as "prime256v1" or "SecP256r1MLKEM768", MySQL starts without TLS.
//
// MySQL (and not MariaDB) has two more ports, tried with 8.4.13, 9.7.4 and 26.10:
//
//   - the X Protocol's, 33060, which is open from MySQL 8 on. It listens on every
//     address unless mysqlx_bind_address says otherwise, whatever bind_address says.
//     It takes the versions of tls_version, and the groups of mysqlx_tls_kex or, without
//     that, of tls_kex;
//   - one for administration, open only if admin_address is set. It has the settings of
//     the main port, or, once admin_ssl_cert is set, its own (admin_tls_version,
//     admin_tls_kex) and none of the main port's. With an admin_tls_version and no
//     certificate it has no TLS at all.
//
// skip_networking closes all three.

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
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
			return "has classical groups only, and MySQL 8 and 9 have no setting for them", "upgrade to MySQL 26.7 or later"
		case "tls_kex", "mysqlx_tls_kex", "admin_tls_kex":
			if s.Value != "" && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "remove the line, or add `X25519MLKEM768` to it"
			}
		case "tls_version", "admin_tls_version":
			if !slices.ContainsFunc(strings.Split(s.Value, ","), func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "TLSv1.3") }) {
				return noTLS13, "add `TLSv1.3` to it, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "tls_version" || s.Name == "admin_tls_version" {
			return strings.Split(s.Value, ",")
		}
		return nil
	},
}

// builtInGroups names what is not a setting at all: the key exchange groups
// MySQL 8 and 9 have built in, listed as one so that it is shown and counted.
const builtInGroups = "key_exchange_groups"

// maxVersionFile is the largest version file read.
const maxVersionFile = 64 << 10

// mysqlName spells an option the one way: MySQL takes "-" and "_" alike, and "loose_"
// before a name, which only says that a server without the option should start too.
func mysqlName(word string) string {
	return strings.TrimPrefix(strings.ReplaceAll(word, "-", "_"), "loose_")
}

// mysqlPort is one of the ports.
type mysqlPort struct {
	open  bool
	local bool // only this machine can reach it
}

// away says whether other machines can reach it.
func (p mysqlPort) away() bool { return p.open && !p.local }

// mysqlPorts works out which ports are open. version is "" if it is not known, which
// is taken for one that has the X Protocol.
func mysqlPorts(values effective, mariaDB bool, version string) (main, x, admin mysqlPort) {
	skip, set := values["skip_networking"]
	if set && !isOff(skip.Value) { // on when named alone
		return mysqlPort{}, mysqlPort{}, mysqlPort{}
	}
	bind, bound := values["bind_address"]
	main = mysqlPort{open: true, local: bound && localOnly(bind.Value)}
	if mariaDB {
		return main, mysqlPort{}, mysqlPort{}
	}
	plugin := values["mysqlx"]
	skipped, off := values["skip_mysqlx"]
	bind, bound = values["mysqlx_bind_address"]
	x = mysqlPort{open: !isOff(plugin.Value) && !(off && !isOff(skipped.Value)) && (version == "" || vercmp.Major(version) >= 8),
		local: bound && localOnly(bind.Value)}
	bind = values["admin_address"]
	admin = mysqlPort{open: bind.Value != "", local: localOnly(bind.Value)}
	return main, x, admin
}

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
	// away says whether a port that other machines can reach takes the setting.
	add := func(s servicereport.Setting, away bool) {
		s.Service, s.Programs, s.Version, s.LocalOnly = service, layout.Programs, version, !away
		found = append(found, s)
	}
	addSet := func(away bool, names ...string) {
		for _, name := range names {
			if s, set := values[name]; set {
				s.Name = name // written with "-" or "_"
				add(s, away)
			}
		}
	}
	mainPort, x, admin := mysqlPorts(values, mariaDB, version)
	adminOwn := admin.open && values["admin_ssl_cert"].Value != ""
	xOwn := x.open && values["mysqlx_tls_kex"].Value != ""
	shared := mainPort.away() || admin.away() && !adminOwn // the main port's settings, but for the X Protocol
	addSet(shared || x.away(), "tls_version")
	addSet(shared || x.away() && !xOwn, "tls_kex")
	addSet(shared, "ssl_cipher", "tls_ciphersuites")
	if xOwn {
		addSet(x.away(), "mysqlx_tls_kex")
	}
	if adminOwn {
		addSet(admin.away(), "admin_tls_version", "admin_tls_kex", "admin_ssl_cipher", "admin_tls_ciphersuites")
	}
	// These choose their key exchange groups themselves, with no setting.
	if major := vercmp.Major(version); !mariaDB && (major == 8 || major == 9) {
		add(servicereport.Setting{File: main, Name: builtInGroups, Value: "P-256, P-384, P-521", Default: true}, shared || x.away() || admin.away())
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
