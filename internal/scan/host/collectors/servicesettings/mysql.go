package servicesettings

// MariaDB and MySQL, which share their configuration. As for PostgreSQL, the
// last value of a setting counts. What MySQL has built in depends on its version, so
// that is read too.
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
//
// MySQL 8 and later also keep settings in their data folder: those made with the SQL
// commands SET PERSIST and SET PERSIST_ONLY. They win over the configuration files, and
// over the command line too (see mysqlSaved).

import (
	"encoding/json"
	"maps"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// maxVersionFile is the largest version file read, and maxSavedFile the largest file of
// saved settings.
const (
	maxVersionFile = 64 << 10
	maxSavedFile   = 1 << 20
)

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
		// What was saved is not used if the configuration says so.
		load, set := values["persisted_globals_load"]
		for _, folder := range folders {
			version = mysqlVersion(root, folder)
			saved := mysqlSaved(root, folder)
			if version == "" && len(saved) == 0 {
				continue // not the data folder, or it cannot be read
			}
			if main == "" {
				main = folder
			}
			if !set || !isOff(load.Value) {
				maps.Copy(values, saved)
			}
			break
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
		add(servicereport.Setting{File: main, Name: servicereport.MySQLGroups, Value: "P-256, P-384, P-521", Default: true}, shared || x.away() || admin.away())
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

// mysqlSavable are the settings used here that MySQL can save. It refuses the others,
// such as bind_address (tried with 8.4.13 and 26.7).
var mysqlSavable = []string{"tls_version", "tls_kex", "ssl_cipher", "tls_ciphersuites", "mysqlx_bind_address", "mysqlx_tls_kex",
	"admin_ssl_cert", "admin_tls_version", "admin_tls_kex", "admin_ssl_cipher", "admin_tls_ciphersuites"}

// mysqlSaved gives the settings saved in a data folder by SET PERSIST. The file is JSON
// on one line, in groups ("mysql_static_variables") that differ between releases:
//
//	{"Version": 2, "mysql_static_variables": {"tls_version": {"Value": "TLSv1.2", "Metadata": {...}}}}
//
// It can hold passwords, so only the settings named above are taken from it.
func mysqlSaved(root, folder string) effective {
	saved := effective{}
	file := folder + "/" + servicereport.MySQLSavedFile
	text, err := rootfs.ReadFile(root, file, maxSavedFile)
	if err != nil {
		return saved
	}
	var groups map[string]json.RawMessage
	if json.Unmarshal(text, &groups) != nil {
		return saved // damaged: MySQL would not start with it either
	}
	for _, group := range groups {
		var settings map[string]json.RawMessage
		if json.Unmarshal(group, &settings) != nil {
			continue // "Version" is a number
		}
		for _, name := range mysqlSavable {
			var setting struct{ Value *string }
			if json.Unmarshal(settings[name], &setting) == nil && setting.Value != nil {
				saved[name] = servicereport.Setting{File: file, Line: 1, Name: name, Value: *setting.Value}
			}
		}
	}
	return saved
}
