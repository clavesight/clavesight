package servicesettings

// PostgreSQL and MySQL/MariaDB. They differ from the web servers in two
// ways. A setting given twice takes its last value, so only that one is
// kept. And the default itself can rule post-quantum key exchange out, so
// what an unset setting does is recorded too, with the server's version,
// which is read from its data folder.

import (
	"encoding/json"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// builtInGroups names what is not a setting at all: the key exchange groups
// MySQL 8 has built in, listed as one so that it is shown and counted.
const builtInGroups = "key_exchange_groups"

// maxVersionFile is the largest version file read.
const maxVersionFile = 64 << 10

// effective is the last value of each setting of a configuration.
type effective map[string]hostreport.ServiceSetting

// add reads the lines of a configuration into the values.
func (e effective) add(config *serviceconf.Config, name func(string) string) {
	config.Read(func(file string, lines []serviceconf.Line) {
		for _, line := range lines {
			values := line.Values
			// A comment can follow a tab, which the reader leaves in.
			if i := slices.IndexFunc(values, func(v string) bool { return strings.HasPrefix(v, "#") }); i >= 0 {
				values = values[:i]
			}
			word := name(line.Word)
			e[word] = hostreport.ServiceSetting{File: file, Line: line.Number, Name: word, Value: strings.Join(values, " ")}
		}
	})
}

// localOnly says whether a list of addresses to listen on has none that
// other machines can reach.
func localOnly(addresses string) bool {
	for _, address := range strings.FieldsFunc(addresses, func(r rune) bool { return r == ',' || r == ' ' }) {
		switch strings.Trim(address, `'"`) {
		case "localhost", "127.0.0.1", "::1":
		default:
			return false
		}
	}
	return true
}

var postgresPrograms = []string{"/usr/bin/postgres", "/usr/local/bin/postgres",
	"/usr/lib/postgresql/*/bin/postgres", "/usr/pgsql-*/bin/postgres"}

// readPostgreSQL gives the TLS settings of each PostgreSQL server that has
// TLS on.
func readPostgreSQL(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	if !slices.ContainsFunc(postgresPrograms, func(p string) bool { return len(rootfs.Glob(root, p)) > 0 }) {
		return found
	}
	layout := serviceconf.PostgreSQL
	same := func(word string) string { return word }
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, same)
		data := path.Dir(config.Main)
		if folder := values["data_directory"].Value; strings.HasPrefix(folder, "/") {
			data = folder
		}
		// What ALTER SYSTEM wrote, which overrides the file.
		values.add(layout.File(root, data+"/postgresql.auto.conf"), same)
		if !isOn(values["ssl"].Value) {
			continue // no TLS, the default
		}
		version := postgresVersion(root, config.Main, data)
		listen, set := values["listen_addresses"]
		local := !set || localOnly(listen.Value)
		add := func(name, otherwise string) {
			s, set := values[name]
			if !set {
				if otherwise == "" {
					return
				}
				s = hostreport.ServiceSetting{File: config.Main, Name: name, Value: otherwise, Default: true}
			}
			s.Service, s.Programs, s.Version, s.LocalOnly = layout.Name, layout.Programs, version, local
			found = append(found, s)
		}
		// Before version 18 the setting takes one curve; from 18, a list.
		switch major := majorVersion(version); {
		case major == 0:
			// Unknown: only what is written is shown.
			add("ssl_groups", "")
			add("ssl_ecdh_curve", "")
		case major < 18:
			add("ssl_ecdh_curve", "prime256v1")
		default:
			add("ssl_groups", "X25519:prime256v1")
		}
		add("ssl_min_protocol_version", "")
		add("ssl_max_protocol_version", "")
		add("ssl_ciphers", "")
	}
	return found
}

// postgresVersion is the major version of a server: from the PG_VERSION file
// of its data folder, or else from Debian's configuration folder
// (/etc/postgresql/17/main). "" if neither says.
func postgresVersion(root, config, data string) string {
	if text, err := rootfs.ReadFile(root, data+"/PG_VERSION", maxVersionFile); err == nil && majorVersion(strings.TrimSpace(string(text))) > 0 {
		return strings.TrimSpace(string(text))
	}
	if rest, found := strings.CutPrefix(config, "/etc/postgresql/"); found {
		version, _, _ := strings.Cut(rest, "/")
		if majorVersion(version) > 0 {
			return version
		}
	}
	return ""
}

// majorVersion is the number a version starts with, 0 if it starts with none.
func majorVersion(version string) int {
	first, _, _ := strings.Cut(version, ".")
	n, err := strconv.Atoi(first)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func isOn(value string) bool {
	return slices.Contains([]string{"on", "true", "yes", "1"}, strings.ToLower(value))
}

// mysqlName spells an option the one way: MySQL takes "-" and "_" alike.
func mysqlName(word string) string { return strings.ReplaceAll(word, "-", "_") }

// mysqlDataFolders are the usual data folders.
var mysqlDataFolders = []string{"/var/lib/mysql", "/var/db/mysql"}

// readMySQL gives the TLS settings of MariaDB or MySQL.
func readMySQL(root string) []hostreport.ServiceSetting {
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
	_, noNetwork := values["skip_networking"]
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
	found := []hostreport.ServiceSetting{}
	add := func(s hostreport.ServiceSetting) {
		s.Service, s.Programs, s.Version, s.LocalOnly = service, layout.Programs, version, local
		found = append(found, s)
	}
	for _, name := range []string{"tls_version", "ssl_cipher", "tls_ciphersuites"} {
		if s, set := values[name]; set {
			add(s)
		}
	}
	// MySQL 8 chooses its key exchange groups itself, with no setting.
	if !mariaDB && majorVersion(version) == 8 {
		add(hostreport.ServiceSetting{File: main, Name: builtInGroups, Value: "P-256, P-384, P-521", Default: true})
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

// databaseRestriction is restriction for the database settings; known is
// false for a setting that is not one of theirs.
func databaseRestriction(s hostreport.ServiceSetting) (why, fix string, known bool) {
	const set18 = "set ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768:prime256v1'"
	switch s.Name {
	case "ssl_ecdh_curve":
		// PostgreSQL's (nginx uses the name for a list, and gives no
		// version).
		if s.Service != serviceconf.PostgreSQL.Name {
			return "", "", false
		}
		if major := majorVersion(s.Version); major > 0 && major < 18 {
			return "is one classical curve, and PostgreSQL before 18 can be given no more", "upgrade to PostgreSQL 18 or later, and " + set18, true
		}
		return "", "", true
	case "ssl_groups":
		if !allowsMLKEM(s.Value) {
			return "allows no ML-KEM group", set18, true
		}
		return "", "", true
	case builtInGroups:
		return "are classical only, and MySQL 8 has no setting for them", "use a release that can (not MySQL 8)", true
	case "ssl_max_protocol_version":
		if slices.Contains([]string{"tlsv1", "tlsv1.1", "tlsv1.2"}, strings.ToLower(s.Value)) {
			return "switches TLS 1.3 off, which post-quantum key exchange needs", "set it to TLSv1.3, or remove the line", true
		}
		return "", "", true
	case "tls_version":
		if !slices.ContainsFunc(strings.Split(s.Value, ","), func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "TLSv1.3") }) {
			return "switches TLS 1.3 off, which post-quantum key exchange needs", "add TLSv1.3 to it, or remove the line", true
		}
		return "", "", true
	}
	return "", "", false
}
