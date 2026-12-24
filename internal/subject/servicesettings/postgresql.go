package servicesettings

// PostgreSQL. It differs from the web servers in two ways. A setting given
// twice takes its last value, so only that one is kept. And its default
// itself rules post-quantum key exchange out, so what an unset setting does
// is recorded too, with the server's version, which is read from its data
// folder.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

var postgreSQL = service{
	names: []string{serviceconf.PostgreSQL.Name},
	read:  readPostgreSQL,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		const set18 = "set `ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768:prime256v1'`"
		const only35 = " (OpenSSL before 3.5 does not know ML-KEM, and PostgreSQL will not start)"
		switch s.Name {
		case "ssl_ecdh_curve":
			major := vercmp.Major(s.Version)
			if major >= 18 && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "with OpenSSL 3.5 or later, " + set18 + only35
			}
			if major > 0 && major < 18 {
				return "is one classical curve, and PostgreSQL before 18 can be given no more", "upgrade to PostgreSQL 18 or later with OpenSSL 3.5 or later, and " + set18
			}
			// A classical curve rules it out whatever the version.
			if major == 0 && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "with PostgreSQL 18 and OpenSSL 3.5, or later, " + set18 + only35
			}
		case "ssl_groups":
			if !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "with OpenSSL 3.5 or later, " + set18 + only35
			}
		case "ssl_max_protocol_version":
			if slices.Contains(belowTLS13, strings.ToLower(s.Value)) {
				return noTLS13, "set it to `TLSv1.3`, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "ssl_min_protocol_version" {
			return []string{s.Value}
		}
		return nil
	},
}

var postgresPrograms = []string{"/usr/bin/postgres", "/usr/local/bin/postgres",
	"/usr/lib/postgresql/*/bin/postgres", "/usr/pgsql-*/bin/postgres"}

// readPostgreSQL gives the TLS settings of each PostgreSQL server that has
// TLS on.
func readPostgreSQL(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	if !slices.ContainsFunc(postgresPrograms, func(p string) bool { return len(rootfs.Glob(root, p)) > 0 }) {
		return found
	}
	layout := serviceconf.PostgreSQL
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, nil)
		data := path.Dir(config.Main)
		if folder := values["data_directory"].Value; strings.HasPrefix(folder, "/") {
			data = folder
		}
		// What ALTER SYSTEM wrote, which overrides the file.
		auto := data + "/postgresql.auto.conf"
		values.add(layout.File(root, auto), nil)
		if !isOn(values["ssl"].Value) {
			continue // no TLS, the default
		}
		version := postgresVersion(root, config.Main, data)
		if vercmp.Major(version) >= 18 {
			// The old name is still taken for the new: read again, so that
			// whichever is last counts.
			values = effective{}
			values.add(layout.File(root, config.Main), postgres18Name)
			values.add(layout.File(root, auto), postgres18Name)
		}
		listen, set := values["listen_addresses"]
		local := !set || localOnly(listen.Value)
		add := func(name, otherwise string) {
			s, set := values[name]
			if !set {
				if otherwise == "" {
					return
				}
				s = servicereport.Setting{File: config.Main, Name: name, Value: otherwise, Default: true}
			}
			s.Service, s.Programs, s.Version, s.LocalOnly = layout.Name, layout.Programs, version, local
			found = append(found, s)
		}
		// Before version 18 the setting takes one curve; from 18, a list.
		switch major := vercmp.Major(version); {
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

// postgres18Name is the name a setting goes by from version 18.
func postgres18Name(word string) string {
	if word == "ssl_ecdh_curve" {
		return "ssl_groups"
	}
	return word
}

// postgresVersion is the major version of a server: from the PG_VERSION file
// of its data folder, or else from Debian's configuration folder
// (/etc/postgresql/17/main). "" if neither says.
func postgresVersion(root, config, data string) string {
	if text, err := rootfs.ReadFile(root, data+"/PG_VERSION", maxVersionFile); err == nil && vercmp.Major(strings.TrimSpace(string(text))) > 0 {
		return strings.TrimSpace(string(text))
	}
	if rest, found := strings.CutPrefix(config, "/etc/postgresql/"); found {
		version, _, _ := strings.Cut(rest, "/")
		if vercmp.Major(version) > 0 {
			return version
		}
	}
	return ""
}
