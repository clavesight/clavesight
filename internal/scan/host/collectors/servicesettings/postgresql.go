package servicesettings

// PostgreSQL. A setting given twice takes its last value, so only that one is kept.
// Its default matters, so what an unset setting does is recorded too, with the
// server's version, which is read from its data folder.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

var postgresPrograms = []string{"/usr/bin/postgres", "/usr/local/bin/postgres",
	"/usr/lib/postgresql/*/bin/postgres", "/usr/pgsql-*/bin/postgres"}

// readPostgreSQL gives the TLS settings of each PostgreSQL server that has
// TLS on.
func readPostgreSQL(root string, layout serviceconf.Layout) []servicereport.Setting {
	found := []servicereport.Setting{}
	if layout.Program == "" && !slices.ContainsFunc(postgresPrograms, func(p string) bool { return len(rootfs.Glob(root, p)) > 0 }) {
		return found
	}
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, nil)
		data := path.Dir(config.Main) // of no use if there is no file
		if folder := values["data_directory"].Value; strings.HasPrefix(folder, "/") {
			data = folder
		}
		// What ALTER SYSTEM wrote, which overrides the file.
		auto := data + "/postgresql.auto.conf"
		values.add(layout.File(root, auto), nil)
		if !servicesettings.IsOn(values["ssl"].Value) {
			continue // no TLS, the default
		}
		version := postgresVersion(root, config.Main, data)
		if vercmp.Major(version) >= 18 {
			// The old name is still taken for the new: read again, so that
			// whichever is last counts.
			values = effective{}
			values.add(layout.File(root, config.Main), postgres18Name) // with what the command line gives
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
