package serviceconf

// MySQL 8 and later keep some settings in their data folder: those made with the SQL
// commands SET PERSIST and SET PERSIST_ONLY. They win over the configuration files.
// MariaDB has no such file, and cannot take over the data folder of a MySQL that has.

import (
	"encoding/json"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// maxSavedFile is the largest file of saved settings read.
const maxSavedFile = 1 << 20

// MySQLDataFolders are the folders to look for MySQL's data in: the one its
// configuration names (datadir), or else the usual ones.
func MySQLDataFolders(datadir string) []string {
	if strings.HasPrefix(datadir, "/") {
		return []string{datadir}
	}
	return []string{"/var/lib/mysql", "/var/db/mysql"}
}

// MySQLSaved gives the settings saved in a data folder, of those named, and the file
// they are in. The file is JSON on one line, in groups ("mysql_static_variables") that
// differ between releases:
//
//	{"Version": 2, "mysql_static_variables": {"tls_version": {"Value": "TLSv1.2", "Metadata": {...}}}}
//
// It can hold passwords, so nothing but the settings named is taken from it.
func MySQLSaved(root, folder string, names []string) (file string, saved map[string]string) {
	file, saved = strings.TrimSuffix(folder, "/")+"/"+servicereport.MySQLSavedFile, map[string]string{}
	text, err := rootfs.ReadFile(root, file, maxSavedFile)
	if err != nil {
		return file, saved
	}
	var groups map[string]json.RawMessage
	if json.Unmarshal(text, &groups) != nil {
		return file, saved // damaged: MySQL would not start with it either
	}
	for _, group := range groups {
		var settings map[string]json.RawMessage
		if json.Unmarshal(group, &settings) != nil {
			continue // "Version" is a number
		}
		for _, name := range names {
			var setting struct{ Value *string }
			if json.Unmarshal(settings[name], &setting) == nil && setting.Value != nil {
				saved[name] = *setting.Value
			}
		}
	}
	return file, saved
}
