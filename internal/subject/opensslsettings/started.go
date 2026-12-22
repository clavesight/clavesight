package opensslsettings

// The configuration files that running programs were started with
// (OPENSSL_CONF), in place of OpenSSL's own.

import (
	"path/filepath"
	"slices"
	"sort"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.Started = Subject{}

// configVariable is the environment variable, and what its value is kept
// under.
const configVariable = "OPENSSL_CONF"

// StartSettings asks for OPENSSL_CONF, of programs that read OpenSSL's
// configuration: those that have libcrypto loaded, and Node.js, which has
// OpenSSL built in.
func (Subject) StartSettings() []processreport.StartSetting {
	return []processreport.StartSetting{{Name: configVariable, Variables: []string{configVariable},
		UsedBy: func(program processreport.Program) bool {
			return program.Name == "node" || program.Name == "node.exe" || program.Uses("libcrypto")
		},
		Value: func(start processreport.Start) string { return start.FullName(start.Variables[configVariable]) }}}
}

// MarkStarted reads each file the running programs' OPENSSL_CONF names.
func (Subject) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	users := map[string][]string{}
	for _, process := range started.Processes() {
		if path := process.Settings[configVariable]; path != "" && !slices.Contains(users[path], process.Called()) {
			users[path] = append(users[path], process.Called())
		}
	}
	paths := []string{}
	for path := range users {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		found := opensslreport.RunningConfig{Path: path, Programs: users[path], Settings: []string{}, DefaultSettings: []string{}}
		sort.Strings(found.Programs)
		// A name that is not full is not read: the folder is not known.
		if filepath.IsAbs(path) {
			if config, err := sysconfig.ReadNamedOpenSSLConfig(path); err == nil && config != nil {
				found.Read, found.UsesCryptoPolicy = true, config.UsesCryptoPolicy
				found.Settings, found.DefaultSettings = config.Settings, config.DefaultSettings()
			}
		}
		report.RunningOpenSSLConfigs = append(report.RunningOpenSSLConfigs, found)
	}
	if len(report.OpenSSLConfigs) == 0 {
		return nil
	}
	return []string{"`" + configVariable + "`"}
}
