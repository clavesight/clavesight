package opensslsettings

// The configuration files that running programs were started with
// (OPENSSL_CONF), in place of OpenSSL's own. In a running container the name is
// the container's, and so is the file: one of its image, or one mounted into it.

import (
	"path"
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
	return []processreport.StartSetting{{Name: configVariable, Variables: []string{configVariable}, InContainers: true,
		UsedBy: func(program processreport.Program) bool {
			return program.Name == "node" || program.Name == "node.exe" || program.Uses("libcrypto")
		},
		Value: func(start processreport.Start) string { return start.FullName(start.Variables[configVariable]) }}}
}

// MarkStarted reads each file the running programs' OPENSSL_CONF names, on this
// machine and in its running containers.
func (Subject) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	addConfigs(report, "", "/", started.Processes())
	for _, container := range started.Containers {
		addConfigs(report, container.Name, container.Root, container.Result.Processes)
		addOwnConfigs(report, container)
	}
	if len(report.OpenSSLConfigs) == 0 {
		return nil
	}
	return []string{"`" + configVariable + "`"}
}

// addConfigs adds the files that these programs name to the report, each once.
// container is the running container they are in, "" for none, and root the folder
// its files are seen under.
func addConfigs(report *hostreport.Report, container, root string, processes []processreport.Process) {
	users := map[string][]string{}
	for _, process := range processes {
		if name := process.Settings[configVariable]; name != "" && !slices.Contains(users[name], process.Called()) {
			users[name] = append(users[name], process.Called())
		}
	}
	names := []string{}
	for name := range users {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		found := opensslreport.RunningConfig{Path: name, Container: container, Programs: users[name], Settings: []string{}, DefaultSettings: []string{}, IncludedSettings: []opensslreport.IncludedSetting{}}
		sort.Strings(found.Programs)
		// A name that is not full is not read: the folder is not known. (Only
		// Linux's containers are looked into, whose names start with "/".)
		if filepath.IsAbs(name) || container != "" && path.IsAbs(name) {
			if config, err := sysconfig.ReadNamedOpenSSLConfig(root, name); err == nil && config != nil {
				found.Read, found.UsesCryptoPolicy = true, config.UsesCryptoPolicy
				found.Settings, found.DefaultSettings = sysconfig.SettingTexts(config.Settings), sysconfig.SettingTexts(config.Defaults)
				found.IncludedSettings = config.IncludedSettings()
				addProblems(report, container, config.Unread)
			}
		}
		report.RunningOpenSSLConfigs = append(report.RunningOpenSSLConfigs, found)
	}
}
