package opensslsettings

// The configuration files that running programs were started with
// (OPENSSL_CONF, or Node.js's option in NODE_OPTIONS), in place of OpenSSL's own. In
// a running container the name is the container's, and so is the file: one of its
// image, or one mounted into it.

import (
	"cmp"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/opensslsettings"
)

// nodeOption is Node.js's option for the same, which counts before the variable
// (tried with 22.22.1 and 24.24.0). The command line counts before NODE_OPTIONS.
const nodeOption = "--openssl-config"

// StartSettings asks for OPENSSL_CONF, of programs that read OpenSSL's
// configuration: those that have libcrypto loaded, and Node.js, which has
// OpenSSL built in; and of Node.js for its option.
func (Collector) StartSettings() []processreport.StartSetting {
	return []processreport.StartSetting{
		{Name: opensslsettings.ConfigVariable, Variables: []string{opensslsettings.ConfigVariable}, InContainers: true,
			UsedBy: func(program processreport.Program) bool {
				return program.IsNode() || program.Uses("libcrypto")
			},
			Value: func(start processreport.Start) string {
				return start.FullName(start.Variables[opensslsettings.ConfigVariable])
			}},
		{Name: nodeOption, Variables: []string{processreport.NodeOptionsVariable}, Arguments: true, InContainers: true,
			UsedBy: processreport.Program.IsNode,
			Value: func(start processreport.Start) string {
				return start.FullName(nodeConfig(nodeOptions(start)))
			}},
		sharedSetting,
	}
}

// nodeOptions are all of a Node.js program's options, the last of which count.
func nodeOptions(start processreport.Start) []string {
	return append(processreport.NodeOptions(start.Variables[processreport.NodeOptionsVariable]), processreport.NodeArguments(start.Arguments)...)
}

// nodeConfig gives the file that these options name, "" for none. The last counts.
func nodeConfig(options []string) string {
	file := ""
	for i, option := range options {
		if value, found := strings.CutPrefix(option, nodeOption+"="); found {
			file = value
		} else if option == nodeOption && i+1 < len(options) {
			file = options[i+1]
		}
	}
	return file
}

// MarkStarted reads each file the running programs' OPENSSL_CONF names, on this
// machine and in its running containers.
func (Collector) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	addConfigs(report, "", "/", started.Processes())
	for _, container := range started.Containers {
		addConfigs(report, container.Name, container.Root, container.Result.Processes)
		dropRepeated(report, container)
		addOwnConfigs(report, container)
	}
	if len(report.OpenSSLConfigs) == 0 {
		return nil
	}
	return []string{"`" + opensslsettings.ConfigVariable + "`"}
}

// dropRepeated takes out what was found from the settings of a container that has now been
// found from its running programs, which are then named with it.
func dropRepeated(report *hostreport.Report, container subject.StartedContainer) {
	view := containers.Rooted(container.Root)
	report.ContainerOpenSSLConfigs = slices.DeleteFunc(report.ContainerOpenSSLConfigs, func(c opensslreport.ContainerConfig) bool {
		return c.Container == container.Name && len(c.Programs) == 0 && slices.ContainsFunc(report.RunningOpenSSLConfigs, func(r opensslreport.RunningConfig) bool {
			if r.Container != container.Name || !r.Read {
				return false
			}
			inside, _ := view.Leads(r.Path) // its place there, as whereIs has it
			return inside == c.Path || slices.ContainsFunc(r.IncludedSettings, func(s opensslreport.IncludedSetting) bool { return s.Path == c.Path })
		})
	})
}

// addConfigs adds the files that these programs name to the report, each once.
// container is the running container they are in, "" for none, and root the folder
// its files are seen under.
func addConfigs(report *hostreport.Report, container, root string, processes []processreport.Process) {
	// by is "" for OPENSSL_CONF, and from is what readsFrom gives.
	type named struct{ name, by, from string }
	nodes := nodeReader{root: root, known: map[string]string{}}
	users := map[named][]string{}
	for _, process := range processes {
		file := named{name: process.Settings[opensslsettings.ConfigVariable]}
		if option := process.Settings[nodeOption]; option != "" {
			file = named{name: option, by: nodeOption}
		}
		if file.name == "" {
			continue
		}
		file.from = nodes.readsFrom(process)
		if !slices.Contains(users[file], process.Called()) {
			users[file] = append(users[file], process.Called())
		}
	}
	files := []named{}
	for file := range users {
		files = append(files, file)
	}
	slices.SortFunc(files, func(a, b named) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.by, b.by), cmp.Compare(a.from, b.from))
	})
	for _, file := range files {
		name := file.name
		found := opensslreport.RunningConfig{Path: name, Container: container, Programs: users[file], NamedBy: file.by, Settings: []string{}, DefaultSettings: []string{}, IncludedSettings: []opensslreport.IncludedSetting{}}
		sort.Strings(found.Programs)
		// A name that is not full is not read: the folder is not known. (Only
		// Linux's containers are looked into, whose names start with "/".)
		if filepath.IsAbs(name) || container != "" && path.IsAbs(name) {
			if config, err := sysconfig.ReadNamedOpenSSLConfig(root, name); err == nil && config != nil {
				found.Read, found.UsesCryptoPolicy = true, config.UsesCryptoPolicy
				found.Settings, found.DefaultSettings = sysconfig.SettingTexts(config.Settings), sysconfig.SettingTexts(config.UsualDefaults)
				switch file.from {
				case sysconfig.NodeConf:
					found.StartsFrom, found.DefaultSettings = file.from, sysconfig.SettingTexts(config.NodeDefaults)
				case eitherConf:
					found.DefaultSettings = sysconfig.SettingTexts(config.Defaults)
				}
				found.IncludedSettings = config.IncludedSettings()
				addProblems(report, container, config.Unread)
			}
		}
		report.RunningOpenSSLConfigs = append(report.RunningOpenSSLConfigs, found)
	}
}
