package opensslsettings

// The configuration files that running programs were started with
// (OPENSSL_CONF, or Node.js's option in NODE_OPTIONS), in place of OpenSSL's own. In
// a running container the name is the container's, and so is the file: one of its
// image, or one mounted into it.

import (
	"cmp"
	"path"
	"path/filepath"
	"reflect"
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

// startFolder is what the folder is kept under that a program with OPENSSL_CONF is in. Short
// names in the file can start there.
const startFolder = "folder with OPENSSL_CONF"

// StartSettings asks for OPENSSL_CONF and OPENSSL_CONF_INCLUDE, of programs that read OpenSSL's
// configuration: those that have libcrypto loaded, and Node.js, which has
// OpenSSL built in; and of Node.js for its option.
func (Collector) StartSettings() []processreport.StartSetting {
	readsConfig := func(program processreport.Program) bool { return program.IsNode() || program.Uses("libcrypto") }
	return []processreport.StartSetting{
		{Name: opensslsettings.ConfigVariable, Variables: []string{opensslsettings.ConfigVariable}, InContainers: true, UsedBy: readsConfig,
			Value: func(start processreport.Start) string {
				return start.FullName(start.Variables[opensslsettings.ConfigVariable])
			}},
		{Name: nodeOption, Variables: []string{processreport.NodeOptionsVariable}, Arguments: true, InContainers: true,
			UsedBy: processreport.Program.IsNode,
			Value: func(start processreport.Start) string {
				return start.FullName(nodeConfig(nodeOptions(start)))
			}},
		sharedSetting,
		{Name: startFolder, Variables: []string{opensslsettings.ConfigVariable}, InContainers: true, UsedBy: readsConfig,
			Value: func(start processreport.Start) string {
				if start.Variables[opensslsettings.ConfigVariable] == "" {
					return ""
				}
				return start.Folder
			}},
		{Name: opensslsettings.IncludeVariable, Variables: []string{opensslsettings.IncludeVariable}, InContainers: true, UsedBy: readsConfig,
			Value: func(start processreport.Start) string {
				folder, set := start.Variables[opensslsettings.IncludeVariable]
				if set && folder == "" {
					return "/" // OpenSSL puts it and a "/" before each name
				}
				return start.FullName(folder)
			}},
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
	// includes is empty if all that it includes has a full name.
	type named struct {
		name, by, from string
		includes       sysconfig.IncludesFrom
	}
	relative := relativeReader{root: root, known: map[string]bool{}}
	nodes := nodeReader{root: root, known: map[string]string{}}
	users := map[named][]string{}
	for _, process := range processes {
		file := named{name: process.Settings[opensslsettings.ConfigVariable]}
		if option := process.Settings[nodeOption]; option != "" {
			file = named{name: option, by: nodeOption}
		}
		file.includes = includesFrom(process)
		if file.name == "" && container == "" { // a container's own file is for addOwnConfigs
			file.name, file.by = usualFile(report, process), opensslsettings.IncludeVariable
			if !relative.in(file.name) {
				continue
			}
		}
		if file.name == "" {
			continue
		}
		if !relative.in(file.name) {
			file.includes = sysconfig.IncludesFrom{}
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
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.by, b.by), cmp.Compare(a.from, b.from),
			cmp.Compare(a.includes.Variable, b.includes.Variable), cmp.Compare(a.includes.Folder, b.includes.Folder))
	})
	for _, file := range files {
		name := file.name
		found := opensslreport.RunningConfig{Path: name, Container: container, Programs: users[file], NamedBy: file.by, Settings: []string{}, DefaultSettings: []string{}, IncludedSettings: []opensslreport.IncludedSetting{}}
		sort.Strings(found.Programs)
		// A name that is not full is not read: the folder is not known. (Only
		// Linux's containers are looked into, whose names start with "/".)
		if filepath.IsAbs(name) || container != "" && path.IsAbs(name) {
			if config, err := sysconfig.ReadNamedOpenSSLConfig(root, name, file.includes); err == nil && config != nil {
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
		// The machine's own entry for the usual file says it all if the variable led to nothing new.
		if file.by == opensslsettings.IncludeVariable && slices.ContainsFunc(report.OpenSSLConfigs, func(c opensslreport.Config) bool {
			return filepath.ToSlash(c.Path) == name && slices.Equal(c.Settings, found.Settings) && slices.Equal(c.IncludedSettings, found.IncludedSettings)
		}) {
			continue
		}
		addRunningConfig(report, found)
	}
}

// addRunningConfig adds one file. Programs in different folders for which it comes to the same
// share an entry.
func addRunningConfig(report *hostreport.Report, found opensslreport.RunningConfig) {
	for i := range report.RunningOpenSSLConfigs {
		same, one := found, &report.RunningOpenSSLConfigs[i]
		same.Programs = one.Programs
		if reflect.DeepEqual(same, *one) {
			for _, program := range found.Programs {
				if !slices.Contains(one.Programs, program) {
					one.Programs = append(one.Programs, program)
				}
			}
			sort.Strings(one.Programs)
			return
		}
	}
	report.RunningOpenSSLConfigs = append(report.RunningOpenSSLConfigs, found)
}

// includesFrom is what a program was started with that says where short names lead.
func includesFrom(process processreport.Process) sysconfig.IncludesFrom {
	from := sysconfig.IncludesFrom{Variable: process.Settings[opensslsettings.IncludeVariable]}
	if from.Variable == "" {
		from.Folder = process.Settings[startFolder]
	}
	return from
}

// usualFile gives OpenSSL's own configuration file for a program that has
// OPENSSL_CONF_INCLUDE set, "" if it has not or the file is not known.
func usualFile(report *hostreport.Report, process processreport.Process) string {
	if process.Settings[opensslsettings.IncludeVariable] == "" || !(processreport.Program{Files: process.Files}).Uses("libssl") {
		return ""
	}
	machine := subject.StartedContainer{Root: "/", Is: func(file, library string) bool { return file == library }}
	for _, file := range process.Files {
		if (processreport.Program{Files: []string{file}}).Uses("libcrypto") {
			if folder := configFolder(report, machine, file); folder != "" {
				return path.Join(filepath.ToSlash(folder), configName)
			}
		}
	}
	return ""
}

// relativeReader says whether a configuration includes files by names that are not full, so
// that it matters where a program was started. It reads each once.
type relativeReader struct {
	root  string
	known map[string]bool
}

func (r relativeReader) in(name string) bool {
	if name == "" {
		return false
	}
	is, known := r.known[name]
	if !known {
		config, err := sysconfig.ReadNamedOpenSSLConfig(r.root, name, sysconfig.IncludesFrom{})
		is = err == nil && config != nil && config.RelativeIncludes
		r.known[name] = is
	}
	return is
}
