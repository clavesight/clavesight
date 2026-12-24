package servicesettings

// Traefik started without a settings file: its command line names the file or
// folder that holds its TLS options. This is usual in a container, so Traefik is
// looked for in the running ones too. The settings of other services in
// containers are not read.
//
// Tried with 3.7.23: a name can follow "=" or be the next argument, after one
// dash or two and in any capitals; a later one takes the place of an earlier one;
// a folder is used and not a file if both are named; and a settings file of
// Traefik's own, or one named with --configFile, has the whole command line
// ignored.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.Started = Subject{}

// The options, which are also what their values are kept under.
const (
	traefikFolderOption = "providers.file.directory"
	traefikFileOption   = "providers.file.filename"
)

// StartSettings asks for the two options, of Traefik.
func (Subject) StartSettings() []processreport.StartSetting {
	setting := func(name string) processreport.StartSetting {
		return processreport.StartSetting{Name: name, Arguments: true, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return program.Name == "traefik" },
			Value: func(start processreport.Start) string {
				if traefikArgument(start.Arguments, "configFile") != "" {
					return "" // the command line is ignored
				}
				return start.FullName(traefikArgument(start.Arguments, name))
			}}
	}
	return []processreport.StartSetting{setting(traefikFolderOption), setting(traefikFileOption)}
}

// traefikArgument gives the value of an option on Traefik's command line, "" if
// it is not there.
func traefikArgument(arguments []string, option string) string {
	found := ""
	for i, argument := range arguments {
		name, dashed := strings.CutPrefix(argument, "-")
		name, value, joined := strings.Cut(strings.TrimPrefix(name, "-"), "=")
		if !dashed || !strings.EqualFold(name, option) {
			continue
		}
		if !joined && i+1 < len(arguments) {
			value = arguments[i+1]
		}
		found = value
	}
	return found
}

// MarkStarted adds the TLS options of each running Traefik that names their file
// on its command line, and all those of a Traefik in a container.
func (Subject) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	if started.System == "windows" {
		return nil // no service's settings files are read there
	}
	for _, process := range started.Processes() {
		addSettings(report, namedOptions("/", process))
	}
	for _, container := range started.Containers {
		for _, process := range container.Result.Processes {
			if path.Base(process.Program) != "traefik" {
				continue
			}
			settings := append(traefikSettings(serviceconf.TraefikOptions(container.Root)), namedOptions(container.Root, process)...)
			for i := range settings {
				settings[i].Container = container.Name
			}
			addSettings(report, settings)
		}
	}
	if !installed("/", serviceconf.Traefik.Programs) {
		return nil
	}
	return []string{"Traefik's `--providers.file` options"}
}

// namedOptions gives the TLS options in what a Traefik's command line names.
// root is where the process's files are seen. A name that is not full is not
// read: the folder it starts from is not known.
func namedOptions(root string, process processreport.Process) []servicereport.Setting {
	name := process.Settings[traefikFolderOption]
	if name == "" {
		name = process.Settings[traefikFileOption]
	}
	if !path.IsAbs(name) {
		return nil
	}
	return traefikSettings(serviceconf.TraefikOptionsAt(root, name), false)
}

// addSettings adds those that are not in the report yet: two processes can use
// the same files.
func addSettings(report *hostreport.Report, settings []servicereport.Setting) {
	for _, s := range settings {
		if !slices.ContainsFunc(report.ServiceSettings, func(have servicereport.Setting) bool { return settingKey(have) == settingKey(s) }) {
			report.ServiceSettings = append(report.ServiceSettings, s)
		}
	}
}
