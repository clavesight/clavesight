package servicesettings

// Where a running Traefik was told to find its settings: a settings file named
// with --configFile, or, with no settings file at all, the file or folder that
// holds its TLS options, named by an option or a variable. This is usual in a
// container, so Traefik is looked for in the running ones too.
//
// The settings of other services in running containers are read here as well, from
// their usual places in the container (containerSettings), and those of a few services
// from the files their command line names (namedSettings).
//
// Tried with 3.7.23. It uses the first of these that there is, and that one alone:
//
//  1. the file that --configFile names (there is no variable for it);
//  2. a settings file in its usual places;
//  3. its options, if it was given any at all;
//  4. its variables, in capitals only.
//
// An option's value can follow "=" or be the next argument, after one dash or two
// and in any capitals; a later one takes the place of an earlier one. A folder is
// used and not a file if both are named.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// The options, which are also what their values are kept under.
const (
	traefikConfigOption = "configFile"
	traefikFolderOption = "providers.file.directory"
	traefikFileOption   = "providers.file.filename"
)

// StartSettings asks for the options, of Traefik, for the variables that stand for two of
// them, and for the names of other services' settings files.
func (Collector) StartSettings() []processreport.StartSetting {
	setting := func(option string, variables ...string) processreport.StartSetting {
		return processreport.StartSetting{Name: option, Variables: variables, Arguments: true, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return program.Name == "traefik" },
			Value: func(start processreport.Start) string {
				value := traefikArgument(start.Arguments, option)
				if !slices.ContainsFunc(start.Arguments, isOption) {
					for _, variable := range variables {
						value = start.Variables[variable]
					}
				}
				return start.FullName(value)
			}}
	}
	return append([]processreport.StartSetting{
		setting(traefikConfigOption),
		setting(traefikFolderOption, "TRAEFIK_PROVIDERS_FILE_DIRECTORY"),
		setting(traefikFileOption, "TRAEFIK_PROVIDERS_FILE_FILENAME"),
	}, serviceconf.NamedSettings()...)
}

// isOption says whether an argument is an option, and not a command or a value.
func isOption(argument string) bool { return strings.HasPrefix(argument, "-") }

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

// MarkStarted adds the TLS options that each running Traefik was told of when it
// was started, those in the settings files that other services were told of, and all those
// of the services that run in containers.
func (Collector) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	if started.System == "windows" {
		return nil // no service's settings files are read there
	}
	for _, process := range started.Processes() {
		settings, _ := startedTraefik("/", process)
		addSettings(report, settings)
	}
	// What a running service was told to read is what it does, so it takes the place of
	// the same setting read from the usual places: there one file of several can have
	// been read alone (HAProxy's).
	settings, _ := namedSettings("/", serviceconf.NamedIn(started.Processes()))
	report.ServiceSettings = slices.DeleteFunc(report.ServiceSettings, func(usual servicereport.Setting) bool {
		return slices.ContainsFunc(settings, func(s servicereport.Setting) bool { return servicesettings.Key(s) == servicesettings.Key(usual) })
	})
	addSettings(report, settings)
	for _, container := range started.Containers {
		addSettings(report, containerSettings(container))
		for _, process := range container.Result.Processes {
			if path.Base(process.Program) != "traefik" {
				continue
			}
			settings, all := startedTraefik(container.Root, process)
			if !all {
				settings = append(traefikSettings(serviceconf.TraefikOptions(container.Root)), settings...)
			}
			for i := range settings {
				settings[i].Container = container.Name
			}
			addSettings(report, settings)
		}
	}
	missed := []string{}
	if installed("/", serviceconf.Traefik.Programs) {
		missed = append(missed, "Traefik's options")
	}
	for _, one := range nameable {
		if installed("/", one.layout.Programs) {
			missed = append(missed, one.layout.Name+"'s settings file")
		}
	}
	return missed
}

// namedSettings gives the settings in the files that running services were told of when they
// were started, and says which services those are. root is where their files are seen.
func namedSettings(root string, named serviceconf.Named) (found []servicereport.Setting, services map[string]bool) {
	services = map[string]bool{}
	for _, one := range nameable {
		for _, layout := range named.Layouts(root, one.layout) {
			services[one.layout.Name] = true
			for _, setting := range one.read(root, layout) {
				same := slices.IndexFunc(found, func(have servicereport.Setting) bool {
					return servicesettings.Key(have) == servicesettings.Key(setting)
				})
				if same < 0 {
					found = append(found, setting)
				} else {
					found[same] = inBoth(found[same], setting)
				}
			}
		}
	}
	return withLists(found), services
}

// inBoth is one setting that two running copies of a service read, each with other files
// beside it. It has an effect if it has one in either.
func inBoth(a, b servicereport.Setting) servicereport.Setting {
	switch {
	case a.Unused != "":
		return b
	case b.Unused != "":
		return a
	}
	a.LocalOnly = a.LocalOnly && b.LocalOnly
	if len(a.Ports) == 0 || len(b.Ports) == 0 {
		a.Ports = nil // not known for one of them
		return a
	}
	a.Ports = append(slices.Clone(a.Ports), b.Ports...)
	slices.Sort(a.Ports)
	a.Ports = slices.Compact(a.Ports)
	return a
}

// containerSettings gives the TLS settings of the services that run in a container,
// read as the container sees its files, so with those mounted there. A service that
// is installed there and does not run is left out, unlike one of the machine's own: an
// image often has more in it than its containers use. Traefik's are not among them,
// as they depend on how it was started.
//
// Tried 2026-12-24 with the official images of nginx, Apache, HAProxy, Caddy, Valkey
// and PostgreSQL 17 and 19 on Docker 29. A service that was told of its files when it was
// started reads those and not the usual ones, which an image often still has.
func containerSettings(container subject.StartedContainer) []servicereport.Setting {
	runs := map[string]bool{} // the names of the programs
	for _, process := range container.Result.Processes {
		runs[path.Base(process.Program)] = true
	}
	found, told := namedSettings(container.Root, serviceconf.NamedIn(container.Result.Processes))
	for i := range found {
		found[i].Container = container.Name
	}
	for _, setting := range read(container.Root) {
		// A layout may give a program with its folder ("postfix/master").
		running := slices.ContainsFunc(setting.Programs, func(program string) bool { return runs[path.Base(program)] })
		if running && setting.Service != servicereport.Traefik && !told[setting.Service] {
			setting.Container = container.Name
			found = append(found, setting)
		}
	}
	return found
}

// startedTraefik gives the TLS options in the files a Traefik was started with.
// all is true if they are all it uses, whatever is in its usual places. root is
// where the process's files are seen. A name that is not full is not read: the
// folder it starts from is not known.
func startedTraefik(root string, process processreport.Process) (settings []servicereport.Setting, all bool) {
	if file := process.Settings[traefikConfigOption]; file != "" {
		if !path.IsAbs(file) {
			return nil, false // nor is it known whether the file is there
		}
		if options, local, found := serviceconf.TraefikOptionsFrom(root, file); found {
			return traefikSettings(options, local), true
		}
	}
	name := process.Settings[traefikFolderOption]
	if name == "" {
		name = process.Settings[traefikFileOption]
	}
	if !path.IsAbs(name) {
		return nil, false
	}
	return traefikSettings(serviceconf.TraefikOptionsAt(root, name), false), false
}

// addSettings adds those that are not in the report yet: two processes can use
// the same files.
func addSettings(report *hostreport.Report, settings []servicereport.Setting) {
	for _, s := range settings {
		if !slices.ContainsFunc(report.ServiceSettings, func(have servicereport.Setting) bool { return servicesettings.Key(have) == servicesettings.Key(s) }) {
			report.ServiceSettings = append(report.ServiceSettings, s)
		}
	}
}
