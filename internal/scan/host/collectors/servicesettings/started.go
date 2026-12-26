package servicesettings

// The settings of running services, which can be elsewhere than in the usual places: in
// files that a service was told of or found where it was started, or on its command line.
// Package serviceconf knows how each is told (named.go, given.go and traefikstart.go).
//
// The services in running containers are read here as well, from their usual places in the
// container too (containerSettings).

import (
	"path"
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// StartSettings asks for the settings files and settings that services were given.
func (Collector) StartSettings() []processreport.StartSetting { return serviceconf.NamedSettings() }

// MarkStarted adds the TLS options that each running Traefik was told of when it
// was started, those in the settings files that other services were told of, and all those
// of the services that run in containers.
func (Collector) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	if started.System == "windows" {
		return nil // no service's settings files are read there
	}
	named := serviceconf.NamedIn(started.Processes())
	settings, _ := startedTraefiks("/", named)
	addSettings(report, settings)
	// What a running service was told to read is what it does, so it takes the place of
	// the same setting read from the usual places: there one file of several can have
	// been read alone (HAProxy's). Of a file that its command line overrides, nothing else is
	// left.
	settings, _, overridden := namedSettings("/", named)
	report.ServiceSettings = slices.DeleteFunc(report.ServiceSettings, func(usual servicereport.Setting) bool {
		return overridden[usual.File] || slices.ContainsFunc(settings, func(s servicereport.Setting) bool { return servicesettings.Key(s) == servicesettings.Key(usual) })
	})
	addSettings(report, settings)
	for _, container := range started.Containers {
		addSettings(report, containerSettings(container))
	}
	missed := []string{}
	if installed("/", serviceconf.Traefik.Programs) {
		missed = append(missed, "Traefik's options")
	}
	for _, one := range nameable {
		if installed("/", one.layout.Programs) {
			missed = append(missed, one.layout.Name+"'s settings")
		}
	}
	return missed
}

// namedSettings gives the settings of running services that were told of files, or given
// settings, when they were started. told are their programs, and overridden the files of those
// that were given settings, which win over the files. root is where the files are seen.
func namedSettings(root string, named serviceconf.Named) (found []servicereport.Setting, told, overridden map[string]bool) {
	told, overridden = map[string]bool{}, map[string]bool{}
	for _, one := range nameable {
		for _, layout := range named.Layouts(root, one.layout) {
			for _, program := range one.layout.Programs {
				told[program] = true
			}
			if layout.Overrides() {
				markFiles(root, layout, overridden)
			}
			for _, setting := range one.read(root, layout) {
				// Two copies can be given different values, which have no line to tell
				// them apart.
				setting.File = apart(found, setting)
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
	return withLists(found), told, overridden
}

// markFiles notes the files that a service reads, and so what its command line can override.
func markFiles(root string, layout serviceconf.Layout, files map[string]bool) {
	for _, config := range layout.Open(root) {
		folder := path.Dir(config.Main)
		config.Read(func(file string, lines []serviceconf.Line) {
			files[file] = file != serviceconf.CommandLine
			for _, line := range lines {
				if line.Word == "data_directory" && len(line.Values) > 0 {
					folder = line.Values[0]
				}
			}
		})
		if layout.Name == servicereport.PostgreSQL {
			files[folder+"/postgresql.auto.conf"] = true
		}
	}
}

// apart gives the place of a setting: "the command line", or "the command line of another
// copy" if one copy of the service has been given another value there.
func apart(found []servicereport.Setting, setting servicereport.Setting) string {
	if setting.File != serviceconf.CommandLine || setting.Default {
		return setting.File
	}
	for _, have := range found {
		if have.File == setting.File && have.Service == setting.Service && have.Name == setting.Name && have.Value != setting.Value {
			return serviceconf.CommandLine + " of another copy"
		}
	}
	return setting.File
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
// image often has more in it than its containers use.
//
// Tried 2026-12-24 with the official images of nginx, Apache, HAProxy, Caddy, Valkey
// and PostgreSQL 17 and 19 on Docker 29. A service that was told of its files when it was
// started reads those and not the usual ones, which an image often still has.
func containerSettings(container subject.StartedContainer) []servicereport.Setting {
	runs := map[string]bool{} // the names of the programs
	for _, process := range container.Result.Processes {
		runs[path.Base(process.Program)] = true
	}
	named := serviceconf.NamedIn(container.Result.Processes)
	found, told, _ := namedSettings(container.Root, named)
	traefiks, alone := startedTraefiks(container.Root, named)
	found = append(found, traefiks...)
	told[serviceconf.Traefik.Programs[0]] = alone
	for i := range found {
		found[i].Container = container.Name
	}
	for _, setting := range read(container.Root) {
		// A layout may give a program with its folder ("postfix/master").
		running := slices.ContainsFunc(setting.Programs, func(program string) bool { return runs[path.Base(program)] })
		was := slices.ContainsFunc(setting.Programs, func(program string) bool { return told[program] })
		if running && !was {
			setting.Container = container.Name
			found = append(found, setting)
		}
	}
	return found
}

// startedTraefiks gives the TLS options that the running copies of Traefik use. alone is true
// if none of them uses the files in the usual places. root is where their files are seen.
func startedTraefiks(root string, named serviceconf.Named) (settings []servicereport.Setting, alone bool) {
	starts := named.Traefiks()
	alone = len(starts) > 0
	for _, start := range starts {
		read := start.Read(root)
		settings = append(settings, traefikSettings(read.Options())...)
		alone = alone && read.Alone
	}
	return settings, alone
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
