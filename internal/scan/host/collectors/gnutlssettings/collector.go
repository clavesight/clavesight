// Package gnutlssettings reads GnuTLS's settings files into the report, for the subject
// of the same name: the system's own, and those that running programs were started with
// in its place (GNUTLS_SYSTEM_PRIORITY_FILE). Those of images and containers are in
// containers.go.
//
// Red Hat's and Fedora's GnuTLS has the crypto policy's file for its own, which package
// cryptopolicy reads.
package gnutlssettings

import (
	"cmp"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/gnutlssettings"
)

// Collector reads the files. It holds nothing.
type Collector struct{}

var (
	_ subject.Collecting = Collector{}
	_ subject.Started    = Collector{}
)

// systemFiles are where the system's own file is: on Linux, and from FreeBSD's packages.
var systemFiles = []string{"/etc/gnutls/config", "/usr/local/etc/gnutls/config"}

// Collect reads the system's own file. Most systems have none.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	for _, file := range systemFiles {
		if _, err := rootfs.Stat(root, file); err == nil {
			config := read(root, file)
			report.GnuTLSConfig = &config
			return
		}
	}
}

// StartSettings asks for the variable, of programs that have GnuTLS loaded.
func (Collector) StartSettings() []processreport.StartSetting {
	return []processreport.StartSetting{
		{Name: gnutlssettings.ConfigVariable, Variables: []string{gnutlssettings.ConfigVariable}, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return program.Uses("libgnutls") },
			Value: func(start processreport.Start) string {
				return start.FullName(start.Variables[gnutlssettings.ConfigVariable])
			}},
	}
}

// MarkStarted reads each file that the running programs' variable names, on this
// machine and in its running containers.
func (Collector) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	if started.System != "windows" {
		collectImages(report, "/")
		for _, container := range started.Containers {
			addRunning(report, container)
		}
	}
	addNamed(report, "", "/", started.Processes())
	for _, container := range started.Containers {
		addNamed(report, container.Name, container.Root, container.Result.Processes)
	}
	for _, library := range report.Libraries {
		if library.Name == "GnuTLS" {
			return []string{"`" + gnutlssettings.ConfigVariable + "`"}
		}
	}
	return nil
}

// addNamed adds the files that these programs name to the report, each once.
// container is the running container they are in, "" for none, and root the folder
// its files are seen under.
func addNamed(report *hostreport.Report, container, root string, processes []processreport.Process) {
	users := map[string][]string{}
	for _, process := range processes {
		if file := process.Settings[gnutlssettings.ConfigVariable]; file != "" && !slices.Contains(users[file], process.Called()) {
			users[file] = append(users[file], process.Called())
		}
	}
	found := []gnutlsreport.Config{}
	for file, programs := range users {
		config := gnutlsreport.Config{Path: file, Settings: []string{}, SystemDefault: systemDefault(root)}
		// A name that is not full is not read: the folder is not known.
		if filepath.IsAbs(file) || container != "" && path.IsAbs(file) {
			config = read(root, file)
		}
		slices.Sort(programs)
		config.Container, config.Programs = container, programs
		found = append(found, config)
	}
	slices.SortFunc(found, func(a, b gnutlsreport.Config) int { return cmp.Compare(a.Path, b.Path) })
	report.RunningGnuTLSConfigs = append(report.RunningGnuTLSConfigs, found...)
}

// systemDefault says whether the GnuTLS there is one that uses the crypto policy's list,
// told by the policy's file for it.
func systemDefault(root string) bool {
	_, err := rootfs.Stat(root, policyfiles.GnuTLSFile)
	return err == nil
}

// read reads one file.
func read(root, file string) gnutlsreport.Config {
	config := gnutlsreport.Config{Path: file, Programs: []string{}, Settings: []string{}, SystemDefault: systemDefault(root)}
	if data, err := regularfile.Read(rootfs.Locate(root, file)); err == nil {
		config.Read, config.Settings = true, settingsIn(string(data))
	}
	return config
}

// kept are the settings that decide the TLS versions, groups and cipher suites, by section.
var kept = map[string][]string{
	"global": {"override-mode"},
	"overrides": {"default-priority-string", "disabled-version", "enabled-version", "tls-disabled-group", "tls-enabled-group",
		"tls-disabled-kx", "tls-disabled-cipher", "tls-disabled-mac", "tls-enabled-kx", "tls-enabled-cipher", "tls-enabled-mac"},
}

// settingsIn gives those settings of a file:
//
//	[overrides]
//	default-priority-string = NORMAL:+GROUP-X25519-MLKEM768
//	[priorities]
//	SYSTEM = NORMAL
//
// Capitals do not matter in the names. What comes before the first section belongs to
// the priorities, as in the older form of the file (tried with GnuTLS 3.8.14).
func settingsIn(text string) []string {
	found, section := []string{}, "priorities"
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if name, is := strings.CutPrefix(line, "["); is {
			section = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, "]")))
			continue
		}
		name, value, is := strings.Cut(line, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		switch lower := strings.ToLower(name); {
		case !is || name == "":
		case section == "priorities":
			found = append(found, "@"+name+" = "+value)
		case slices.Contains(kept[section], lower):
			found = append(found, lower+" = "+value)
		}
	}
	return found
}
