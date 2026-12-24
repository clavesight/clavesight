package java

// The running Java programs: what each is, the installation it runs on, and
// the options it was started with that change its TLS.

import (
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject"
)

// securityFileProperty names a file of security settings. It and the other properties
// (javareport.NamedGroupsProperty and those after it) are also what their values are
// kept under.
const securityFileProperty = "java.security.properties"

// replacesMark goes before a security file's name when the file takes the place
// of java.security instead of adding to it, as in Java's own "==".
const replacesMark = "="

// optionVariables are the variables Java reads options from. The order they
// apply in is in option.
var optionVariables = []string{"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}

// StartSettings asks for the properties, of Java programs.
func (Installations) StartSettings() []processreport.StartSetting {
	setting := func(property string, value func(processreport.Start) string) processreport.StartSetting {
		return processreport.StartSetting{Name: property, Variables: optionVariables, Arguments: true, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return program.Java }, Value: value}
	}
	// asWritten is a property whose value is kept as it was given.
	asWritten := func(property string) processreport.StartSetting {
		return setting(property, func(start processreport.Start) string { return option(start, property) })
	}
	return []processreport.StartSetting{
		asWritten(javareport.NamedGroupsProperty),
		asWritten(javareport.ClientProtocolsProperty),
		asWritten(javareport.ServerProtocolsProperty),
		setting(securityFileProperty, securityFile),
	}
}

// option gives the value of a property from a Java program's options. They
// apply in this order, a later one winning: JAVA_TOOL_OPTIONS,
// JDK_JAVA_OPTIONS, the command line, _JAVA_OPTIONS. An option without a value
// ("-Djdk.tls.namedGroups") sets an empty one, which is the same as none.
func option(start processreport.Start, property string) string {
	options := splitOptions(start.Variables["JAVA_TOOL_OPTIONS"])
	options = append(options, splitOptions(start.Variables["JDK_JAVA_OPTIONS"])...)
	options = append(options, running.JavaOptions(start.Arguments)...)
	options = append(options, splitOptions(start.Variables["_JAVA_OPTIONS"])...)
	found := ""
	for _, option := range options {
		if name, value, _ := strings.Cut(option, "="); name == "-D"+property {
			found = value
		}
	}
	return found
}

// splitOptions splits the options in an environment variable at their spaces,
// as Java does: single or double quotes keep the text between them together
// and are dropped, wherever in an option they are (-Da="b, c").
func splitOptions(text string) []string {
	options := []string{}
	option, started, quote := strings.Builder{}, false, rune(0)
	for _, r := range text {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, started = r, true
		case quote == 0 && unicode.IsSpace(r):
			if started {
				options = append(options, option.String())
			}
			option.Reset()
			started = false
		default:
			option.WriteRune(r)
			started = true
		}
	}
	if started {
		options = append(options, option.String())
	}
	return options
}

// securityFile gives the full name of the security file, after replacesMark
// if it replaces java.security. Java takes a file's name or its URL.
func securityFile(start processreport.Start) string {
	name, replaces := strings.CutPrefix(option(start, securityFileProperty), "=")
	name = start.FullName(fileOfURL(name))
	if replaces && name != "" {
		return replacesMark + name
	}
	return name
}

// fileOfURL gives the file that a "file:" URL names ("file:/etc/my%20file",
// "file:///C:/my.security"). Any other text is a file's name already.
func fileOfURL(name string) string {
	address, isURL := strings.CutPrefix(name, "file:")
	if !isURL {
		return name
	}
	if plain, err := url.PathUnescape(address); err == nil {
		address = plain
	}
	if path, full := strings.CutPrefix(address, "//"); full && strings.HasPrefix(path, "/") {
		address = path // no server's name between the slashes
	}
	if drive := strings.TrimPrefix(address, "/"); len(drive) > 1 && drive[1] == ':' {
		address = drive // "/C:/my.security"
	}
	return address
}

// MarkStarted lists the running Java programs, and gives each installation the
// settings the programs on it were started with.
func (Installations) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	runs := map[string][]runSettings{}
	for _, process := range started.Processes() {
		run, hasSettings := startedWith(process)
		if process.JavaName == "" && !hasSettings {
			continue
		}
		installation := installationOfProcess(process, report.Java, started.Same)
		if process.JavaName != "" && report.Running != nil {
			report.Running.JavaPrograms = addJavaProgram(report.Running.JavaPrograms, process, installation)
		}
		if hasSettings {
			run.Program = process.Called()
			runs[installation] = append(runs[installation], run)
		}
	}
	roots := addContainers(report, started.Containers, runs)
	for i := range report.Java {
		markRunning(&report.Java[i], runs[report.Java[i].Path], roots, report.FIPSMode.IsYes())
	}
	if len(report.Java) == 0 {
		return nil
	}
	return []string{"Java options"}
}

// runSettings are one running program's.
type runSettings struct {
	Program          string
	Container        string // "Docker container web", "" for one of the machine's own
	NamedGroups      string
	ClientProtocols  string
	ServerProtocols  string
	SecurityFile     string
	SecurityReplaces bool // the file replaces java.security
}

// markRunning records what the programs running on an installation were
// started with, each different set of settings once. The files they name are
// read now, while they are there: a container's under its folder in roots.
func markRunning(installation *javareport.Installation, runs []runSettings, roots map[string]string, fipsOn bool) {
	done := []runSettings{}
	for _, run := range runs {
		if slices.Contains(done, run) {
			continue
		}
		done = append(done, run)
		record := javareport.Run{Program: run.Program, Container: run.Container, NamedGroups: run.NamedGroups,
			ClientProtocols: run.ClientProtocols, ServerProtocols: run.ServerProtocols,
			SecurityFile: run.SecurityFile, SecurityReplaces: run.SecurityReplaces,
			TLSDisabledAlgorithms: []string{}, CertPathDisabledAlgorithms: []string{}}
		if run.SecurityFile != "" && len(installation.SettingsFiles) > 0 {
			if run.Container == "" {
				// The machine's own files, wherever the installation was found.
				readRunFile(func(path string) string { return path }, &record, installation, installation.Path, installation.SettingsFiles[0], fipsOn)
			} else {
				// The container's, where java.security may not be its image's either.
				locate := func(path string) string { return rootfs.Locate(roots[run.Container], path) }
				home := insideContainer(installation.Path)
				readRunFile(locate, &record, installation, home, findSecurityFile(locate, home), fipsOn)
			}
		}
		installation.Running = append(installation.Running, record)
	}
}

// readRunFile reads the security file a program was started with, on top of
// the installation's own settings or in their place. home and securityFile are where
// locate finds the installation and its java.security.
func readRunFile(locate locator, run *javareport.Run, installation *javareport.Installation, home, securityFile string, fipsOn bool) {
	settings, err := readSecurityFile(locate, home, installation.Version, securityFile, fipsOn)
	if err != nil {
		run.SecurityStatus = javareport.SecurityNotRead
		return
	}
	if !settings.isTrue("security.overridePropertiesFile") {
		run.SecurityStatus = javareport.SecurityIgnored
		return
	}
	if run.SecurityReplaces {
		settings.values, settings.files = map[string]string{}, []string{}
	}
	// The crypto policy comes last, where Red Hat's older Java puts it.
	if settings.load(locate, run.SecurityFile, 0) != nil || settings.addCryptoPolicy(locate) != nil {
		run.SecurityStatus = javareport.SecurityNotRead
		return
	}
	run.SecurityStatus = javareport.SecurityRead
	run.TLSDisabledAlgorithms, run.CertPathDisabledAlgorithms = inForce(settings.values, javareport.TLSSetting), inForce(settings.values, javareport.CertPathSetting)
}

// startedWith gives the settings a program was started with, and whether it has any.
func startedWith(process processreport.Process) (runSettings, bool) {
	file, replaces := strings.CutPrefix(process.Settings[securityFileProperty], replacesMark)
	run := runSettings{NamedGroups: process.Settings[javareport.NamedGroupsProperty],
		ClientProtocols: process.Settings[javareport.ClientProtocolsProperty], ServerProtocols: process.Settings[javareport.ServerProtocolsProperty],
		SecurityFile: file, SecurityReplaces: replaces}
	// A bare "==" names no file, so it is no setting.
	return run, run != runSettings{SecurityReplaces: replaces}
}

// addContainers adds the settings of the programs in running containers to runs, by
// installation, and gives the folder each container's files are seen under. A program
// whose Java could be one that was found, and cannot be told to be, is noted.
func addContainers(report *hostreport.Report, inContainers []subject.StartedContainer, runs map[string][]runSettings) map[string]string {
	roots := map[string]string{}
	for _, container := range inContainers {
		roots[container.Name] = container.Root
		for _, process := range container.Result.Processes {
			run, hasSettings := startedWith(process)
			if !hasSettings {
				continue
			}
			run.Program, run.Container = process.Called(), container.Name
			installation, unsure := installationInContainer(process, report.Java, container.Is)
			if installation != "" {
				runs[installation] = append(runs[installation], run)
			} else if unsure {
				report.Notes = append(report.Notes, run.Program+" in "+container.Name+" was started with Java options that change its TLS. They are not in the answers, because Clavesight could not tell which Java it runs on.")
			}
		}
	}
	return roots
}

// installationInContainer gives the installation that a container's program runs: the
// one its program is in, or else one it has loaded Java itself from. unsure is true if
// there is none and one has the place that the program's has in the container.
func installationInContainer(process processreport.Process, installations []javareport.Installation, is func(program, path string) bool) (path string, unsure bool) {
	files := []string{process.Program}
	for _, file := range process.Files {
		if strings.HasSuffix(file, "/libjvm.so") {
			files = append(files, file)
		}
	}
	for _, file := range files {
		for _, j := range installations {
			home := insideContainer(j.Path)
			rest, in := strings.CutPrefix(file, home+"/")
			if home == "" || !in {
				continue
			}
			if is(file, j.Path+"/"+rest) {
				return j.Path, false
			}
			unsure = true
		}
	}
	return "", unsure
}

// insideContainer gives the path that a folder in a container's or an image's files
// has there, "" for one that is in none.
func insideContainer(path string) string {
	top := containerpaths.Top(path)
	if top == "" {
		return ""
	}
	return strings.TrimPrefix(path, top)
}

// installationOfProcess gives the Java installation a process runs: the one its
// program is in, or else one it has loaded a file from. A service wrapper
// (Tomcat's tomcat11.exe) is not part of a Java, and loads its jvm.dll.
func installationOfProcess(process processreport.Process, installations []javareport.Installation, same func(string) string) string {
	if path := installationOf(same(process.Program), installations, same); path != "" {
		return path
	}
	for _, file := range process.Files {
		name := strings.ToLower(filepath.Base(file))
		if name == "jvm.dll" || name == "libjvm.so" {
			return installationOf(same(file), installations, same)
		}
	}
	return ""
}

// installationOf gives the Java installation (its folder) that a program file
// is in, "" if it is in none of them. program has been through same.
func installationOf(program string, installations []javareport.Installation, same func(string) string) string {
	for _, j := range installations {
		if folder := same(j.Path); strings.HasPrefix(program, folder+string(filepath.Separator)) {
			return j.Path
		}
	}
	return ""
}

// addJavaProgram adds a running Java program to the list, or counts one more
// process of it, and the ports it listens on, if it is there already.
func addJavaProgram(programs []javareport.Program, process processreport.Process, installation string) []javareport.Program {
	for i := range programs {
		p := &programs[i]
		if p.Name == process.JavaName && p.Path == process.JavaPath && p.Installation == installation {
			p.Processes++
			p.Ports = mergePorts(p.Ports, process.Ports)
			return programs
		}
	}
	return append(programs, javareport.Program{Name: process.JavaName, NameFrom: process.JavaNameFrom, Path: process.JavaPath,
		Installation: installation, Ports: mergePorts(nil, process.Ports), Processes: 1})
}

// mergePorts adds ports to a sorted list of them, without repeats.
func mergePorts(have, more []int) []int {
	ports := append([]int{}, have...)
	for _, port := range more {
		if !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	return ports
}
