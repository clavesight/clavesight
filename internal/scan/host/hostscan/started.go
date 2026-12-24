package hostscan

// What running programs were started with that overrides the files read. The
// checks say which settings they want and what follows from them
// (subject.Started); here they are asked for, and handed over.

import (
	"runtime"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/collectors"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject"
)

// startedSubjects are what reads for the finders and the host subjects (package
// collectors) and looks at how programs were started, in the order they are asked.
func startedSubjects() []subject.Started {
	list := []subject.Started{}
	for _, finder := range subjects.Finders {
		if started, ok := collectors.Asked(finder).(subject.Started); ok {
			list = append(list, started)
		}
	}
	for _, s := range subjects.Hosts {
		if started, ok := collectors.Asked(s).(subject.Started); ok {
			list = append(list, started)
		}
	}
	return list
}

// startSettings are all the settings they want.
func startSettings() []running.StartSetting {
	settings := []running.StartSetting{}
	for _, s := range startedSubjects() {
		settings = append(settings, s.StartSettings()...)
	}
	return settings
}

// markStarted hands the running programs to the checks. result is nil if they
// could not be listed. It comes after recordUse, whose list of the running
// Java programs the Java finder fills.
func markStarted(report *hostreport.Report, result *running.Result) {
	known := map[string]string{} // many programs share paths, so each is looked at once
	same := func(path string) string {
		if _, ok := known[path]; !ok {
			known[path] = samePath(path)
		}
		return known[path]
	}
	inContainers := startedContainers(report)
	missed := []string{}
	for _, s := range startedSubjects() {
		missed = append(missed, s.MarkStarted(report, subject.StartedPrograms{Result: result, System: runtime.GOOS, Same: same, Containers: inContainers})...)
	}
	noteSettingsUnread(report, result, missed)
}

// startedContainers reads the programs of the running containers, for the
// settings that are wanted there too. It finds none without root, or on a
// system other than Linux.
func startedContainers(report *hostreport.Report) []subject.StartedContainer {
	wanted := slices.DeleteFunc(startSettings(), func(s running.StartSetting) bool { return !s.InContainers })
	if runtime.GOOS != "linux" || len(wanted) == 0 {
		return nil
	}
	found := []subject.StartedContainer{}
	files := &containers.Matcher{}
	for _, container := range containers.FindRunning() {
		result, err := running.ReadContainer(container.Pid, wanted)
		if err != nil {
			report.Problems = append(report.Problems, "what the programs of "+container.Name+" were started with was not read: "+err.Error())
			found = append(found, subject.StartedContainer{Name: container.Name, Root: container.Root, Layer: container.Layer, Unread: true,
				Is: func(string, string) bool { return false }})
			continue
		}
		found = append(found, subject.StartedContainer{Name: container.Name, Root: container.Root, Layer: container.Layer, Result: result,
			Is: func(program, path string) bool { return files.Same(container.Root, program, path) }})
	}
	return found
}

// noteSettingsUnread says, once, that some programs' settings may have been
// missed. what names them, for the software this machine has.
func noteSettingsUnread(report *hostreport.Report, result *running.Result, what []string) {
	if result == nil || len(what) == 0 {
		return
	}
	why := ""
	switch {
	case !report.Machine.Administrator.IsYes():
		why = "the scan was not run as root or administrator"
	case result.Hidden > 0 || slices.ContainsFunc(result.Processes, func(p running.Process) bool { return p.EnvironmentUnread }):
		why = "some running programs could not be read"
	default:
		return
	}
	report.Notes = append(report.Notes, "Settings that running programs were started with ("+strings.Join(what, ", ")+") may have been missed, because "+why+".")
}
