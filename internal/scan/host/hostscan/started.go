package hostscan

// What running programs were started with that overrides the files read. The
// checks say which settings they want and what follows from them
// (subject.Started); here they are asked for, and handed over.

import (
	"runtime"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject"
)

// startedSubjects are the finders and host subjects that look at how programs
// were started, in the order they are asked.
func startedSubjects() []subject.Started {
	list := []subject.Started{}
	for _, finder := range subjects.Finders {
		if started, ok := finder.(subject.Started); ok {
			list = append(list, started)
		}
	}
	for _, s := range subjects.Hosts {
		if started, ok := s.(subject.Started); ok {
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
	missed := []string{}
	for _, s := range startedSubjects() {
		missed = append(missed, s.MarkStarted(report, subject.StartedPrograms{Result: result, System: runtime.GOOS, Same: same})...)
	}
	noteSettingsUnread(report, result, missed)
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
