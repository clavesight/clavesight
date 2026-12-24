package goprog

// The GODEBUG and GOLANG_FIPS settings of running Go programs. The second is only
// for programs that Red Hat's Go built to use OpenSSL (see openSSLInFIPS).
//
// GODEBUG first. A Go program's TLS depends on
// it: a program built with "tlsmlkem=0" offers no ML-KEM, unless it is run with
// GODEBUG=tlsmlkem=1, and the defaults built into the program (goprog.go) are
// not what it does when it runs with the variable set.

import (
	"debug/buildinfo"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.Started = Finder{}

// godebugVariable is the environment variable, and what its value is kept
// under.
const godebugVariable = "GODEBUG"

// fipsVariable is the other one. What is kept is not its value but what that does,
// one of the words of goreport.
const fipsVariable = "GOLANG_FIPS"

// maxGODEBUG is the most of a GODEBUG setting that is kept. Real settings are
// a few dozen bytes.
const maxGODEBUG = 512

// godebugSetting is one setting as Go writes them: a name and a value of
// letters, digits and a few signs.
var godebugSetting = regexp.MustCompile(`^[A-Za-z0-9_]+=[A-Za-z0-9_.+-]*$`)

// StartSettings asks for both, of programs built with Go.
func (Finder) StartSettings() []processreport.StartSetting {
	return []processreport.StartSetting{
		{Name: godebugVariable, Variables: []string{godebugVariable},
			UsedBy: func(program processreport.Program) bool { return isGoFile(program.File) },
			Value:  func(start processreport.Start) string { return cleanGODEBUG(start.Variables[godebugVariable]) }},
		{Name: fipsVariable, Variables: []string{fipsVariable},
			UsedBy: func(program processreport.Program) bool { return isRedHatGoFile(program.File) },
			Value: func(start processreport.Start) string {
				value, set := start.Variables[fipsVariable]
				return fipsEffect(value, set)
			}},
	}
}

// fipsEffect says what GOLANG_FIPS does, as tried with Red Hat's Go 1.24.6, 1.25.9
// and 1.26.10, on a machine in FIPS mode and not: "1" switches the mode on, and any
// other value, "true" and an empty one included, switches it off.
func fipsEffect(value string, set bool) string {
	switch {
	case !set:
		return goreport.FIPSMachine
	case value == "1":
		return goreport.FIPSOn
	}
	return goreport.FIPSOff
}

// isRedHatGoFile says whether a program file was built with Red Hat's Go.
func isRedHatGoFile(path string) bool {
	build, err := buildinfo.ReadFile(path)
	return err == nil && strings.Contains(build.GoVersion, redHat)
}

// isGoFile says whether a program file was built with Go, as Go's build
// information says, which is read without running it.
func isGoFile(path string) bool {
	_, err := buildinfo.ReadFile(path)
	return err == nil
}

// cleanGODEBUG keeps the well-formed settings of a GODEBUG value, in order
// and no more than maxGODEBUG bytes of them: anything else (which Go would
// ignore) is dropped, so that nothing but settings reaches a report.
func cleanGODEBUG(value string) string {
	var kept []string
	size := 0
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if !godebugSetting.MatchString(item) {
			continue
		}
		if size += len(item) + 1; size > maxGODEBUG {
			break
		}
		kept = append(kept, item)
	}
	return strings.Join(kept, ",")
}

// MarkStarted gives each Go program the GODEBUG settings its running copies
// have, so that it is judged by what it does when run; a copy with no setting
// counts too, as it behaves as the file says. It also notes on each program
// why a copy's setting may have been missed, so it names nothing for the
// scan's general note.
func (Finder) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	byProgram := map[string][]string{}
	fips := map[string][]string{}
	unread := map[string]bool{}
	for _, process := range started.Processes() {
		path := started.Same(process.Program)
		byProgram[path] = append(byProgram[path], process.Settings[godebugVariable])
		if effect := process.Settings[fipsVariable]; effect != "" {
			fips[path] = append(fips[path], effect)
		}
		unread[path] = unread[path] || process.EnvironmentUnread
	}
	for i := range report.GoPrograms {
		g := &report.GoPrograms[i]
		if !g.UsesTLS {
			continue
		}
		missed := false
		environments, effects := []string{}, []string{}
		for _, path := range append([]string{g.Path}, g.OtherPaths...) {
			path = started.Same(path)
			environments = append(environments, byProgram[path]...)
			effects = append(effects, fips[path]...)
			missed = missed || unread[path]
		}
		MarkRunning(g, environments)
		if g.OpenSSL {
			slices.Sort(effects)
			g.RunningFIPS = slices.Compact(effects)
		}
		g.RunningUnchecked = unchecked(report, g, started, missed)
	}
	return nil
}

// unchecked says why the GODEBUG setting of a running copy of a program may
// have been missed, "" if every copy was looked at. missed is true if a
// copy's environment could not be read.
//
// Without root another user's process cannot even be told apart, so every
// program is noted then, not only those seen running.
func unchecked(report *hostreport.Report, g *goreport.Program, started subject.StartedPrograms, missed bool) string {
	refused := func(name string) bool { return strings.EqualFold(name, filepath.Base(g.Path)) }
	switch {
	case started.System != "linux" && started.System != "windows" && started.System != "freebsd":
		return goreport.UncheckedSystem
	case started.Result == nil:
		return goreport.UncheckedNoList
	case containers.Top(g.Path) != "":
		return goreport.UncheckedContainer
	case !report.Machine.Administrator.IsYes():
		return goreport.UncheckedRights
	case missed || started.Result.Hidden > 0 || slices.ContainsFunc(started.Result.Refused, refused):
		return goreport.UncheckedUnread
	}
	return ""
}
