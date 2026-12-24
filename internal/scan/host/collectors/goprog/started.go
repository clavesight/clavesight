package goprog

// The GODEBUG and GOLANG_FIPS settings of running Go programs. The second is only for
// programs that Red Hat's Go built to use OpenSSL (see openSSLInFIPS in package
// subject/goprog).
//
// Both are read in running containers too. There a program has another path from the
// one it was found at, so StartedContainer.Is says which file it is.
//
// GODEBUG matters because a Go program's TLS depends on it: a program built with
// "tlsmlkem=0" offers no ML-KEM, unless it is run with GODEBUG=tlsmlkem=1, and the
// defaults built into the program (goprog.go) are not what it does when it runs with
// the variable set.

import (
	"debug/buildinfo"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject"
)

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
func (Collector) StartSettings() []processreport.StartSetting {
	return []processreport.StartSetting{
		{Name: godebugVariable, Variables: []string{godebugVariable}, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return isGoFile(program.File) },
			Value:  func(start processreport.Start) string { return cleanGODEBUG(start.Variables[godebugVariable]) }},
		{Name: fipsVariable, Variables: []string{fipsVariable}, InContainers: true,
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

// runningCopies is what is known of the copies of one program that are running.
type runningCopies struct {
	godebug    []string // GODEBUG of each, "" for one without
	fips       []string // what GOLANG_FIPS does to each, for Red Hat's Go
	containers []goreport.ContainerCopy
	unread     bool // the environment of one could not be read
	unmatched  bool // a container runs a program of this name, and it is not known to be this one
}

// add counts one more copy.
func (c *runningCopies) add(process processreport.Process) {
	c.godebug = append(c.godebug, process.Settings[godebugVariable])
	if effect := process.Settings[fipsVariable]; effect != "" {
		c.fips = append(c.fips, effect)
	}
	c.unread = c.unread || process.EnvironmentUnread
}

// MarkStarted gives each Go program the settings its running copies have, in
// containers too, so that it is judged by what it does when run; a copy with no
// setting counts too, as it behaves as the file says. It also notes on each
// program why a copy's setting may have been missed, so it names nothing for the
// scan's general note.
func (Collector) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	byProgram := map[string][]processreport.Process{}
	for _, process := range started.Processes() {
		path := started.Same(process.Program)
		byProgram[path] = append(byProgram[path], process)
	}
	copies := inContainers(report.GoPrograms, started.Containers)
	for i := range report.GoPrograms {
		g := &report.GoPrograms[i]
		if !g.UsesTLS {
			continue
		}
		for _, path := range names(g) {
			for _, process := range byProgram[started.Same(path)] {
				copies[i].add(process)
			}
		}
		markRunning(g, copies[i].godebug)
		g.ContainerCopies = copies[i].containers
		if g.OpenSSL {
			slices.Sort(copies[i].fips)
			g.RunningFIPS = slices.Compact(copies[i].fips)
		}
		g.RunningUnchecked = unchecked(report, g, started, copies[i])
	}
	return nil
}

// markRunning records the GODEBUG settings of a program's running copies, one
// string for each (an empty one is a copy with no setting). A program that
// does not use TLS takes no notice of them.
func markRunning(program *goreport.Program, environments []string) {
	if !program.UsesTLS {
		return
	}
	for _, text := range environments {
		switch {
		case text == "":
			program.RunningWithout = true
		case !slices.Contains(program.RunningGODEBUG, text):
			program.RunningGODEBUG = append(program.RunningGODEBUG, text)
		}
	}
	slices.Sort(program.RunningGODEBUG)
}

// names are all the paths of a program's file.
func names(g *goreport.Program) []string { return append([]string{g.Path}, g.OtherPaths...) }

// inContainers finds the copies of each program that run in containers. Several
// containers made from one image share a file, each with settings of its own.
func inContainers(programs []goreport.Program, containers []subject.StartedContainer) []runningCopies {
	copies := make([]runningCopies, len(programs))
	for _, container := range containers {
		for _, process := range container.Result.Processes {
			found := false
			for i := range programs {
				g := &programs[i]
				if !slices.ContainsFunc(names(g), func(path string) bool { return container.Is(process.Program, path) }) {
					continue
				}
				found = true
				copies[i].add(process)
				if process.EnvironmentUnread {
					continue
				}
				one := goreport.ContainerCopy{Container: container.Name, GODEBUG: process.Settings[godebugVariable]}
				if g.OpenSSL {
					one.GolangFIPS = process.Settings[fipsVariable]
				}
				if !slices.Contains(copies[i].containers, one) {
					copies[i].containers = append(copies[i].containers, one)
				}
			}
			if !found {
				markUnmatched(programs, copies, process.Program)
			}
		}
	}
	return copies
}

// markUnmatched notes the programs that a container's program could be, as they
// have the same name in a container's files, when it was not found to be any of
// them: storage that Matcher does not know, or a file replaced since it started.
func markUnmatched(programs []goreport.Program, copies []runningCopies, program string) {
	for i := range programs {
		if slices.ContainsFunc(names(&programs[i]), func(path string) bool { return containers.IsAt(program, path) }) {
			copies[i].unmatched = true
		}
	}
}

// unchecked says why the GODEBUG setting of a running copy of a program may
// have been missed, "" if every copy was looked at.
//
// Without root another user's process cannot even be told apart, so every
// program is noted then, not only those seen running.
func unchecked(report *hostreport.Report, g *goreport.Program, started subject.StartedPrograms, copies runningCopies) string {
	refused := func(name string) bool { return strings.EqualFold(name, filepath.Base(g.Path)) }
	switch {
	case started.System != "linux" && started.System != "windows" && started.System != "freebsd":
		return goreport.UncheckedSystem
	case started.Result == nil:
		return goreport.UncheckedNoList
	case !report.Machine.Administrator.IsYes():
		return goreport.UncheckedRights
	case copies.unmatched || containerpaths.Top(g.Path) != "" && (started.System != "linux" ||
		slices.ContainsFunc(started.Containers, func(c subject.StartedContainer) bool { return c.Unread || c.Result.Hidden > 0 })):
		return goreport.UncheckedContainer
	case copies.unread || started.Result.Hidden > 0 || slices.ContainsFunc(started.Result.Refused, refused):
		return goreport.UncheckedUnread
	}
	return ""
}
