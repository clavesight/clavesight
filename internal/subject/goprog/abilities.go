package goprog

// What a Go program's TLS does, worked out from the facts in the report: the
// version of Go it was built with, its default GODEBUG settings (kept in its
// file, goprog.go) and those its running copies have in their environment.
//
// The environment's settings replace the defaults one at a time:
// "tlsmlkem=1" turns ML-KEM on in a program built with it off, and
// "tlsmlkem=0" does the opposite. The variable is read from the running
// copies (started.go) and MarkRunning records it.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/subject"
)

var (
	_ subject.Answering = Finder{}
	_ subject.Able      = Finder{}
)

// MarkRunning records the GODEBUG settings of a program's running copies, one
// string for each (an empty one is a copy with no setting). A program that
// does not use TLS takes no notice of them.
func MarkRunning(program *goreport.Program, environments []string) {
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

// AnswerEntries works out what each program does.
func (Finder) AnswerEntries(report *hostreport.Report) {
	for i := range report.GoPrograms {
		answer(&report.GoPrograms[i])
	}
}

// Abilities lists what each program does.
func (Finder) Abilities(report *hostreport.Report) []hostreport.Ability {
	list := []hostreport.Ability{}
	for _, g := range report.GoPrograms {
		list = append(list, hostreport.Ability{Part: goreport.PartGoProgram, Item: g.Path, Name: baseName(g.Path), Version: g.Version,
			Capabilities: g.Capabilities, Primitives: g.Primitives, Checks: g.Checks})
	}
	return list
}

// answer works out a program's Capabilities, Primitives and Checks. Without
// TLS, or with a version of Go that cannot be read, only its FIPS module is
// known.
func answer(g *goreport.Program) {
	g.Capabilities, g.Primitives, g.Checks = []string{}, []string{}, []settingreport.Check{}
	if g.FIPSModule != "" {
		g.Capabilities = append(g.Capabilities, "Go FIPS 140-3 module ("+g.FIPSModule+")")
	}
	if g.BoringCrypto {
		g.Capabilities = append(g.Capabilities, "BoringCrypto (FIPS 140-2 module)")
	}
	version, known := catalogue.GoVersion(g.GoVersion)
	if !g.UsesTLS || !known {
		return
	}

	// Where copies run with different settings the weaker answer is given (no
	// post-quantum key exchange; an older behaviour allowed), as the program
	// cannot be called ready if one copy is not.
	when := " when run with GODEBUG set"
	if len(g.RunningGODEBUG) == 0 {
		when = " by default"
	}
	capability, primitive := "", ""
	for i, godebug := range waysRun(g) {
		can, is := catalogue.GoTLS(version, godebug)
		found := checks(version, godebug)
		if i == 0 {
			capability, primitive, g.Checks = can, is, found
			continue
		}
		if catalogue.GoWeaker(is, primitive) {
			capability, primitive = can, is
		}
		for k := range found {
			if g.Checks[k].Status != allowed && found[k].Status == allowed {
				g.Checks[k] = found[k]
			}
		}
	}
	if capability != "" {
		g.Capabilities = append(g.Capabilities, capability+when)
	}
	g.Primitives = append(g.Primitives, primitive)
}

// waysRun gives the settings in force for each way the program is run: its
// defaults alone, if no running copy has settings of its own.
func waysRun(g *goreport.Program) []map[string]string {
	defaults := parseGODEBUG(g.DefaultGODEBUG)
	ways := []map[string]string{}
	if g.RunningWithout || len(g.RunningGODEBUG) == 0 {
		ways = append(ways, defaults)
	}
	for _, text := range g.RunningGODEBUG {
		ways = append(ways, overlay(defaults, text))
	}
	return ways
}

// overlay gives the settings that apply to a program with these defaults when
// it is run with the environment's: the environment's win, and a later
// setting for the same name wins over an earlier one.
func overlay(defaults map[string]string, environment string) map[string]string {
	now := map[string]string{}
	for key, value := range defaults {
		now[key] = value
	}
	for key, value := range parseGODEBUG(environment) {
		now[key] = value
	}
	return now
}

// uncheckedText says in words why the GODEBUG settings of running copies were
// not all seen.
func uncheckedText(why string) string {
	switch why {
	case goreport.UncheckedSystem:
		return "Clavesight does not read it on this system"
	case goreport.UncheckedNoList:
		return "running programs could not be listed"
	case goreport.UncheckedContainer:
		return "copies in containers are not looked at"
	case goreport.UncheckedRights:
		return "the scan was not run as root or administrator"
	case goreport.UncheckedUnread:
		return "some running programs could not be read"
	}
	return strings.ReplaceAll(why, "-", " ") // a word from a later version
}
