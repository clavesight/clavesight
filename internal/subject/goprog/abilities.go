package goprog

// What a Go program's TLS does, worked out from the facts in the report: the
// version of Go it was built with, its default GODEBUG settings (kept in its
// file) and those its running copies have in their environment.
//
// The environment's settings replace the defaults one at a time:
// "tlsmlkem=1" turns ML-KEM on in a program built with it off, and
// "tlsmlkem=0" does the opposite.

import (
	"fmt"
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

// AnswerEntries works out what each program does.
func (Finder) AnswerEntries(report *hostreport.Report) {
	for i := range report.GoPrograms {
		answer(&report.GoPrograms[i], report.FIPSMode.IsYes())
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
// known. fipsMode is the machine's.
func answer(g *goreport.Program, fipsMode bool) {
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
		if openSSLInFIPS(g, fipsMode) {
			can, is = "", catalogue.GoWithout
		}
		noOldTLS := catalogue.GoOnlyTLS13(g.GoVersion, godebug)
		if noOldTLS == "" {
			noOldTLS = catalogue.GoFIPSMode(version, godebug)
		}
		found := checks(version, godebug, noOldTLS)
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
	if setting := onlyPostQuantum(g); setting != "" && primitive == catalogue.GoMLKEM {
		g.Capabilities = append(g.Capabilities, "nothing but post-quantum key exchange ("+setting+")")
	}
	g.Primitives = append(g.Primitives, primitive)
}

// onlyPostQuantum gives the setting that leaves a program nothing but post-quantum key
// exchange, "" if any of the ways it runs has none.
func onlyPostQuantum(g *goreport.Program) (setting string) {
	for _, godebug := range waysRun(g) {
		if setting = catalogue.GoOnlyPostQuantum(g.GoVersion, godebug); setting == "" {
			return ""
		}
	}
	return setting
}

// cannotConnect says whether a program allows post-quantum key exchange alone while it has
// ML-KEM switched off, in any of the ways it runs. That leaves TLS nothing to use, unless
// (from Go 1.27) the program lists its key exchanges itself.
func cannotConnect(g *goreport.Program) bool {
	return slices.ContainsFunc(waysRun(g), func(godebug map[string]string) bool {
		return catalogue.GoOnlyPostQuantum(g.GoVersion, godebug) != "" && godebug["tlsmlkem"] == "0"
	})
}

// openSSLInFIPS says whether a program is one that Red Hat's Go built to use
// OpenSSL, and is in FIPS mode: the machine is, or GOLANG_FIPS puts a running copy
// in it. It then allows P-256, P-384 and P-521 only, whatever OpenSSL has. Where
// copies differ, one in FIPS mode is enough, as the weaker answer is given.
//
// Tried on AlmaLinux 10 with Red Hat's Go 1.23.9, 1.24.6, 1.25.9 and 1.26.10; out of
// FIPS mode each is like any other Go.
func openSSLInFIPS(g *goreport.Program, fipsMode bool) bool {
	if !g.OpenSSL {
		return false
	}
	if len(g.RunningFIPS) == 0 {
		return fipsMode // no copy was seen running
	}
	return slices.Contains(g.RunningFIPS, goreport.FIPSOn) || fipsMode && slices.Contains(g.RunningFIPS, goreport.FIPSMachine)
}

// fipsReason says how a FIPS mode leaves ML-KEM out of a program whose version of
// Go has it, "" if none does.
func fipsReason(g *goreport.Program, fipsMode bool) string {
	version, known := catalogue.GoVersion(g.GoVersion)
	if !known || !catalogue.GoHasMLKEM(version) {
		return ""
	}
	if openSSLInFIPS(g, fipsMode) {
		when := "while the machine is in FIPS mode"
		if slices.Contains(g.RunningFIPS, goreport.FIPSOn) {
			when = "when run with GOLANG_FIPS=1"
		}
		return "Red Hat's Go built it to use OpenSSL, and such a program has no ML-KEM " + when +
			"; one built with Red Hat's Go 1.27 or later has it"
	}
	for _, godebug := range waysRun(g) {
		if catalogue.GoFIPSWithoutMLKEM(version, godebug) {
			return "its FIPS mode (GODEBUG fips140=" + godebug["fips140"] + ") has no ML-KEM in this version of Go; Go 1.26 or later has it"
		}
	}
	return ""
}

// weakContainers names the containers whose own settings leave ML-KEM out of the
// program, for the end of a reason: "; seen in Docker container web". "" if there are
// none, or if the program has no ML-KEM without them either.
func weakContainers(g *goreport.Program, fipsMode bool) string {
	hasIt := func(godebug, effect string) bool {
		one := goreport.Program{GoVersion: g.GoVersion, UsesTLS: true, DefaultGODEBUG: g.DefaultGODEBUG, OpenSSL: g.OpenSSL}
		if godebug != "" {
			one.RunningGODEBUG = []string{godebug}
		}
		if effect != "" {
			one.RunningFIPS = []string{effect}
		}
		answer(&one, fipsMode)
		return slices.Contains(one.Primitives, catalogue.GoMLKEM)
	}
	if !hasIt("", "") {
		return ""
	}
	weak := []string{}
	for _, one := range g.ContainerCopies {
		if !hasIt(one.GODEBUG, one.GolangFIPS) && !slices.Contains(weak, one.Container) {
			weak = append(weak, one.Container)
		}
	}
	if len(weak) == 0 {
		return ""
	}
	slices.Sort(weak)
	more := ""
	if len(weak) > maxContainers {
		more = fmt.Sprintf(" and %d more", len(weak)-maxContainers)
		weak = weak[:maxContainers]
	}
	return "; seen in " + strings.Join(weak, ", ") + more
}

// maxContainers is how many containers a reason names.
const maxContainers = 3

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
		return "a copy in a container could not be looked at"
	case goreport.UncheckedRights:
		return "the scan was not run as root or administrator"
	case goreport.UncheckedUnread:
		return "some running programs could not be read"
	}
	return strings.ReplaceAll(why, "-", " ") // a word from a later version
}
