package goprog

// A program written in Go keeps its default GODEBUG settings in its file
// (goprog.go), but the GODEBUG environment variable it is run with replaces
// them: "tlsmlkem=1" turns ML-KEM on in a program built with it off, and
// "tlsmlkem=0" does the opposite. The host scan reads that variable from the
// running copies (package running), and ApplyRunning works out what the
// program then does.

import (
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// ApplyRunning changes a program's Capabilities, Primitives and Checks to what
// it does when run with the GODEBUG settings of its running copies, one
// string for each (an empty one is a copy with no setting). Nothing changes
// unless some copy has a setting, the program uses TLS and its version can
// be read. The settings are listed in RunningGODEBUG.
//
// An environment replaces a default one setting at a time: the program's
// own settings still apply, except where the environment names them. Where
// copies run with different settings, the weaker answer is given (no
// post-quantum key exchange; an older behaviour allowed), as the program
// cannot be called ready if one copy is not.
func ApplyRunning(program *hostreport.GoProgram, environments []string) {
	version, known := minorVersion(program.GoVersion)
	if !program.UsesTLS || !known {
		return
	}
	distinct := map[string]bool{}
	for _, text := range environments {
		distinct[text] = true
	}
	setting := false
	for text := range distinct {
		setting = setting || text != ""
	}
	if !setting {
		return
	}
	for text := range distinct {
		if text != "" {
			program.RunningGODEBUG = append(program.RunningGODEBUG, text)
		}
	}
	sort.Strings(program.RunningGODEBUG)

	defaults := parseGODEBUG(program.DefaultGODEBUG)
	var worst Program
	for _, text := range sortedKeys(distinct) {
		now := overlay(defaults, text)
		capability, primitive := postQuantum(version, now)
		answer := Program{Primitives: []string{primitive}, Checks: checks(version, now)}
		if capability != "" {
			answer.Capabilities = []string{capability}
		}
		if worst.Primitives == nil {
			worst = answer
			continue
		}
		worst = weaker(worst, answer)
	}

	// The post-quantum capability is replaced; the others (FIPS modes)
	// are about the program itself and stay.
	kept := []string{}
	for _, capability := range program.Capabilities {
		if !strings.Contains(capability, "key exchange by default") && !strings.Contains(capability, "Kyber") {
			kept = append(kept, capability)
		}
	}
	for _, capability := range worst.Capabilities {
		// Not "by default": the environment, not the file, says it.
		kept = append(kept, strings.Replace(capability, " by default", " when run with GODEBUG set", 1))
	}
	program.Capabilities = kept
	program.Primitives = worst.Primitives
	program.Checks = []hostreport.GoCheck{}
	for _, c := range worst.Checks {
		program.Checks = append(program.Checks, hostreport.GoCheck{Name: c.Name, Setting: c.Setting, Status: c.Status, Primitives: c.Primitives})
	}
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

// weaker gives the less ready of two answers: the one with no (or only the
// draft) post-quantum key exchange, and each older behaviour that either
// allows.
func weaker(a, b Program) Program {
	if rank(b.Primitives[0]) < rank(a.Primitives[0]) {
		a.Primitives, a.Capabilities = b.Primitives, b.Capabilities
	}
	for i := range a.Checks {
		if a.Checks[i].Status != "allowed" && b.Checks[i].Status == "allowed" {
			a.Checks[i] = b.Checks[i]
		}
	}
	return a
}

// rank orders what a program offers, the worst first.
func rank(primitive string) int {
	switch primitive {
	case primitiveNoPQ:
		return 0
	case primitiveKyberDraft:
		return 1
	}
	return 2
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
