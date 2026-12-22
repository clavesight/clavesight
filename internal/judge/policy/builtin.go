package policy

// # THE TWO BUILT-IN POLICIES, AND WHY THERE ARE NO MORE
//
// Each built-in policy answers one question:
//
//	standard  Is this as good as a well-run public system can be today?
//	strict    Is this ready for the next step, which not everyone can take yet?
//
// There is no third question, so there is no third policy. A new rule goes
// into one of these, or into nobody's:
//
//   - everyone should follow it now: standard, and so strict too;
//   - some can follow it now, and everyone will have to later: strict;
//   - an organisation, sector or country requires it: the user's own file.
//
// Official standards (CNSA 2.0, the BSI's and the like) are never built in.
// There are many, they change on their own timetables, and shipping one would
// promise that passing it here means passing it there.
//
// A rule moves from strict to standard when everyone can follow it. Strict may
// then take the step after, or be the same as standard until there is one. It
// is stored as its changes to standard, so the two cannot drift apart.

import (
	_ "embed"
	"slices"

	"github.com/clavesight/clavesight/internal/subject"
)

// The names of the built-in policies, for --policy and for "extends" in a
// policy file.
const (
	Standard = "standard"
	Strict   = "strict"
)

// BuiltInNames lists them, the default first. A test fails if there are more
// than two: see the top of this file before adding one.
var BuiltInNames = []string{Standard, Strict}

// IsBuiltIn says whether a name is that of a built-in policy.
func IsBuiltIn(name string) bool { return slices.Contains(BuiltInNames, name) }

// The built-in policies, compiled into the program.
var (
	//go:embed standard-policy.json
	standardJSON []byte
	//go:embed strict-policy.json
	strictJSON []byte
)

// BuiltInJSON is the file of a built-in policy, as "policy write" prints it.
func BuiltInJSON(name string) []byte {
	if name == Strict {
		return strictJSON
	}
	return standardJSON
}

// Default returns the policy used when no other is asked for, judging with the
// given subjects (package list has them all).
func Default(subjects subject.Set) *Policy { return BuiltIn(Standard, subjects) }

// BuiltIn returns a built-in policy, by its name (IsBuiltIn).
func BuiltIn(name string, subjects subject.Set) *Policy {
	p, err := parse(BuiltInJSON(name), subjects)
	if err != nil {
		// The built-in policies are checked by the tests, so this means
		// the program itself was built wrongly.
		panic("built-in policy is invalid: " + err.Error())
	}
	p.trust = p.trust.WithCertificates(p.Readiness.allowsClassicalCertificates())
	if p.Extends != "" {
		p = BuiltIn(p.Extends, subjects).with(p)
	}
	p.Source = "built-in"
	return p
}
