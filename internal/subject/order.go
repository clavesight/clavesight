package subject

// The order the host subjects are collected in. The lists of a Set have the
// order of judging, of the readiness parts and of the reports; what is
// collected before what follows from what each subject says it needs.

import (
	"slices"
	"strings"
)

// Needing is implemented by a host subject, or a finder, that reads what
// another host subject has collected: the machine's certificates are checked
// against the roots the trust stores' subject read, for example.
//
// Only host subjects are named. Every host subject is collected after the
// disk search, when all the finders are done, unless a finder needs it: then
// it is collected before the finders start (the .NET Framework's settings,
// for the .NET program finder), and so is whatever it needs itself. The
// machine, its FIPS mode and, after the disk search, its packages are always
// there.
type Needing interface {
	// Needs are the names of the host subjects to collect first.
	Needs() []string
}

// needsOf gives the names of the host subjects that a subject or finder
// needs.
func needsOf(s any) []string {
	if needing, ok := s.(Needing); ok {
		return needing.Needs()
	}
	return nil
}

// CollectingOrder gives the host subjects in the order to collect them:
// those that a finder needs, for before the disk search, and the rest, for
// after it. Each comes after everything it needs, and otherwise they keep the
// order of the list.
//
// faults says what is wrong with what the subjects say: a name that no host
// subject has, or subjects that need each other. These are mistakes in the
// program, which a test of the real list looks for. The order is still
// usable: it has every subject once.
func (set Set) CollectingOrder() (beforeSearch, afterSearch []Host, faults []string) {
	byName := map[string]Host{}
	for _, host := range set.Hosts {
		byName[host.Name()] = host
	}

	placed := map[string]bool{} // already in one of the two lists
	var add func(list *[]Host, host Host, waiting []string)

	// addNeeds puts what a subject needs in the list. waiting are the
	// subjects, each needed by the one before it, that led here.
	addNeeds := func(list *[]Host, s any, name string, waiting []string) {
		for _, need := range needsOf(s) {
			host, known := byName[need]
			if !known {
				faults = append(faults, name+" needs "+need+", which is not a host subject")
				continue
			}
			add(list, host, waiting)
		}
	}
	add = func(list *[]Host, host Host, waiting []string) {
		name := host.Name()
		if slices.Contains(waiting, name) {
			faults = append(faults, "these need each other: "+strings.Join(append(slices.Clone(waiting), name), ", "))
			return
		}
		if placed[name] {
			return
		}
		addNeeds(list, host, name, append(slices.Clone(waiting), name))
		placed[name] = true
		*list = append(*list, host)
	}

	for _, finder := range set.Finders {
		addNeeds(&beforeSearch, finder, finder.Name(), nil)
	}
	for _, host := range set.Hosts {
		add(&afterSearch, host, nil)
	}
	return beforeSearch, afterSearch, faults
}
