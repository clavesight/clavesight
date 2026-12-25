package servicesettings

// The lists of cipher suites in the services' settings. Package cipherlists judges them.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/gnutlsrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/cipherlists"
)

// listIn gives the function that a program with cipher lists has in service.ciphers: the
// value of a setting with one of these names.
func listIn(names ...string) func(servicereport.Setting) string {
	return func(s servicereport.Setting) string {
		if slices.Contains(names, s.Name) {
			return s.Value
		}
		return ""
	}
}

// commandCiphers is the list in an OpenSSL command that a directive hands on
// ("CipherString HIGH").
func commandCiphers(text string) string {
	if command, list, _ := strings.Cut(text, " "); strings.EqualFold(command, "cipherstring") {
		return list
	}
	return ""
}

// cipherListsOf gives the lists of cipher suites to judge with a setting: its value, or
// those it makes with others. A list that a program has by itself, given for another
// purpose (see postfixRemark), is not judged, nor one that is not known, or has a variable in it.
func cipherListsOf(s servicereport.Setting) []string {
	if len(s.CipherLists) > 0 {
		if s.Default {
			return nil
		}
		return slices.DeleteFunc(slices.Clone(s.CipherLists), func(list string) bool { return list == "" || strings.Contains(list, "$") })
	}
	if of := serviceOf(s); of != nil && of.ciphers != nil && of.ciphers(s) != "" {
		return []string{of.ciphers(s)}
	}
	return nil
}

// judgeCiphers judges a setting that is a list of cipher suites. all is every setting of
// the report.
func judgeCiphers(s servicereport.Setting, all []servicereport.Setting, c subject.Classifier, f subject.HostFindings) {
	lists := cipherListsOf(s)
	if len(lists) == 0 || onlyTLS13(s, all) {
		return
	}
	suites := []cipherlists.Suite{}
	for _, list := range lists {
		for _, suite := range cipherlists.Suites(list) {
			if !slices.Contains(suites, suite) { // two lists can share most of them
				suites = append(suites, suite)
			}
		}
	}
	title := ""
	if counts(s) {
		title = findingTitle(s)
	}
	cipherlists.Judge(suites, "service_setting_cipher", title, c, f)
}

// beside says whether another setting surely applies to the same connections: to all that
// this one is for. They are on the same line, or on the same known ports (but not in Caddy,
// whose sites each have their own versions), or in the one file of a program that has one
// set of settings.
func beside(this, other servicereport.Setting) bool {
	of := serviceOf(this)
	if of == nil || other.Service != this.Service || other.Container != this.Container || other.File != this.File || !counts(other) {
		return false
	}
	if of.onward != nil && of.onward(this.Name) != of.onward(other.Name) {
		return false
	}
	sameLine := other.Line == this.Line && other.Line > 0
	samePorts := this.Service != servicereport.Caddy && len(this.Ports) > 0 &&
		!slices.ContainsFunc(this.Ports, func(port int) bool { return !slices.Contains(other.Ports, port) })
	return sameLine || samePorts || of.oneSet
}

// inOtherFile says whether a setting is in another file of a program that has one set of
// settings. It can take the place of what this file says (PostgreSQL's
// postgresql.auto.conf), or be for another copy of the program, so it only speaks against.
func inOtherFile(this, other servicereport.Setting) bool {
	of := serviceOf(this)
	return of != nil && of.oneSet && other.Service == this.Service && other.Container == this.Container && other.File != this.File && counts(other)
}

// onlyTLS13 says whether the settings beside a list of cipher suites or of groups allow TLS
// 1.3 alone. A list of cipher suites then goes unused.
func onlyTLS13(list servicereport.Setting, all []servicereport.Setting) bool {
	of := serviceOf(list)
	if of != nil && of.ciphers != nil && gnutlsrules.IsPriority(of.ciphers(list)) {
		return false // it says itself which versions are on, and its suites are chosen by that
	}
	only := false
	for _, s := range all {
		if !beside(list, s) && !inOtherFile(list, s) {
			continue
		}
		versions := VersionsNamed(s)
		if len(versions) == 0 {
			continue
		}
		if slices.ContainsFunc(versions, func(v string) bool { return v != "TLS 1.3" }) {
			return false
		}
		only = only || beside(list, s)
	}
	return only
}
