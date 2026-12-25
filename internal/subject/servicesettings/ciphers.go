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

// judgeCiphers judges a setting that is a list of cipher suites. all is every setting of
// the report.
func judgeCiphers(s servicereport.Setting, all []servicereport.Setting, c subject.Classifier, f subject.HostFindings) {
	of := serviceOf(s)
	if of == nil || of.ciphers == nil || of.ciphers(s) == "" || onlyTLS13(s, all) {
		return
	}
	title := ""
	if counts(s) {
		title = findingTitle(s)
	}
	cipherlists.Judge(cipherlists.Suites(of.ciphers(s)), "service_setting_cipher", title, c, f)
}

// onlyTLS13 says whether a cipher list goes unused because the settings beside it allow
// TLS 1.3 alone. It is said only where they surely apply to the same connections: on the
// same line, or on the same known ports (but not in Caddy, whose sites each have their
// own versions).
func onlyTLS13(list servicereport.Setting, all []servicereport.Setting) bool {
	if of := serviceOf(list); of != nil && gnutlsrules.IsPriority(of.ciphers(list)) {
		return false // it says itself which versions are on, and its suites are chosen by that
	}
	only := false
	for _, s := range all {
		if s.Service != list.Service || s.Container != list.Container || s.File != list.File || !counts(s) {
			continue
		}
		sameLine := s.Line == list.Line && s.Line > 0
		samePorts := list.Service != servicereport.Caddy && len(list.Ports) > 0 && !slices.ContainsFunc(list.Ports, func(port int) bool { return !slices.Contains(s.Ports, port) })
		if !sameLine && !samePorts {
			continue
		}
		versions := VersionsNamed(s)
		if len(versions) == 0 {
			continue
		}
		if slices.ContainsFunc(versions, func(v string) bool { return v != "TLS 1.3" }) {
			return false
		}
		only = true
	}
	return only
}
