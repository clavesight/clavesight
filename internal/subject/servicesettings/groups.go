package servicesettings

// The settings that list key exchange groups, and those that allow ML-KEM alone.
//
// Such a list does not by itself leave post-quantum key exchange only. In TLS 1.2 the
// cipher suite can name another kind, RSA or DHE, which takes no notice of it. Tried
// 2026-12-25 with X25519MLKEM768 as the only group:
//
//   - OpenSSL 3.5 (s_server, nginx, HAProxy, PostgreSQL 18, Valkey) refuses classical key
//     exchange in TLS 1.3 and accepts RSA in TLS 1.2, and some of them DHE. With TLS 1.3
//     alone, or only ECDHE suites, it accepts nothing classical.
//   - Caddy 2, Traefik 3, and Envoy 1.33 and 1.40 accept nothing classical, as their own
//     suites are all ECDHE. With an RSA suite named, Traefik and Envoy accept it. Caddy
//     knows none.
//   - RabbitMQ 4.4 on Erlang 29 does not go by the list in TLS 1.2 at all: it accepts
//     ECDHE with classical groups.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject/cipherlists"
)

// What a list with ML-KEM alone does.
const (
	onlyPostQuantum = "allows post-quantum key exchange only"
	onlyInTLS13     = "leaves only post-quantum key exchange in TLS 1.3, but TLS 1.2, where it is on, can still use a classical one"
)

// groupsIn gives the function that a program has in service.groups: the value of a setting
// with one of these names.
func groupsIn(names ...string) func(servicereport.Setting) string { return listIn(names...) }

// commandGroups is the list in an OpenSSL command that a directive hands on
// ("Groups X25519MLKEM768").
func commandGroups(text string) string {
	if command, list, _ := strings.Cut(text, " "); strings.EqualFold(command, "groups") || strings.EqualFold(command, "curves") {
		return list
	}
	return ""
}

// groupsOf is a setting's list of key exchange groups, "" if it is another setting.
func groupsOf(s servicereport.Setting) string {
	if of := serviceOf(s); of != nil && of.groups != nil {
		return of.groups(s)
	}
	return ""
}

// onlyMLKEM is a remark (see service) for a list of groups that has ML-KEM alone.
func onlyMLKEM(s servicereport.Setting, all []servicereport.Setting) (text string, only bool) {
	if !opensslrules.OnlyMLKEM(groupsOf(s)) {
		return "", false
	}
	for _, other := range all {
		if list := groupsOf(other); list != "" && (beside(s, other) || inOtherFile(s, other)) && !opensslrules.OnlyMLKEM(list) {
			return "", false // which of the two counts is not worked out
		}
	}
	if onlyTLS13(s, all) || onlyGroupSuites(s, all) {
		return onlyPostQuantum, true
	}
	return onlyInTLS13, false
}

// onlyGroupSuites says whether every cipher suite that TLS 1.2 can use beside a list of
// groups takes its key exchange from that list.
func onlyGroupSuites(groups servicereport.Setting, all []servicereport.Setting) bool {
	of := serviceOf(groups)
	if of.ciphers == nil {
		return false
	}
	only := of.suitesNeedGroup
	for _, s := range all {
		if s.Service != groups.Service || of.ciphers(s) == "" {
			continue
		}
		// Where the program's own suites are good enough, any list could be the one that
		// spoils it. Elsewhere it takes a list that surely goes with the groups.
		if !of.suitesNeedGroup && !beside(groups, s) && !inOtherFile(groups, s) {
			continue
		}
		if !cipherlists.NeedGroup(of.ciphers(s)) {
			return false
		}
		only = only || beside(groups, s)
	}
	return only
}
