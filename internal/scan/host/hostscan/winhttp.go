package hostscan

// This file adds WinHTTP's protocol setting (package sysconfig) to the
// report, and to the post-quantum readiness answer.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// collectWinHTTP reads WinHTTP's protocol setting, and says what a list
// without TLS 1.3 means. On other systems than Windows there is nothing.
func collectWinHTTP(report *hostreport.Report) {
	is64 := report.Machine.Architecture != "386" || libfiles.Uses32BitView()
	for _, s := range sysconfig.ReadSystemWinHTTP(is64) {
		report.WinHTTP = append(report.WinHTTP, hostreport.WinHTTPSetting{Programs: s.Programs, Protocols: s.Versions(), AllowsTLS13: s.AllowsTLS13()})
		if !s.AllowsTLS13() {
			report.Notes = append(report.Notes, "WinHTTP: DefaultSecureProtocols limits "+s.Programs+" programs that use WinHTTP (installers, updaters, services, scripts) to "+
				s.String()+", so they never use TLS 1.3 or ML-KEM, whatever SChannel allows.")
		}
	}
}

// winHTTPParts are WinHTTP's entries in the readiness summary: only a
// setting that keeps TLS 1.3 out is listed, as SChannel has its own entry.
func winHTTPParts(settings []hostreport.WinHTTPSetting) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, s := range settings {
		if !s.AllowsTLS13 {
			parts = append(parts, hostreport.PQPart{Protocol: "TLS", What: "WinHTTP (" + s.Programs + " programs)", PostQuantum: hostreport.ReadyNo,
				Why: "DefaultSecureProtocols allows only " + strings.Join(s.Protocols, ", ") + ", so they do not use TLS 1.3"})
		}
	}
	return parts
}
