package hostscan

// This file adds the .NET Framework (package sysconfig) to the report, and
// to the post-quantum readiness answer.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// collectDotNet reads the .NET Framework's settings. On other systems than
// Windows there is nothing.
func collectDotNet(report *hostreport.Report) {
	is64 := report.Machine.Architecture != "386" || libfiles.Uses32BitView()
	d := sysconfig.ReadSystemDotNet(is64)
	if d == nil {
		return
	}
	described := &hostreport.DotNetFramework{Version: d.Version, Version35: d.Has35, Settings: []hostreport.DotNetSetting{}}
	for _, s := range d.Settings {
		described.Settings = append(described.Settings, hostreport.DotNetSetting(s))
	}
	report.DotNet = described
	report.Notes = append(report.Notes, dotNetNotes(described)...)
}

// dotNetNotes says what the settings mean for old programs.
func dotNetNotes(d *hostreport.DotNetFramework) []string {
	notSet, weak := []string{}, []string{}
	for _, s := range d.Settings {
		if s.Runtime != "v4.0.30319" {
			continue
		}
		if s.SystemDefaultTLSVersions == "" {
			notSet = append(notSet, s.Programs)
		}
		if s.SchUseStrongCrypto == "0" {
			weak = append(weak, s.Programs)
		}
	}
	notes := []string{}
	if len(notSet) > 0 {
		notes = append(notes, ".NET Framework: SystemDefaultTlsVersions is not set for "+strings.Join(notSet, " and ")+
			" programs, so those built for 4.6.2 or older stay below TLS 1.3 and cannot use ML-KEM. Which programs those are is not known from the registry.")
	}
	if len(weak) > 0 {
		notes = append(notes, ".NET Framework: SchUseStrongCrypto is 0 for "+strings.Join(weak, " and ")+
			" programs, allowing weak cryptography in the connections they make.")
	}
	return notes
}

// dotNetParts are the .NET Framework's entries in the readiness summary.
// .NET programs use SChannel, which has its own entry, so only what stops
// them using its ML-KEM is listed.
func dotNetParts(d *hostreport.DotNetFramework) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	off := []string{}
	for _, s := range d.Settings {
		if s.Runtime == "v4.0.30319" && s.SystemDefaultTLSVersions == "0" {
			off = append(off, s.Programs)
		}
	}
	if len(off) > 0 {
		parts = append(parts, hostreport.PQPart{Protocol: "TLS", What: ".NET Framework " + d.Version, PostQuantum: hostreport.ReadyNo,
			Why: "SystemDefaultTlsVersions is 0 for " + strings.Join(off, " and ") + " programs, so they do not use TLS 1.3"})
	}
	if d.Version35 {
		parts = append(parts, hostreport.PQPart{Protocol: "TLS", What: ".NET Framework 3.5", PostQuantum: hostreport.ReadyNo,
			Why: "its programs have no TLS 1.3"})
	}
	return parts
}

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
