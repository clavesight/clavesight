// Package winhttp reads WinHTTP's protocol setting from the registry
// (reader.go) and puts it in the report (this file). What it means for the
// machine's readiness is judged from the report, by subject/winhttp.
package winhttp

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads WinHTTP's setting. It holds nothing.
type Collector struct{}

var _ subject.Collecting = Collector{}

// Collect reads WinHTTP's protocol setting, and says what a list without
// TLS 1.3 means. On other systems than Windows there is nothing.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	is64 := report.Machine.Architecture != "386" || libfiles.Uses32BitView()
	record(report, readSystem(is64))
}

// record puts the settings in the report, with a note on each that keeps
// TLS 1.3 out. It is apart from Collect so that any system can test it.
func record(report *hostreport.Report, settings []Setting) {
	for _, s := range settings {
		report.WinHTTP = append(report.WinHTTP, windowsreport.WinHTTPSetting{Programs: s.Programs, Protocols: s.Versions(), AllowsTLS13: s.AllowsTLS13()})
		if !s.AllowsTLS13() {
			report.Notes = append(report.Notes, "WinHTTP: DefaultSecureProtocols limits "+s.Programs+" programs that use WinHTTP (installers, updaters, services, scripts) to "+
				s.String()+", so they never use TLS 1.3 or ML-KEM, whatever SChannel allows.")
		}
	}
}
