// Package dotnet reads the .NET Framework's TLS settings from the registry
// (reader.go) and puts them in the report with its notes (this file). What
// they mean for the machine's readiness is judged from the report, by
// subject/dotnet.
package dotnet

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/dotnetrules"
	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads the .NET Framework's settings. It holds nothing.
type Collector struct{}

var _ subject.Collecting = Collector{}

// Collect reads the .NET Framework's settings. On other systems than
// Windows there is nothing.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	is64 := report.Machine.Architecture != "386" || libfiles.Uses32BitView()
	d := readSystem(is64)
	if d == nil {
		return
	}
	described := &dotnetreport.Framework{Version: d.Version, Version35: d.Has35, Settings: []dotnetreport.Setting{}}
	for _, s := range d.Settings {
		described.Settings = append(described.Settings, dotnetreport.Setting(s))
	}
	report.DotNet = described
	report.Notes = append(report.Notes, dotNetNotes(described)...)
}

// dotNetNotes says what the settings mean for old programs.
func dotNetNotes(d *dotnetreport.Framework) []string {
	weak := []string{}
	below := map[dotnetrules.Limit][]string{}
	for _, s := range d.Settings {
		if s.Runtime != "v4.0.30319" {
			continue
		}
		systemDefault, strong := s.InForce("", "")
		limit := dotnetrules.LimitOf(d.Version, systemDefault, strong)
		below[limit] = append(below[limit], s.Programs)
		if strong == "0" {
			weak = append(weak, s.Programs)
		}
	}
	notes := []string{}
	// Where it is all programs, the readiness part says so.
	for _, old := range []struct {
		limit        dotnetrules.Limit
		what, newest string
	}{
		{dotnetrules.BuiltBefore46, "neither `SystemDefaultTlsVersions` nor `SchUseStrongCrypto` is 1", "4.5.2"},
		{dotnetrules.BuiltBefore47, "`SystemDefaultTlsVersions` is not set", "4.6.2"},
	} {
		if programs := below[old.limit]; len(programs) > 0 {
			notes = append(notes, ".NET Framework: "+old.what+" for "+strings.Join(programs, " and ")+
				" programs, so those built for "+old.newest+" or older stay below TLS 1.3 and cannot use ML-KEM. Which programs those are is not known from the registry.")
		}
	}
	if len(weak) > 0 {
		notes = append(notes, ".NET Framework: `SchUseStrongCrypto` is 0 for "+strings.Join(weak, " and ")+
			" programs, allowing weak cryptography in the connections they make.")
	}
	return notes
}
