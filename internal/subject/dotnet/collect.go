package dotnet

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collect reads the .NET Framework's settings. On other systems than
// Windows there is nothing.
func (Subject) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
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
		notes = append(notes, ".NET Framework: `SystemDefaultTlsVersions` is not set for "+strings.Join(notSet, " and ")+
			" programs, so those built for 4.6.2 or older stay below TLS 1.3 and cannot use ML-KEM. Which programs those are is not known from the registry.")
	}
	if len(weak) > 0 {
		notes = append(notes, ".NET Framework: `SchUseStrongCrypto` is 0 for "+strings.Join(weak, " and ")+
			" programs, allowing weak cryptography in the connections they make.")
	}
	return notes
}
