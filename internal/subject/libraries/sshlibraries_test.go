package libraries

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// The answers of the SSH libraries, as they were measured on 2026-12-26.
func TestSSHLibraries(t *testing.T) {
	const yes, no, unknown = hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyUnknown
	with := func(cryptography, openSSL string) []string {
		return []string{"cryptography " + cryptography, "OpenSSL " + openSSL}
	}
	for name, c := range map[string]struct {
		library, version string
		builtWith        []string
		liboqs           bool
		answer, says     string
	}{
		"Paramiko 5.1":                      {catalogue.Paramiko, "5.1.0", with("51.0.1", "4.1.1"), false, yes, "offers mlkem768x25519-sha256"},
		"Paramiko 5.0":                      {catalogue.Paramiko, "5.0.1", with("51.0.1", "4.1.1"), false, no, "upgrade it to 5.1"},
		"with cryptography 47":              {catalogue.Paramiko, "5.1.0", with("47.0.0", "4.0.0"), false, no, "version 47.0.0 of that has none"},
		"with an old OpenSSL":               {catalogue.Paramiko, "5.1.0", with("48.0.0", "3.4.1"), false, no, "built with OpenSSL 3.4.1"},
		"with the system's OpenSSL":         {catalogue.Paramiko, "5.1.0", []string{"cryptography 48.0.0"}, false, unknown, "3.5 or later"},
		"without cryptography":              {catalogue.Paramiko, "5.1.0", nil, false, unknown, "not found beside it"},
		"no version":                        {catalogue.Paramiko, "", with("51.0.1", "4.1.1"), false, unknown, "version not known"},
		"AsyncSSH 2.24":                     {catalogue.AsyncSSH, "2.24.0", with("48.0.1", "4.0.0"), false, yes, "offers"},
		"AsyncSSH 2.23":                     {catalogue.AsyncSSH, "2.23.1", with("51.0.1", "4.1.1"), false, no, "liboqs"},
		"AsyncSSH 2.23, on one with liboqs": {catalogue.AsyncSSH, "2.23.1", with("51.0.1", "4.1.1"), true, unknown, "liboqs"},
		"AsyncSSH 2.17":                     {catalogue.AsyncSSH, "2.17.0", nil, true, no, "upgrade it to 2.24"},
		"ssh2 1.17":                         {catalogue.NodeSSH2, "1.17.0", nil, false, no, "Node.js 24"},
		"ssh2 2.0":                          {catalogue.NodeSSH2, "2.0.0", nil, false, unknown, "Node.js"},
		"Net::SSH 7.3":                      {catalogue.NetSSH, "7.3.0", nil, false, no, "upgrade it to 8.3"},
		"Net::SSH 8.3":                      {catalogue.NetSSH, "8.3.0", nil, false, unknown, "net-ssh-ext"},
	} {
		report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: c.library, UpstreamVersion: c.version, Path: "/x", FoundBy: "disk search",
			LibraryEvidence: softwarereport.LibraryEvidence{BuiltWith: c.builtWith}}}}
		if c.liboqs {
			report.Libraries = append(report.Libraries, softwarereport.Library{Name: "liboqs", UpstreamVersion: "0.15.0", Path: "/y"})
		}
		Finder{}.AnswerEntries(report)
		if can := slices.Contains(report.Libraries[0].Capabilities, catalogue.MLKEM); can != (c.answer == yes) {
			t.Errorf("%s: capabilities %q", name, report.Libraries[0].Capabilities)
		}
		parts := Finder{}.Stacks(report)
		if len(parts) != 1 {
			t.Errorf("%s: %d parts", name, len(parts))
			continue
		}
		if p := parts[0]; p.PostQuantum != c.answer || !strings.Contains(p.Why, c.says) || p.Protocol != hostreport.AnswerSSH || p.Idle != subject.IdleNotKnown {
			t.Errorf("%s: %+v", name, p)
		}
	}
}
