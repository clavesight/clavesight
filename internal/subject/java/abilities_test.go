package java

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
)

func TestRunningSettings(t *testing.T) {
	folder := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := write("java.security", "security.overridePropertiesFile=true\njdk.tls.disabledAlgorithms=SSLv3, TLSv1\n")
	refusing := write("refusing", "jdk.tls.disabledAlgorithms=X25519MLKEM768\n")
	installation := func() javareport.Installation {
		return javareport.Installation{Path: folder, SettingsFiles: []string{base}, Version: "27.0.1",
			TLSDisabledAlgorithms: []string{"SSLv3", "TLSv1"}}
	}
	cases := []struct {
		name string
		run  RunSettings
		off  bool
		tls1 string
	}{
		{"groups without ML-KEM", RunSettings{Program: "app", NamedGroups: "x25519,secp256r1"}, true, Disabled},
		{"groups with it", RunSettings{Program: "app", NamedGroups: "X25519MLKEM768,x25519"}, false, Disabled},
		{"a client without TLS 1.3", RunSettings{Program: "app", ClientProtocols: "TLSv1.2"}, true, Disabled},
		{"a server without TLS 1.3", RunSettings{Program: "app", ServerProtocols: "TLSv1.2,TLSv1.1"}, true, Disabled},
		{"both with TLS 1.3", RunSettings{Program: "app", ClientProtocols: "TLSv1.3", ServerProtocols: "TLSv1.2, TLSv1.3"}, false, Disabled},
		{"a file refusing it", RunSettings{Program: "app", SecurityFile: refusing}, true, Allowed},
		{"a replacing file", RunSettings{Program: "app", SecurityFile: write("empty", ""), SecurityReplaces: true}, false, Allowed},
		{"an added empty file", RunSettings{Program: "app", SecurityFile: write("empty2", "")}, false, Disabled},
	}
	for _, c := range cases {
		j := installation()
		MarkRunning(&j, []RunSettings{c.run, c.run}, nil, false)
		if len(j.Running) != 1 {
			t.Errorf("%s: %d runs recorded, not one", c.name, len(j.Running))
		}
		answer(&j)
		if off := !slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEM); off != c.off {
			t.Errorf("%s: off %v (%v)", c.name, off, j.RunningSettings)
		}
		// A file that replaces or changes the list can allow TLS 1.0 again.
		if got := statuses(j.Checks)["TLS 1.0"]; got != c.tls1 {
			t.Errorf("%s: TLS 1.0 %s, want %s", c.name, got, c.tls1)
		}
	}
}

// Java's own reading of the list, tried with Java 21 and 27: an empty one keeps
// the default, quotes and spaces do not matter, and capitals do.
func TestLeavesOutTLS13(t *testing.T) {
	for protocols, want := range map[string]bool{
		"": false, `""`: false, "TLSv1.3": false, "TLSv1.2,TLSv1.3": false, `"TLSv1.2, TLSv1.3"`: false, " TLSv1.3 ": false,
		"TLSv1.2": true, `"TLSv1.2"`: true, "TLSv1.2,TLSv1.1": true, "tlsv1.3": true, "nonsense": true, `"`: true,
	} {
		if got := leavesOutTLS13(protocols); got != want {
			t.Errorf("%q: %v, want %v", protocols, got, want)
		}
	}
}

// The note on an installation says what switched ML-KEM off, and each running
// program's settings that matter are listed.
func TestAnswerSaysWhy(t *testing.T) {
	const kex = "X25519MLKEM768"
	run := func(status string, groups string, refused ...string) javareport.Run {
		return javareport.Run{Program: "app", NamedGroups: groups, SecurityFile: "/etc/own", SecurityStatus: status, TLSDisabledAlgorithms: refused}
	}
	for name, test := range map[string]struct {
		version string
		refused []string
		runs    []javareport.Run
		note    string // "" means none
		off     bool
		running []string // the start of each line on the running programs
	}{
		"nothing in the way": {version: "27"},
		"the group refused":  {version: "27", refused: []string{kex}, note: "refuses X25519MLKEM768, so", off: true},
		"TLS 1.3 refused":    {version: "27", refused: []string{"TLSv1.3"}, note: "refuses TLS 1.3, which X25519MLKEM768 needs, so", off: true},
		"an older Java":      {version: "21", refused: []string{kex}, runs: []javareport.Run{run("", "x25519"), run(javareport.SecurityRead, "", kex)}},
		"a run without the group, and one that refuses it": {version: "27",
			runs: []javareport.Run{run("", "x25519"), run(javareport.SecurityRead, "", "TLSv1.3")},
			note: "names no ML-KEM group; app is run with /etc/own, which refuses TLS 1.3, which", off: true,
			running: []string{"app is run with `-Djdk.tls.namedGroups`", "app is run with /etc/own, which refuses TLS 1.3"}},
		"a client and a server without TLS 1.3": {version: "27",
			runs: []javareport.Run{{Program: "app", ClientProtocols: "TLSv1.2"}, {Program: "web", ServerProtocols: "TLSv1.2"}},
			note: "so it offers no ML-KEM as a client; web is run with", off: true,
			running: []string{"app is run with `-Djdk.tls.client.protocols`", "web is run with `-Djdk.tls.server.protocols`"}},
		"an older Java's client": {version: "21", runs: []javareport.Run{{Program: "app", ClientProtocols: "TLSv1.2"}}},
		"a file not read":        {version: "27", runs: []javareport.Run{run(javareport.SecurityNotRead, "")}, running: []string{"app is run with its own security file, /etc/own, which could not be read"}},
		"a file Java ignores":    {version: "27", runs: []javareport.Run{run(javareport.SecurityIgnored, "", kex)}},
		"a file that allows more": {version: "27", refused: []string{"SSLv3", "TLSv1"}, runs: []javareport.Run{run(javareport.SecurityRead, "", "SSLv3")},
			running: []string{"app is run with /etc/own, which allows TLS 1.0"}},
	} {
		j := javareport.Installation{Version: test.version, SettingsFiles: []string{"java.security"}, TLSDisabledAlgorithms: test.refused, Running: test.runs}
		report := &hostreport.Report{Java: []javareport.Installation{j}}
		InstallationFinder{}.AnswerEntries(report)
		j = report.Java[0]
		if !strings.Contains(j.CapabilitiesNote, test.note) || (test.note == "") != (j.CapabilitiesNote == "") || j.MLKEMSwitchedOff != test.off {
			t.Errorf("%s: %q, off %v", name, j.CapabilitiesNote, j.MLKEMSwitchedOff)
		}
		if len(j.RunningSettings) != len(test.running) {
			t.Errorf("%s: running %q", name, j.RunningSettings)
			continue
		}
		for i, start := range test.running {
			if !strings.HasPrefix(j.RunningSettings[i], start) {
				t.Errorf("%s: running %q", name, j.RunningSettings)
			}
		}
		// The table of abilities gives the note, or else what the programs do.
		want := j.CapabilitiesNote
		if want == "" {
			want = strings.Join(j.RunningSettings, "; ")
		}
		if list := (InstallationFinder{}).Abilities(report); len(list) != 1 || list[0].Note != want {
			t.Errorf("%s: abilities %+v", name, list)
		}
	}

	// Settings that could not be read are not checked.
	unread := javareport.Installation{Version: "27"}
	answer(&unread)
	if len(unread.Checks) != 0 {
		t.Errorf("checks without settings: %+v", unread.Checks)
	}
}

func TestLibraryAnswers(t *testing.T) {
	report := &hostreport.Report{JavaLibraries: []javareport.Library{{Name: "Bouncy Castle provider", Version: "1.81"}}}
	LibraryFinder{}.AnswerEntries(report)
	if list := (LibraryFinder{}).Abilities(report); len(list) != 1 || list[0].Name != "Bouncy Castle provider" || list[0].Version != "1.81" ||
		!slices.Equal(list[0].Capabilities, report.JavaLibraries[0].Capabilities) || report.JavaLibraries[0].Primitives == nil {
		t.Errorf("%+v, of %+v", list, report.JavaLibraries)
	}
}
