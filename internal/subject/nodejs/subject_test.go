package nodejs

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/nodereport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Each was tried with Node.js 22 and 24. Nothing but the one option is ever kept.
func TestNodeVersionOption(t *testing.T) {
	setting := Subject{}.StartSettings()[0]
	for value, want := range map[string]string{
		"":               "",
		"--tls-max-v1.2": onlyTLS12,
		"--max-old-space-size=100 --tls_max_v1.2":       onlyTLS12,
		"--tls-max-v1.2 --tls-max-v1.3":                 "",
		"--tls-max-v1.3 --tls-max-v1.2":                 "",
		"--tls-max-v1.2 --no-tls-max-v1.2":              "",
		"--no-tls-max-v1.2 --tls-max-v1.2":              onlyTLS12,
		"--tls-max-v1.2=false":                          onlyTLS12,
		"--title=--tls-max-v1.2":                        "",
		"--tls-min-v1.3":                                "",
		"--tls-cipher-list=ECDHE-RSA-AES128-GCM-SHA256": "",
		"--require /srv/secret.js":                      "",
	} {
		if got := setting.Value(processreport.Start{Variables: map[string]string{"NODE_OPTIONS": value}}); got != want {
			t.Errorf("%q: %q", value, got)
		}
	}
	if setting.UsedBy(processreport.Program{Name: "nginx"}) || !setting.UsedBy(processreport.Program{Name: "node"}) {
		t.Error("asked of the wrong programs")
	}
}

func TestNodeMarkStarted(t *testing.T) {
	with := processreport.Process{Program: "/usr/bin/node", Settings: map[string]string{onlyTLS12: onlyTLS12}}
	other := processreport.Process{Program: "/usr/bin/python3", EnvironmentUnread: true}
	report := &hostreport.Report{}
	started := subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{with, with, {Program: "/opt/node"}, other}},
		Containers: []subject.StartedContainer{{Name: "Docker container web", Result: processreport.Result{Processes: []processreport.Process{with}}}}}
	if missed := (Subject{}).MarkStarted(report, started); missed != nil {
		t.Errorf("missed %q", missed)
	}
	want := []nodereport.Program{{Path: "/usr/bin/node", Option: onlyTLS12}, {Path: "/usr/bin/node", Container: "Docker container web", Option: onlyTLS12}}
	if !slices.Equal(report.NodePrograms, want) {
		t.Errorf("got %+v", report.NodePrograms)
	}
	parts := Subject{}.Stacks(report)
	if len(parts) != 2 || parts[1].What != "Node.js options in Docker container web" || parts[0].PostQuantum != hostreport.ReadyNo ||
		!strings.Contains(parts[0].Why, "`--tls-max-v1.2` in `NODE_OPTIONS`") {
		t.Errorf("parts: %+v", parts)
	}

	started.Result.Processes = []processreport.Process{{Program: "/usr/bin/node-24", EnvironmentUnread: true}}
	if missed := (Subject{}).MarkStarted(&hostreport.Report{}, started); !slices.Equal(missed, []string{"`NODE_OPTIONS`"}) {
		t.Errorf("missed %q", missed)
	}
}
