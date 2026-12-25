package readiness

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestIdleServerCounts: whether an SSH server runs, or is set to start, is said but
// does not change the answers (the server here is classical, and the client is not).
func TestIdleServerCounts(t *testing.T) {
	const program = "/usr/sbin/sshd"
	for name, test := range map[string]struct {
		starts   string
		ports    []int // of the program that uses it, nil if there is none
		complete bool
		use      string
	}{
		"listening":           {opensshreport.StartsYes, []int{22}, true, hostreport.UseListening},
		"running":             {opensshreport.StartsNo, []int{}, true, hostreport.UseRunning},
		"set to start":        {opensshreport.StartsYes, nil, true, hostreport.UseSetToStart},
		"switched off":        {opensshreport.StartsNo, nil, true, hostreport.UseSwitchedOff},
		"switched off, maybe": {opensshreport.StartsNo, nil, false, hostreport.UseSwitchedOff},
		"not known":           {"", nil, true, ""},
	} {
		report := &hostreport.Report{Running: &hostreport.RunningPrograms{Complete: test.complete}, ReadinessFacts: &hostreport.ReadinessFacts{},
			SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", Program: program, Version: "8.0", Starts: test.starts,
				HostKeys: []opensshreport.HostKey{{Kind: "Ed25519", Algorithm: settingreport.Algorithm{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}}}}},
			SSHClients: []opensshreport.Client{{Path: "/etc/ssh/ssh_config", Program: "/usr/bin/ssh", Version: "10.0"}}}
		if test.ports != nil {
			report.ReadinessFacts.Files = []hostreport.FileUse{{Path: program, Programs: []string{"sshd"}, Ports: test.ports}}
		}
		r := Assess(list.All(), report)
		if got := r.Answers.Of(hostreport.AnswerSSH); got != hostreport.ReadyPartly {
			t.Errorf("%s: SSH %q", name, got)
		}
		if got := r.Answers.Of(hostreport.AnswerSSHKeys); got != hostreport.ReadyNo {
			t.Errorf("%s: SSH keys %q", name, got)
		}
		found := 0
		for _, part := range r.Parts {
			if part.Path == "/etc/ssh/sshd_config" { // its key exchange, host keys and login keys
				found++
				if part.Use != test.use {
					t.Errorf("%s: %s is %q, want %q", name, part.What, part.Use, test.use)
				}
			}
		}
		if found != 3 {
			t.Errorf("%s: %d parts", name, found)
		}
	}
}
