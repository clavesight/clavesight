package openssh

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
)

// The answers: by the setting, or by the version when there is none.
func TestContainerAnswers(t *testing.T) {
	yes, no, unknown := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyUnknown
	in := func(settings ...opensshreport.ContainerSetting) []opensshreport.ContainerSetting { return settings }
	pq, classical := opensshreport.ContainerSetting{KexSetting: "mlkem768x25519-sha256"}, opensshreport.ContainerSetting{KexSetting: "curve25519-sha256"}
	for name, c := range map[string]struct {
		version  string
		server   bool
		settings []opensshreport.ContainerSetting
		want     string
		why      string
	}{
		"default of a new one":   {"9.9", false, in(opensshreport.ContainerSetting{}), yes, "ssh's default"},
		"default of an old one":  {"8.9", true, in(opensshreport.ContainerSetting{}), no, "only from OpenSSH 9.0"},
		"set":                    {"9.9", true, in(classical), no, "`KexAlgorithms` lists no"},
		"differ":                 {"9.9", true, in(pq, classical), no, "in 1 of the 2 images that have it, "},
		"all the same":           {"9.9", true, in(pq, pq), yes, "`KexAlgorithms` allows mlkem768x25519-sha256"},
		"one could not be read":  {"9.9", true, in(pq, opensshreport.ContainerSetting{NotRead: "could not read x"}), unknown, "in 1 of the 2 images"},
		"a report without these": {"9.9", true, nil, unknown, "not read"},
	} {
		part := containerPart(opensshreport.InContainers{Server: c.server, Version: c.version, Settings: c.settings})
		if part.PostQuantum != c.want || !strings.HasPrefix(part.Why, c.why) && !strings.Contains(part.Why, c.why) {
			t.Errorf("%s: %s, %s", name, part.PostQuantum, part.Why)
		}
	}
}

// The policy judges each program by its own part, also where two containers have it
// at the same path.
func TestPrimitivesOfContainers(t *testing.T) {
	report := &hostreport.Report{PQReadiness: &hostreport.PQReadiness{Parts: []hostreport.PQPart{
		{Protocol: "SSH", Path: "/usr/sbin/sshd", Item: "one", PostQuantum: hostreport.ReadyNo},
		{Protocol: "SSH", Path: "/usr/sbin/sshd", Item: "two", PostQuantum: hostreport.ReadyYes}}}}
	for item, want := range map[string]string{"one": catalogue.SSHServerNoPQ, "two": catalogue.SSHServerPQ} {
		if got := primitivesOfItem(report, "/usr/sbin/sshd", item, catalogue.SSHServerPQ, catalogue.SSHServerNoPQ); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %q", item, got)
		}
	}
	if got := primitivesOf(report, "/usr/sbin/sshd", "yes", "no"); got != nil {
		t.Errorf("the machine's own: %q", got)
	}
}
