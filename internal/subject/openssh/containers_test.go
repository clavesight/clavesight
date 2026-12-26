package openssh

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject"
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

// noted keeps the findings that fail.
type noted struct{ lines []string }

func (n *noted) Judge(string, string, judgement.Verdict) {}
func (n *noted) Note(category, name string, v judgement.Verdict) {
	n.NoteAbout(category, name, v)
}
func (n *noted) NoteItem(item string, v judgement.Verdict) { n.NoteAbout(item, "", v) }
func (n *noted) NoteAbout(item, problem string, v judgement.Verdict) {
	if v.Classification == judgement.NonCompliant {
		n.lines = append(n.lines, item+": "+problem)
	}
}

// Images with the same settings share a finding, which names them. A server and a client
// have their own, and what is only taken out of the default list is not judged.
func TestSymmetricInContainers(t *testing.T) {
	weak := func(layer string) opensshreport.ContainerSetting {
		return opensshreport.ContainerSetting{Layers: []string{layer}, CiphersSetting: "aes256-ctr,3des-cbc", MACsSetting: "hmac-sha2-256"}
	}
	report := &hostreport.Report{
		ReadinessFacts: &hostreport.ReadinessFacts{Images: []hostreport.ContainerImage{
			{Name: "Docker image two:1", Layers: []string{"/two"}}, {Name: "Docker image one:1", Layers: []string{"/one"}}}},
		ContainerSSH: []opensshreport.InContainers{
			{Path: "/one/usr/sbin/sshd", Server: true, Settings: []opensshreport.ContainerSetting{weak("/one"), weak("/two")}},
			{Path: "/usr/sbin/sshd", Server: true, Container: "Docker container web", Settings: []opensshreport.ContainerSetting{{MACsSetting: "+hmac-md5"}}},
			{Path: "/three/usr/sbin/sshd", Server: true, Settings: []opensshreport.ContainerSetting{{Layers: []string{"/three"}, CiphersSetting: "-3des-cbc"}}},
			{Path: "/one/usr/bin/ssh", Settings: []opensshreport.ContainerSetting{weak("/one"), {Layers: []string{"/two"}}}}}}
	found := &noted{}
	judgeSymmetricInContainers(report, policy.Default(subject.Set{}), found)
	want := []string{
		"OpenSSH server in Docker image one:1, Docker image two:1: allows cipher 3des-cbc",
		"OpenSSH server in Docker container web: allows MAC hmac-md5",
		"OpenSSH client in Docker image one:1: allows cipher 3des-cbc"}
	if !slices.Equal(found.lines, want) {
		t.Errorf("got %q", found.lines)
	}
}
