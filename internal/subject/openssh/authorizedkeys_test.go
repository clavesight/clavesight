package openssh_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/subject/openssh"
)

func TestIsPoorKey(t *testing.T) {
	p := policy.Default(list.All())
	for _, c := range []struct {
		algorithm string
		bits      int
		poor      bool
	}{{"RSA", 1024, true}, {"RSA", 2048, false}, {"RSA", 4096, false}, {"Ed25519", 256, false}, {"DSA", 1024, true}, {"unknown", 0, true}} {
		verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseEndEntity, "key", certinfo.KeyPrimitives(c.algorithm, c.bits, ""))
		if got := openssh.IsPoorKey(verdict); got != c.poor {
			t.Errorf("%s %d: poor %v (%s: %s)", c.algorithm, c.bits, got, verdict.Classification, verdict.Reason())
		}
	}
}

// TestUsersByKind: a user with several keys of a kind counts once.
func TestUsersByKind(t *testing.T) {
	a := &opensshreport.AuthorizedKeys{UserKeys: []opensshreport.UserKey{{User: "a", Key: "Ed25519"}, {User: "a", Key: "Ed25519"},
		{User: "b", Key: "Ed25519"}, {User: "b", Key: "DSA"}}}
	got := openssh.UsersByKind(a)
	if got["Ed25519"] != 2 || got["DSA"] != 1 || len(got) != 2 {
		t.Errorf("users by kind: %v", got)
	}
}

// TestPartTitleNamesTheServerOnlyWhenThereAreSeveral.
func TestPartTitleNamesTheServerOnlyWhenThereAreSeveral(t *testing.T) {
	one := &hostreport.Report{SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config"}}}
	if got := openssh.PartTitle(one, one.SSHServers[0], "Host keys"); got != "Host keys" {
		t.Errorf("one server: %q", got)
	}
	two := &hostreport.Report{SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config"}, {Path: "/opt/ssh/sshd_config"}}}
	if got := openssh.PartTitle(two, two.SSHServers[1], "Host keys"); got != "Host keys (/opt/ssh/sshd_config)" {
		t.Errorf("two servers: %q", got)
	}
}
