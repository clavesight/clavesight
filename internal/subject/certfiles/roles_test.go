package certfiles

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// asked is a policy that only remembers the protocol and the use it was asked
// about. Methods it does not have would fail, as nothing should call them.
type asked struct {
	subject.Classifier
	questions []string
}

func (a *asked) ClassifyAs(protocol, use, _ string, _ []string) judgement.Verdict {
	a.questions = append(a.questions, protocol+" "+use)
	return judgement.Verdict{}
}

// ignored takes the findings and does nothing with them.
type ignored struct{ subject.HostFindings }

func (ignored) Judge(string, string, judgement.Verdict)     {}
func (ignored) NoteAbout(string, string, judgement.Verdict) {}

// TestRoles checks what each certificate and key is judged as: a policy can
// have different rules for a root, an intermediate, a server and an SSH key.
// The built-in ones treat some alike, so a report does not show a mix-up.
func TestRoles(t *testing.T) {
	key := &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096}
	report := &hostreport.Report{
		CertificateFiles: []certreport.CertificateFile{
			{CA: true, SelfSigned: true, PublicKey: key},
			{CA: true, PublicKey: key}, // its key, then its signature
			{SelfSigned: true, PublicKey: key},
		},
		KeyFiles: []certreport.KeyFile{{Algorithm: "RSA", Bits: 4096}, {Algorithm: "RSA", Bits: 4096, SSHType: "ssh-rsa"}},
	}
	policy := &asked{}
	Subject{}.Judge(report, policy, ignored{})
	want := []string{
		subject.ProtocolTLS + " " + subject.UseCertificateAuthorityRoot,
		subject.ProtocolTLS + " " + subject.UseCertificateAuthorityIntermediate,
		subject.ProtocolTLS + " " + subject.UseCertificateAuthorityIntermediate,
		subject.ProtocolTLS + " " + subject.UseEndEntity,
		subject.ProtocolTLS + " " + subject.UseEndEntity,
		subject.ProtocolSSH + " " + subject.UseEndEntity,
	}
	if !slices.Equal(policy.questions, want) {
		t.Errorf("asked %q\nwant  %q", policy.questions, want)
	}
}
