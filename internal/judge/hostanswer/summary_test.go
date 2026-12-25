package hostanswer

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestWord has the word for a machine's answers. One for which nothing was
// found ("none", or none at all) does not count.
func TestWord(t *testing.T) {
	yes, no, partly, unknown, none := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyPartly, hostreport.ReadyUnknown, hostreport.ReadyNone
	for _, c := range []struct {
		answers []string
		want    string
	}{
		{nil, judgement.Unknown},
		{[]string{none, ""}, judgement.Unknown},
		{[]string{yes, yes}, judgement.PQInAll},
		{[]string{yes, none, ""}, judgement.PQInAll},
		{[]string{yes, no}, judgement.PQInSome},
		{[]string{yes, unknown}, judgement.PQInSome},
		{[]string{partly}, judgement.PQInSome},
		{[]string{partly, no}, judgement.PQInSome},
		{[]string{no, none}, judgement.NoPQ},
		{[]string{no, unknown}, judgement.NoPQ},
		{[]string{unknown}, judgement.Unknown},
	} {
		if got := Word(c.answers...); got != c.want {
			t.Errorf("%q: %q, want %q", c.answers, got, c.want)
		}
	}
}

// TestProof has the line about certificates and SSH keys, and what it does to the
// overall answer: nothing under a policy that allows classical ones.
func TestProof(t *testing.T) {
	yes, no, partly, unknown, none := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyPartly, hostreport.ReadyUnknown, hostreport.ReadyNone
	for _, c := range []struct {
		certificates, keys string
		want, strict       string
		reason             bool
	}{
		{none, "", judgement.ProofNoneFound, judgement.Ready, false},
		{none, yes, judgement.ProofPostQuantum, judgement.Ready, false},
		{none, no, judgement.ProofClassical, judgement.CertificateNotReady, false},
		{none, partly, judgement.ProofSome, judgement.CertificateNotReady, false},
		{yes, yes, judgement.ProofPostQuantum, judgement.Ready, false},
		{yes, no, judgement.ProofSome, judgement.CertificateNotReady, true},
		{no, no, judgement.ProofClassical, judgement.CertificateNotReady, false},
		{no, unknown, judgement.ProofClassical, judgement.CertificateNotReady, true},
		{unknown, unknown, judgement.Unknown, judgement.Unknown, false},
	} {
		r := &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerCertificate, c.certificates, hostreport.AnswerSSHKeys, c.keys)}
		standard := Summarise(list.All(), judgement.Trust{}.WithCertificates(true), r)
		strict := Summarise(list.All(), judgement.Trust{}.WithCertificates(false), r)
		if standard.Certificate.State != c.want || standard.Status.State != judgement.Ready || strict.Status.State != c.strict || (standard.Certificate.Reason != "") != c.reason {
			t.Errorf("%q and %q: %+v, strict %+v", c.certificates, c.keys, standard, strict.Status)
		}
	}
	r := &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSHKeys, partly, hostreport.AnswerCertificate, no)}
	if got := Summarise(list.All(), judgement.Trust{}, r).Certificate.String(); got != "PQ in some (Certificates: Classical, SSH keys: PQ in some)" {
		t.Error(got)
	}
}
