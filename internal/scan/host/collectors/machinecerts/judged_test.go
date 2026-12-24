package machinecerts_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/certificates"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/machinecerts"
	"github.com/clavesight/clavesight/internal/subject/list"
	machinecertssubject "github.com/clavesight/clavesight/internal/subject/machinecerts"
)

// makeCert makes a certificate with the given key, signed by issuerKey
// (itself, if issuer is nil).
func makeCert(t *testing.T, name string, ca bool, publicKey, signerKey any, issuer *x509.Certificate) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	parent := issuer
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signerKey.(crypto.Signer))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return c
}

// A certificate's key, signature and chain are judged separately, and only
// all post-quantum is "yes".
func TestMachineCertificateAnswers(t *testing.T) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Skip("ML-DSA is not available in this Go build:", err)
	}
	pq2, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	pqRoot := makeCert(t, "PQ Root", true, pq.Public(), pq, nil)
	classicalRoot := makeCert(t, "Classic Root", true, ec.Public(), ec, nil)
	pqLeaf := makeCert(t, "pq-leaf", false, pq2.Public(), pq, pqRoot)                 // ML-DSA key, ML-DSA signature
	mixedLeaf := makeCert(t, "mixed-leaf", false, ec.Public(), pq, pqRoot)            // the lab's case: classical key, PQ signature
	classicLeaf := makeCert(t, "classic-leaf", false, ec.Public(), ec, classicalRoot) // all classical
	selfSigned := makeCert(t, "self", false, ec.Public(), ec, nil)
	orphan := makeCert(t, "orphan", false, pq2.Public(), pq, pqRoot) // its issuer is not in the pool

	own := func(c *x509.Certificate) certificates.Own {
		return certificates.Own{Store: `HKLM\test`, Owner: "machine", Certificate: c, Key: certificates.KeySoftware}
	}
	read := &certificates.Result{
		Pool:         []*x509.Certificate{pqRoot, classicalRoot},
		Certificates: []certificates.Own{own(pqLeaf), own(mixedLeaf), own(classicLeaf), own(selfSigned)},
	}
	got := map[string]certreport.MachineCertificate{}
	for _, c := range answered(describe(read, time.Now())) {
		got[certinfo.ShortName(c.Subject)] = c
	}
	for name, want := range map[string]string{
		"pq-leaf": hostreport.ReadyYes, "mixed-leaf": hostreport.ReadyPartly, "classic-leaf": hostreport.ReadyNo, "self": hostreport.ReadyNo,
	} {
		if c := got[name]; c.PostQuantum != want {
			t.Errorf("%s: %q, want %q (%s)", name, c.PostQuantum, want, c.Why)
		}
	}
	if c := got["pq-leaf"]; !c.ChainComplete || len(c.Chain) != 1 || !c.Chain[0].Root {
		t.Errorf("chain: %+v", c.Chain)
	}
	if !got["self"].SelfSigned {
		t.Error("a self-signed certificate was not recognised")
	}

	// An issuer missing from the machine's stores: the chain is
	// incomplete, so even an all-post-quantum certificate is not "yes".
	read = &certificates.Result{Certificates: []certificates.Own{own(orphan)}}
	c := answered(describe(read, time.Now()))[0]
	if c.ChainComplete || c.PostQuantum != hostreport.ReadyPartly {
		t.Errorf("orphan: complete %v answer %q (%s)", c.ChainComplete, c.PostQuantum, c.Why)
	}

	// Classification: expired ones are not judged, and the findings
	// name the certificate.
	report := &hostreport.Report{Certificates: answered(describe(&certificates.Result{
		Pool: []*x509.Certificate{pqRoot}, Certificates: []certificates.Own{own(mixedLeaf)}}, time.Now()))}
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)
	leaf := report.Certificates[0].SHA256Fingerprint
	if class(report, certreport.PartMachineKey, leaf) == "" || class(report, certreport.PartMachineSignature, leaf) == "" {
		t.Errorf("not classified: %+v", report.Certificates[0])
	}
	expired := &hostreport.Report{Certificates: describe(&certificates.Result{
		Certificates: []certificates.Own{own(classicLeaf)}}, time.Now().Add(48*time.Hour))}
	expired.Verdicts = policy.Default(list.All()).JudgeHost(expired)
	if !expired.Certificates[0].Expired || class(expired, certreport.PartMachineKey, expired.Certificates[0].SHA256Fingerprint) != "" {
		t.Errorf("an expired certificate was judged: %+v", expired.Certificates[0])
	}

	// Readiness: its own answer, expired ones left out.
	parts := machinecertssubject.Subject{}.Readiness(&hostreport.Report{Certificates: append(report.Certificates, expired.Certificates...)})
	if len(parts) != 1 || parts[0].Protocol != "Certificate" {
		t.Errorf("parts: %+v", parts)
	}
}

// describe turns what was read into report entries, as the scan does.
func describe(read *certificates.Result, now time.Time) []certreport.MachineCertificate {
	described, _ := machinecerts.DescribeIn(read, now, "")
	return described
}

// class is the classification a report's verdicts give an item.
func class(report *hostreport.Report, part, item string) string {
	return report.Verdicts.Of(part, item).Classification
}

// answered gives described certificates their answers, as the readiness
// assessment does.
func answered(certificates []certreport.MachineCertificate) []certreport.MachineCertificate {
	machinecertssubject.Subject{}.AnswerEntries(&hostreport.Report{Certificates: certificates})
	return certificates
}
