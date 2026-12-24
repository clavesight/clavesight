package hostscan

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/libraries"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/truststore"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// testCA is a sample certificate and its key.
type testCA struct {
	certificate *x509.Certificate
	key         crypto.Signer
}

// newCertificate makes a CA certificate valid until notAfter, signed by
// parent (or by itself if parent is nil). P-256 keys unless ed is set.
func newCertificate(t *testing.T, name string, parent *testCA, notAfter time.Time, ed bool) *testCA {
	t.Helper()
	var key crypto.Signer
	var err error
	if ed {
		_, key, err = ed25519.GenerateKey(rand.Reader)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: notAfter.Add(-48 * time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	issuer, signer := template, key
	if parent != nil {
		issuer, signer = parent.certificate, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := x509.ParseCertificate(der)
	return &testCA{certificate, key}
}

func (c *testCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.certificate.Raw}))
}

// TestTrustStoresRHEL reads a Red Hat-style trust store under a policy
// that refuses P-256 certificate authorities.
func TestTrustStoresRHEL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("trust stores are not read from files on Windows")
	}
	later := time.Now().Add(24 * time.Hour)
	public := newCertificate(t, "Public Ed25519 Root", nil, later, true)
	second := newCertificate(t, "Second Public Ed25519 Root", nil, later, true)
	p256 := newCertificate(t, "Public P-256 Root", nil, later, false)
	expired := newCertificate(t, "Expired Root", nil, time.Now().Add(-time.Hour), false)
	intermediate := newCertificate(t, "Some Intermediate", public, later, false)
	corporate := newCertificate(t, "Corporate Root", nil, later, true)
	pending := newCertificate(t, "Pending Root", nil, later, true)

	root := t.TempDir()
	fakeLibrary(t, filepath.Join(root, "usr/lib64/libcrypto.so.3.5.1"), `OpenSSL 3.5.1 1 Jul 2025 OPENSSLDIR: "/etc/pki/tls"`)
	fakeLibrary(t, filepath.Join(root, "usr/local/lib/libcrypto.so.3"), `OpenSSL 3.6.0 1 Oct 2025 OPENSSLDIR: "/usr/local/ssl"`) // none
	bundle := public.pem() + second.pem() + p256.pem() + expired.pem() + intermediate.pem() + corporate.pem()
	write(t, filepath.Join(root, "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"), bundle)
	write(t, filepath.Join(root, "etc/pki/tls/cert.pem"), bundle) // a link on a real system
	write(t, filepath.Join(root, "etc/pki/ca-trust/source/anchors/corporate.pem"), corporate.pem())
	write(t, filepath.Join(root, "etc/pki/ca-trust/source/anchors/pending.pem"), pending.pem())
	write(t, filepath.Join(root, "etc/pki/ca-trust/source/blocklist/old.pem"), expired.pem())

	// A policy that also refuses P-256 roots (the built-in one accepts every
	// root of a sound size).
	policyFile := filepath.Join(t.TempDir(), "no-p256-roots.json")
	write(t, policyFile, `{"name": "no P-256 roots", "extends": "strict", "uses": {"certificate-authority-root": {
		"P-256": {"classification": "non-compliant", "reason": "P-256 certificate authority keys are being phased out"}}}}`)
	noP256CA, err := policy.Load(policyFile, list.All())
	if err != nil {
		t.Fatal(err)
	}
	report := scanAndJudge(Options{root: root}, noP256CA)

	if len(report.TrustStores) != 1 {
		t.Fatalf("want one store, got %+v", report.TrustStores)
	}
	store := report.TrustStores[0]
	if store.Kind != "system" || store.Path != "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem" ||
		strings.Join(store.AlsoAt, ",") != "/etc/pki/tls/cert.pem" ||
		(libraries.ReadsFolders() && strings.Join(store.UsedBy, ",") != filepath.Join(root, "usr/lib64/libcrypto.so.3.5.1")) {
		t.Errorf("store: %s %s also %v used by %v", store.Kind, store.Path, store.AlsoAt, store.UsedBy)
	}
	if len(store.Roots) != 4 || store.ExpiredLeftOut != 1 || store.NotSelfSignedLeftOut != 1 || store.AddedLocally != 1 {
		t.Errorf("roots %d, expired %d, not self-signed %d, added locally %d",
			len(store.Roots), store.ExpiredLeftOut, store.NotSelfSignedLeftOut, store.AddedLocally)
	}
	got := []string{}
	for _, r := range store.Roots {
		got = append(got, r.Subject+"|"+class(report, trustreport.PartTrustedRoot, r.SHA256Fingerprint)+"|"+r.Source+"|"+r.AddedFrom)
	}
	want := "CN=Public Ed25519 Root|non-compliant|distribution|" +
		",CN=Second Public Ed25519 Root|non-compliant|distribution|" +
		",CN=Public P-256 Root|non-compliant|distribution|" +
		",CN=Corporate Root|non-compliant|added locally|/etc/pki/ca-trust/source/anchors/corporate.pem"
	if strings.Join(got, ",") != want {
		t.Errorf("roots:\n got %v\nwant %v", strings.Join(got, ","), want)
	}

	// The two roots that fail only for a quantum-vulnerable key are counted
	// in one finding. The P-256 root (which the policy refuses for another
	// reason) and the root added locally have findings of their own, each
	// naming the store once.
	findings := strings.Join(report.Verdicts.NonCompliant, "\n")
	if !strings.Contains(findings, "Trusted root CA CN=Public P-256 Root (ECDSA P-256 key) in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem (ECDSA") ||
		!strings.Contains(findings, "Trusted root CA CN=Corporate Root (Ed25519 key) in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem (Ed25519: quantum-vulnerable, and only the CA can replace the key)") ||
		!strings.Contains(findings, "2 trusted root CAs from the distribution in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem (quantum-vulnerable, and only the CA can replace the key)") ||
		strings.Count(findings, "Trusted root CA") != 2 {
		t.Errorf("findings: %v", report.Verdicts.NonCompliant)
	}

	if len(report.RefusedCAs) != 1 || report.RefusedCAs[0].Path != "/etc/pki/ca-trust/source/blocklist" || report.RefusedCAs[0].Count != 1 {
		t.Errorf("refused: %+v", report.RefusedCAs)
	}
	notes := strings.Join(report.Notes, "\n")
	if !strings.Contains(notes, "/etc/pki/ca-trust/source/anchors/pending.pem was added locally but is not in the system trust store") ||
		strings.Contains(notes, "corporate.pem") ||
		(libraries.ReadsFolders() && !strings.Contains(notes, "/usr/local/lib/libcrypto.so.3 has no default CA file (/usr/local/ssl/cert.pem)")) {
		t.Errorf("notes: %v", report.Notes)
	}
}

// TestWindowsTrustStoreDetails checks that what Windows records about a
// root (its source, uses and limits) reaches the report.
func TestWindowsTrustStoreDetails(t *testing.T) {
	later := time.Now().Add(24 * time.Hour)
	listed := newCertificate(t, "Listed Root", nil, later, true)
	local := newCertificate(t, "Local Root", nil, later, false)
	gpo := newCertificate(t, "Policy Root", nil, later, true)
	rootStore := `HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT`
	read := &truststore.Result{
		AddedLocally: map[string]string{certread.Fingerprint(local.certificate): rootStore},
		Notes:        []string{"Microsoft's root program list ..."},
		Stores: []truststore.Store{
			{Kind: truststore.KindSystem, Path: rootStore,
				Certificates: []*x509.Certificate{listed.certificate, local.certificate},
				Windows: map[string]truststore.WindowsDetails{
					certread.Fingerprint(listed.certificate): {Source: trustreport.SourceDistribution, FriendlyName: "Listed",
						TrustedFor: []string{"code signing"}, Limits: []string{"not trusted for server authentication since 2020-02-02"}},
					certread.Fingerprint(local.certificate): {Source: trustreport.SourceAddedLocally}}},
			{Kind: truststore.KindSystem, Path: `HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\Root`,
				Certificates: []*x509.Certificate{gpo.certificate},
				Windows:      map[string]truststore.WindowsDetails{certread.Fingerprint(gpo.certificate): {Source: trustreport.SourceGroupPolicy}}},
		}}
	report := &hostreport.Report{TrustStores: []trustreport.Store{}, RefusedCAs: []trustreport.RefusedCAs{}}
	truststore.AddToReport(report, read, nil, nil, time.Now())

	if len(report.TrustStores) != 2 || report.TrustStores[0].AddedLocally != 1 || report.TrustStores[1].AddedLocally != 0 {
		t.Fatalf("stores: %+v", report.TrustStores)
	}
	roots := report.TrustStores[0].Roots
	if r := roots[0]; r.Source != trustreport.SourceDistribution || r.FriendlyName != "Listed" || strings.Join(r.TrustedFor, ",") != "code signing" || len(r.Limits) != 1 || r.AddedFrom != "" {
		t.Errorf("listed root: %+v", r)
	}
	if r := roots[1]; r.Source != trustreport.SourceAddedLocally || r.AddedFrom != rootStore {
		t.Errorf("local root: %+v", r)
	}
	if r := report.TrustStores[1].Roots[0]; r.Source != trustreport.SourceGroupPolicy || r.AddedFrom != "" {
		t.Errorf("group policy root: %+v", r)
	}
	if len(report.Notes) != 1 { // no "not taken in yet" note: Windows needs no update step
		t.Errorf("notes: %v", report.Notes)
	}
}

// TestRootWithoutBasicConstraints: old (version 1) roots have no basic
// constraints at all, and are still CAs; only a certificate that says
// "not a CA" is marked so.
func TestRootWithoutBasicConstraints(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Old Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	old, _ := x509.ParseCertificate(der)
	template.BasicConstraintsValid, template.SerialNumber, template.Subject.CommonName = true, big.NewInt(8), "Server"
	der, _ = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	server, _ := x509.ParseCertificate(der)

	read := &truststore.Result{AddedLocally: map[string]string{},
		Stores: []truststore.Store{{Kind: truststore.KindSystem, Path: "/bundle", Certificates: []*x509.Certificate{old, server}}}}
	report := &hostreport.Report{TrustStores: []trustreport.Store{}, RefusedCAs: []trustreport.RefusedCAs{}}
	truststore.AddToReport(report, read, nil, nil, time.Now())
	roots := report.TrustStores[0].Roots
	if roots[0].NotACA || !roots[1].NotACA {
		t.Errorf("old root not a CA: %v, server not a CA: %v", roots[0].NotACA, roots[1].NotACA)
	}
}

// TestJavaMissingLocalCA: a CA added to the system store but not to a
// Java's own list is recorded on that list; a Java using the system's list
// has it.
func TestJavaMissingLocalCA(t *testing.T) {
	later := time.Now().Add(24 * time.Hour)
	public := newCertificate(t, "Public Root", nil, later, true)
	corporate := newCertificate(t, "Corporate Root", nil, later, true)
	expired := newCertificate(t, "Expired Local Root", nil, time.Now().Add(-time.Hour), true) // left out, so no note
	read := &truststore.Result{
		AddedLocally: map[string]string{certread.Fingerprint(corporate.certificate): "/usr/local/share/ca-certificates/corp.crt",
			certread.Fingerprint(expired.certificate): "/usr/local/share/ca-certificates/old.crt"},
		Stores: []truststore.Store{
			{Kind: truststore.KindSystem, Path: "/etc/ssl/certs/ca-certificates.crt", JavaHomes: []string{"/usr/lib/jvm/system-java"},
				Certificates: []*x509.Certificate{public.certificate, corporate.certificate, expired.certificate}},
			{Kind: truststore.KindJavaCACerts, Path: "/opt/java/lib/security/cacerts", JavaHomes: []string{"/opt/java"},
				Certificates: []*x509.Certificate{public.certificate}},
		}}
	report := &hostreport.Report{TrustStores: []trustreport.Store{}, RefusedCAs: []trustreport.RefusedCAs{},
		Java: []javareport.Installation{{Path: "/opt/java"}, {Path: "/usr/lib/jvm/system-java"}}}
	truststore.AddToReport(report, read, nil, nil, time.Now())

	// Only the Java with its own list lacks the CA, recorded on that store
	// (not as a note).
	for _, store := range report.TrustStores {
		missing := store.MissingAddedLocally
		if store.Path == "/opt/java/lib/security/cacerts" {
			if len(missing) != 1 || missing[0].Subject != "CN=Corporate Root" || missing[0].AddedIn != "/usr/local/share/ca-certificates/corp.crt" {
				t.Errorf("missing from %s: %+v", store.Path, missing)
			}
		} else if len(missing) > 0 {
			t.Errorf("missing from %s: %+v", store.Path, missing)
		}
	}
	if notes := strings.Join(report.Notes, "\n"); strings.Contains(notes, "Corporate Root") {
		t.Errorf("notes: %v", report.Notes)
	}
	if report.Java[0].TrustStore != "/opt/java/lib/security/cacerts" || report.Java[1].TrustStore != "/etc/ssl/certs/ca-certificates.crt" {
		t.Errorf("Java trust stores: %q, %q", report.Java[0].TrustStore, report.Java[1].TrustStore)
	}
	if used := report.TrustStores[0].UsedBy; strings.Join(used, ",") != "/usr/lib/jvm/system-java" {
		t.Errorf("used by: %v", used)
	}
}

// TestJavaStoreDrift: a Java list with roots the system's lacks counts them,
// and each is marked.
func TestJavaStoreDrift(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not compared on Windows")
	}
	later := time.Now().Add(24 * time.Hour)
	shared := newCertificate(t, "Shared Root", nil, later, true)
	dropped := newCertificate(t, "Dropped Root", nil, later, true)
	read := &truststore.Result{AddedLocally: map[string]string{},
		Stores: []truststore.Store{
			{Kind: truststore.KindSystem, Path: "/etc/ssl/certs/ca-certificates.crt", Certificates: []*x509.Certificate{shared.certificate}},
			{Kind: truststore.KindJavaCACerts, Path: "/etc/ssl/certs/java/cacerts", JavaHomes: []string{"/usr/lib/jvm/java-21"},
				Certificates: []*x509.Certificate{shared.certificate, dropped.certificate}},
		}}
	report := &hostreport.Report{TrustStores: []trustreport.Store{}, RefusedCAs: []trustreport.RefusedCAs{}}
	truststore.AddToReport(report, read, nil, nil, time.Now())
	java := report.TrustStores[len(report.TrustStores)-1]
	if java.Path != "/etc/ssl/certs/java/cacerts" || java.NotInSystemStore != 1 {
		t.Fatalf("Java store: %+v", java)
	}
	for _, root := range java.Roots {
		if root.NotInSystemStore != (root.Subject == "CN=Dropped Root") {
			t.Errorf("%s: not in system store %v", root.Subject, root.NotInSystemStore)
		}
	}
}

// TestApplicationCABundles: the disk search finds the lists of CAs that
// programs carry. Python's certifi is its own store, a copy of the system's
// list is only another name for the system store, and a file with a single
// certificate (a private CA's own) is not a bundle.
func TestApplicationCABundles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("trust stores are not read from files on Windows")
	}
	later := time.Now().Add(24 * time.Hour)
	public := newCertificate(t, "Public Root", nil, later, true)
	other := newCertificate(t, "Other Public Root", nil, later, true)
	third := newCertificate(t, "Third Public Root", nil, later, true)
	company := newCertificate(t, "Company Root", nil, later, true)

	root := t.TempDir()
	system := public.pem() + other.pem() + third.pem()
	write(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), system)
	write(t, filepath.Join(root, "opt/app/ca-bundle.crt"), system) // the same list
	write(t, filepath.Join(root, "opt/venv/lib/python3.12/site-packages/certifi/cacert.pem"), system+company.pem())
	write(t, filepath.Join(root, "opt/private/cacert.pem"), company.pem()) // one certificate

	report := scanAndJudge(Options{root: root}, policy.Default(list.All()))
	if len(report.TrustStores) != 2 {
		t.Fatalf("want the system store and certifi, got %+v", report.TrustStores)
	}
	system0, certifi := report.TrustStores[0], report.TrustStores[1]
	if system0.Kind != "system" || strings.Join(system0.AlsoAt, ",") != "/opt/app/ca-bundle.crt" {
		t.Errorf("system store: %+v", system0)
	}
	if certifi.Kind != "application CA bundle" || !strings.HasSuffix(certifi.Path, "/certifi/cacert.pem") ||
		len(certifi.Roots) != 4 || !strings.Contains(certifi.Note, "certifi") {
		t.Errorf("certifi: %+v", certifi)
	}
	if certifi.NotInSystemStore != 1 {
		t.Errorf("certifi: %d roots not in the system store, want 1", certifi.NotInSystemStore)
	}
}

// TestNodeAndOtherBundleNames: the list built into a Node.js program is read
// out of the program file, and gRPC's roots.pem and a cert.pem are bundles
// too.
func TestNodeAndOtherBundleNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("trust stores are not read from files on Windows")
	}
	later := time.Now().Add(24 * time.Hour)
	a := newCertificate(t, "Node Root A", nil, later, true)
	b := newCertificate(t, "Node Root B", nil, later, true)
	c := newCertificate(t, "Node Root C", nil, later, true)
	d := newCertificate(t, "Node Root D", nil, later, true)

	root := t.TempDir()
	// A program file: binary data around the PEM text, and a made-up
	// certificate in an error message that is not one.
	node := "\x7fELF\x02\x01\x01\x00junk\x00" + a.pem() + "\x00more junk\x00" + b.pem() + "\x00" + c.pem() +
		"\x00-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n\x00"
	write(t, filepath.Join(root, "opt/node/bin/node"), node)
	write(t, filepath.Join(root, "opt/venv/lib/python3.12/site-packages/grpc/_cython/_credentials/roots.pem"), a.pem()+b.pem()+d.pem())
	write(t, filepath.Join(root, "opt/other/cert.pem"), a.pem()+b.pem()+c.pem()+d.pem())

	report := scanAndJudge(Options{root: root}, policy.Default(list.All()))
	var nodeStore, grpc, certPem *trustreport.Store
	for i := range report.TrustStores {
		store := &report.TrustStores[i]
		switch {
		case strings.HasSuffix(store.Path, "/bin/node"):
			nodeStore = store
		case strings.HasSuffix(store.Path, "/roots.pem"):
			grpc = store
		case strings.HasSuffix(store.Path, "/cert.pem"):
			certPem = store
		}
	}
	if nodeStore == nil || len(nodeStore.Roots) != 3 || !strings.Contains(nodeStore.Note, "built into Node.js") {
		t.Errorf("Node.js list: %+v", nodeStore)
	}
	if grpc == nil || len(grpc.Roots) != 3 || !strings.Contains(grpc.Note, "gRPC") {
		t.Errorf("gRPC list: %+v", grpc)
	}
	if certPem == nil || len(certPem.Roots) != 4 {
		t.Errorf("cert.pem: %+v", certPem)
	}
}
