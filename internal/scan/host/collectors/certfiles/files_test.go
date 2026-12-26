package certfiles_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/certificates"
	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/certfiles"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/truststore"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// testCertificate makes a self-signed certificate and its key, in PEM.
func testCertificate(t *testing.T, name string) (certificate *x509.Certificate, certPEM, keyPEM []byte) {
	t.Helper()
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ = x509.ParseCertificate(der)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(private)
	return certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestCertificateFiles(t *testing.T) {
	folder := t.TempDir()
	write := func(name string, content []byte) string {
		path := filepath.Join(folder, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	_, serverCert, serverKey := testCertificate(t, "server.example")
	write("app/server.crt", serverCert)
	write("app/server.key", serverKey) // shown with server.crt
	_, combinedCert, combinedKey := testCertificate(t, "combined.example")
	write("app/combined.pem", append(combinedKey, combinedCert...)) // key first
	_, _, aloneKey := testCertificate(t, "alone")
	write("app/alone.key", aloneKey)
	_, testCert, _ := testCertificate(t, "test.example")
	write("app/tests/test.pem", testCert)
	write("app/node_modules/x/server-cert.pem", testCert)
	bundle := []byte{}
	for i := 0; i < 21; i++ {
		_, c, _ := testCertificate(t, "bundle")
		bundle = append(bundle, c...)
	}
	write("app/many.pem", bundle)
	trustedCert, trustedPEM, _ := testCertificate(t, "trusted root")
	write("app/copy-of-root.crt", trustedPEM)
	refusedCert, refusedPEM, _ := testCertificate(t, "refused root")
	write("app/untrusted/refused.pem", refusedPEM) // like FreeBSD's /usr/share/certs/untrusted
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPublic, _ := ssh.NewPublicKey(public)
	write("app/.ssh/id_ed25519", []byte("never opened"))
	write("app/.ssh/id_ed25519.pub", ssh.MarshalAuthorizedKey(sshPublic))
	write("app/notes.txt", []byte("not looked at"))
	_, _, machineKey := testCertificate(t, "machine")
	machineKeyPath := write("private/machine.key", machineKey) // a machine certificate's key

	report := &hostreport.Report{Certificates: []certreport.MachineCertificate{{SHA256Fingerprint: "elsewhere",
		KeyLocation: certificates.KeyFile, KeyProvider: machineKeyPath}}}
	found := workspace{subject.NewWorkspace()}
	search := certfiles.Collector{}.Search(report, "/", found)
	filepath.WalkDir(folder, func(path string, entry os.DirEntry, err error) error {
		if err == nil {
			search.Inspect(path, path, entry)
		}
		return nil
	})
	trusted := &truststore.Result{Stores: []truststore.Store{{Certificates: []*x509.Certificate{trustedCert}}},
		RefusedCAs: map[string]string{certread.Fingerprint(refusedCert): "/etc/ssl/untrusted/refused.pem"}}
	certfiles.CollectCertificateFiles(report, found.Workspace, "/", trusted, time.Now())
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)

	// within is a file's path inside the test folder, written with "/".
	within := func(path string) string {
		return strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(folder)+"/")
	}
	byPath := map[string][]certreport.CertificateFile{}
	for _, c := range report.CertificateFiles {
		byPath[within(c.Path)] = append(byPath[within(c.Path)], c)
	}
	if len(byPath) != 2 {
		t.Errorf("certificate files: %v", byPath)
	}
	if c := byPath["app/server.crt"]; len(c) != 1 || c[0].PrivateKey != "key file next to it: server.key" ||
		c[0].Owner != "machine" && !strings.HasPrefix(c[0].Owner, "user ") || class(report, certreport.PartCertificateFileKey, c[0].SHA256Fingerprint) == "" {
		t.Errorf("server.crt: %+v", c)
	}
	if c := byPath["app/combined.pem"]; len(c) != 1 || c[0].PrivateKey != "in the same file" || !strings.Contains(c[0].Subject, "combined") {
		t.Errorf("combined.pem: %+v", c)
	}

	keys := map[string]certreport.KeyFile{}
	for _, k := range report.KeyFiles {
		keys[within(k.Path)] = k
	}
	if len(keys) != 2 {
		t.Errorf("key files: %+v", keys)
	}
	if k := keys["app/alone.key"]; k.Algorithm != "ECDSA" || k.Curve != "P-256" || k.Encrypted != scalar.No ||
		class(report, certreport.PartKeyFile, certreport.KeyFileItem(k.Path, certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve))) == "" {
		t.Errorf("alone.key: %+v", k)
	}
	if k := keys["app/.ssh/id_ed25519"]; k.Algorithm != "Ed25519" || !strings.HasSuffix(k.DescribedFrom, "id_ed25519.pub") {
		t.Errorf("id_ed25519: %+v", k)
	}

	left := map[string]int{}
	for _, l := range report.FilesLeftOut {
		left[l.Reason] = l.Files
	}
	if left[certfiles.LeftTests] != 1 || left[certfiles.LeftPackages] != 1 || left[certfiles.LeftBundles] != 1 || left[certfiles.LeftTrusted] != 1 ||
		left[certfiles.LeftRefused] != 1 {
		t.Errorf("left out: %+v", report.FilesLeftOut)
	}
}

func TestFileOwner(t *testing.T) {
	cases := map[string]string{
		"/home/alice/certs/a.pem":      "user alice",
		"/usr/home/bob/.ssh/id_rsa":    "user bob",
		"/root/server.key":             "user root",
		"/Users/carol/key.pem":         "user carol",
		"/Users/Shared/key.pem":        "machine",
		"/etc/pki/tls/certs/a.crt":     "machine",
		"C:/Users/dave/Desktop/a.pfx":  "user dave",
		"C:/Users/Public/a.pfx":        "machine",
		"C:/ProgramData/app/cert.pem":  "machine",
		"/home":                        "machine",
		"/srv/home/eve/certs/cert.pem": "machine",
	}
	for path, want := range cases {
		// On Windows every path starts with a drive, and only C:\Users
		// holds home folders, so the other systems' layouts do not apply.
		if runtime.GOOS == "windows" && !strings.HasPrefix(path, "C:") {
			continue
		}
		if got := certfiles.FileOwner(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// class is the classification a report's verdicts give an item.
func class(report *hostreport.Report, part, item string) string {
	return report.Verdicts.Of(part, item).Classification
}

// workspace is a scan's workspace, and the disk search's place to note files
// (subject.Found).
type workspace struct{ *subject.Workspace }

func (workspace) Unreadable() {}

var _ subject.Found = workspace{}

// SUSE has a file for every root certificate that it trusts, also those that are only for
// e-mail. They came with the system, and are counted and not listed.
func TestSystemFoldersAreCounted(t *testing.T) {
	root := t.TempDir()
	trustedCert, trustedPEM, _ := testCertificate(t, "for TLS")
	_, mailPEM, _ := testCertificate(t, "for e-mail")
	report := &hostreport.Report{}
	found := workspace{subject.NewWorkspace()}
	search := certfiles.Collector{}.Search(report, "/", found)
	for path, text := range map[string][]byte{"/var/lib/ca-certificates/openssl/tls.pem": trustedPEM,
		"/var/lib/ca-certificates/openssl/mail.pem": mailPEM, "/etc/mine/mail.pem": mailPEM} {
		full := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, text, 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(full)
		if err != nil {
			t.Fatal(err)
		}
		search.Inspect(path, full, fs.FileInfoToDirEntry(info))
	}
	trusted := &truststore.Result{Stores: []truststore.Store{{Certificates: []*x509.Certificate{trustedCert}}}}
	certfiles.CollectCertificateFiles(report, found.Workspace, root, trusted, time.Now())

	if len(report.CertificateFiles) != 1 || report.CertificateFiles[0].Path != "/etc/mine/mail.pem" {
		t.Errorf("listed: %+v", report.CertificateFiles)
	}
	left := map[string]int{}
	for _, l := range report.FilesLeftOut {
		left[l.Reason] = l.Files
	}
	if len(left) != 2 || left[certfiles.LeftTrusted] != 1 || left[certfiles.LeftOtherUses] != 1 {
		t.Errorf("left out: %v", left)
	}
}
