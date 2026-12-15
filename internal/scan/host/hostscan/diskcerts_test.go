package hostscan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/certificates"
	"github.com/clavesight/clavesight/internal/scan/host/truststore"
	"golang.org/x/crypto/ssh"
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

	report := &hostreport.Report{Certificates: []hostreport.MachineCertificate{{SHA256Fingerprint: "elsewhere",
		KeyLocation: certificates.KeyFile, KeyProvider: machineKeyPath}}}
	found := newCollection()
	filepath.WalkDir(folder, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() && mayBeInventoryFile(path) {
			addInventoryFile(found, path)
		}
		return nil
	})
	trusted := &truststore.Result{Stores: []truststore.Store{{Certificates: []*x509.Certificate{trustedCert}}},
		RefusedCAs: map[string]string{truststore.Fingerprint(refusedCert): "/etc/ssl/untrusted/refused.pem"}}
	collectCertificateFiles(report, found, "/", trusted, time.Now())
	report.Verdicts = policy.Default().JudgeHost(report)

	byPath := map[string][]hostreport.CertificateFile{}
	for _, c := range report.CertificateFiles {
		byPath[strings.TrimPrefix(c.Path, folder+"/")] = append(byPath[strings.TrimPrefix(c.Path, folder+"/")], c)
	}
	if len(byPath) != 2 {
		t.Errorf("certificate files: %v", byPath)
	}
	if c := byPath["app/server.crt"]; len(c) != 1 || c[0].PrivateKey != "key file next to it: server.key" ||
		c[0].Owner != "machine" && !strings.HasPrefix(c[0].Owner, "user ") || class(report, hostreport.PartCertificateFileKey, c[0].SHA256Fingerprint) == "" {
		t.Errorf("server.crt: %+v", c)
	}
	if c := byPath["app/combined.pem"]; len(c) != 1 || c[0].PrivateKey != "in the same file" || !strings.Contains(c[0].Subject, "combined") {
		t.Errorf("combined.pem: %+v", c)
	}

	keys := map[string]hostreport.KeyFile{}
	for _, k := range report.KeyFiles {
		keys[strings.TrimPrefix(k.Path, folder+"/")] = k
	}
	if len(keys) != 2 {
		t.Errorf("key files: %+v", keys)
	}
	if k := keys["app/alone.key"]; k.Algorithm != "ECDSA" || k.Curve != "P-256" || k.Encrypted != "no" ||
		class(report, hostreport.PartKeyFile, hostreport.KeyFileItem(k.Path, certinfo.KeyText(k.Algorithm, k.Bits, k.Curve))) == "" {
		t.Errorf("alone.key: %+v", k)
	}
	if k := keys["app/.ssh/id_ed25519"]; k.Algorithm != "Ed25519" || !strings.HasSuffix(k.DescribedFrom, "id_ed25519.pub") {
		t.Errorf("id_ed25519: %+v", k)
	}

	left := map[string]int{}
	for _, l := range report.FilesLeftOut {
		left[l.Reason] = l.Files
	}
	if left[leftTests] != 1 || left[leftPackages] != 1 || left[leftBundles] != 1 || left[leftTrusted] != 1 ||
		left[leftRefused] != 1 {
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
		if got := fileOwner(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

func TestKeyPairs(t *testing.T) {
	paths := []string{"/a/server.crt", "/a/server.key", "/b/web-cert.pem", "/b/web-key.pem",
		"/c/fullchain.pem", "/c/privkey.pem", "/d/lonely.key", "/e/x.pem"}
	pairs := keyPairs(paths)
	for _, key := range []string{"/a/server.key", "/b/web-key.pem", "/c/privkey.pem"} {
		if !pairs.keyHasCertificate[key] {
			t.Errorf("%s: no certificate found", key)
		}
	}
	if pairs.keyHasCertificate["/d/lonely.key"] || pairs.keyHasCertificate["/e/x.pem"] {
		t.Error("paired a key that has no certificate")
	}
	if pairs.certificateKey["/a/server.crt"] != "/a/server.key" {
		t.Errorf("server.crt: %q", pairs.certificateKey["/a/server.crt"])
	}
}
