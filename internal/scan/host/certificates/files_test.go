package certificates

import (
	"crypto/ecdsa"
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
)

// certPEM makes a certificate (a CA, or not) and returns it as PEM.
func certPEM(t testing.TB, name string, ca bool) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func write(t *testing.T, root, path string, data []byte) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadFiles(t *testing.T) {
	root := t.TempDir()
	web := certPEM(t, "web.example.test", false)
	other := certPEM(t, "mail.example.test", false)
	ca := certPEM(t, "Private CA", true)

	write(t, root, "/etc/pki/tls/certs/web.crt", web)
	write(t, root, "/etc/pki/tls/private/web.key", []byte("not read"))
	write(t, root, "/etc/pki/tls/certs/mail.pem", other) // no key file
	write(t, root, "/etc/pki/tls/certs/alone.pem", certPEM(t, "alone.example.test", false))
	write(t, root, "/etc/pki/tls/certs/private-ca.crt", ca)
	// A self-signed server certificate marked as a CA, with its key beside it.
	selfSigned := certPEM(t, "self.example.test", true)
	write(t, root, "/etc/pki/tls/certs/self.crt", selfSigned)
	write(t, root, "/etc/pki/tls/private/self.key", []byte("not read"))
	write(t, root, "/etc/pki/tls/certs/readme.txt", web)         // not a certificate name
	write(t, root, "/etc/letsencrypt/live/site/cert.pem", other) // the same certificate as mail.pem
	write(t, root, "/etc/letsencrypt/live/site/privkey.pem", []byte("not read"))
	write(t, root, "/etc/letsencrypt/live/site/fullchain.pem", append(append([]byte{}, other...), ca...))
	// A CA bundle is left alone, however many certificates it has.
	bundle := []byte{}
	for i := 0; i < bundleSize+1; i++ {
		bundle = append(bundle, certPEM(t, "Bundled CA", false)...)
	}
	write(t, root, "/etc/pki/tls/certs/ca-bundle.crt", bundle)

	result := ReadFiles(root, nil)
	got := map[string]Own{}
	for _, own := range result.Certificates {
		got[own.Certificate.Subject.CommonName] = own
	}
	if m := got["alone.example.test"]; m.Key != KeyMissing || m.Provider != "" {
		t.Errorf("no key file: %+v", m)
	}
	if len(got) != 4 || len(result.Certificates) != 4 {
		t.Fatalf("%d certificates: %v (problems %v)", len(result.Certificates), got, result.Problems)
	}
	if w := got["web.example.test"]; w.Key != KeyFile || w.Provider != "/etc/pki/tls/private/web.key" || w.Store != "/etc/pki/tls/certs/web.crt" {
		t.Errorf("web: %+v", w)
	}
	// mail.example.test is found first in /etc/pki/tls/certs, with no key
	// file there; its copy under letsencrypt has the key, and is the one listed.
	if m := got["mail.example.test"]; m.Key != KeyFile || m.Provider != "/etc/letsencrypt/live/site/privkey.pem" ||
		m.Store != "/etc/letsencrypt/live/site/cert.pem" {
		t.Errorf("mail: %+v", m)
	}
	if s := got["self.example.test"]; s.Key != KeyFile {
		t.Errorf("a CA-marked certificate with a key beside it was not listed: %+v", s)
	}
	// The CA is in the pool of issuers, not in the list.
	found := false
	for _, c := range result.Pool {
		found = found || c.Subject.CommonName == "Private CA"
	}
	if !found {
		t.Error("the CA certificate is not in the pool")
	}
	// Nothing exists in an empty root.
	if r := ReadFiles(t.TempDir(), nil); len(r.Certificates) != 0 || len(r.Problems) != 0 {
		t.Errorf("empty root: %+v", r)
	}
}

// A certificate in Let's Encrypt's layout has its key next to it.
func TestLetsEncryptKey(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/letsencrypt/live/site/cert.pem", certPEM(t, "le.example.test", false))
	write(t, root, "/etc/letsencrypt/live/site/privkey.pem", []byte("not read"))
	result := ReadFiles(root, nil)
	if len(result.Certificates) != 1 || result.Certificates[0].Key != KeyFile ||
		result.Certificates[0].Provider != "/etc/letsencrypt/live/site/privkey.pem" {
		t.Errorf("%+v", result.Certificates)
	}
}

// TestKubernetesNodeFolders: the certificates a Kubernetes node keeps in its
// own folders are the machine's, with the key beside them or in the same file.
func TestKubernetesNodeFolders(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/kubernetes/pki/apiserver.crt", certPEM(t, "kube-apiserver", false))
	write(t, root, "/etc/kubernetes/pki/apiserver.key", []byte("not read"))
	write(t, root, "/etc/kubernetes/pki/etcd/server.crt", certPEM(t, "etcd-server", false))
	write(t, root, "/var/lib/kubelet/pki/kubelet-client-current.pem",
		append(certPEM(t, "system:node:worker1", false), []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")...))
	write(t, root, "/var/lib/rancher/k3s/server/tls/client-admin.crt", certPEM(t, "k3s-admin", false))
	write(t, root, "/var/lib/rancher/k3s/server/tls/client-admin.key", []byte("not read"))

	keys := map[string]string{}
	for _, own := range ReadFiles(root, nil).Certificates {
		keys[own.Certificate.Subject.CommonName] = own.Key
	}
	want := map[string]string{
		"kube-apiserver": KeyFile, "etcd-server": KeyMissing, "system:node:worker1": KeyFile, "k3s-admin": KeyFile,
	}
	for name, key := range want {
		if got, found := keys[name]; !found || got != key {
			t.Errorf("%s: key %q (found %v), want %q", name, got, found, key)
		}
	}
}

// What is said of files that cannot be read, and of keys a service names.
func TestFilesAndKeysProblems(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ssl/certs/bad.crt", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	write(t, root, "/etc/ssl/certs/plain.cer", certPEM(t, "plain.example.test", false))
	write(t, root, "/etc/ssl/private/plain.pem", []byte("not read")) // a key by the certificate's name in the key folder
	// A chain whose issuer is not marked as a CA: it is still an issuer.
	write(t, root, "/etc/ssl/certs/chain.pem", append(certPEM(t, "leaf.example.test", false), certPEM(t, "Old CA", false)...))
	if err := os.MkdirAll(filepath.Join(root, "/etc/ssl/certs/folder.pem"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The key nginx names is not there. Apache names the right one for the same
	// certificate, and that is the one shown.
	write(t, root, "/srv/web.pem", certPEM(t, "web.example.test", false))
	write(t, root, "/etc/nginx/nginx.conf", []byte("ssl_certificate /srv/web.pem;\nssl_certificate_key /srv/gone.key;\n"))
	write(t, root, "/etc/httpd/conf/httpd.conf", []byte("SSLCertificateFile /srv/web.pem\nSSLCertificateKeyFile /srv/web.key\n"))
	write(t, root, "/srv/web.key", []byte("not read"))

	result := ReadFiles(root, nil)
	problems := strings.Join(result.Problems, "\n")
	for _, want := range []string{"a certificate in /etc/ssl/certs/bad.crt could not be read", "names the key file /srv/gone.key, which does not exist"} {
		if !strings.Contains(problems, want) {
			t.Errorf("not said: %q in %q", want, problems)
		}
	}
	if len(result.Problems) != 2 {
		t.Errorf("problems: %q", problems)
	}
	got := map[string]Own{}
	for _, own := range result.Certificates {
		got[own.Certificate.Subject.CommonName] = own
	}
	if p := got["plain.example.test"]; p.Key != KeyFile || p.Provider != "/etc/ssl/private/plain.pem" {
		t.Errorf("a key in the key folder: %+v", p)
	}
	if w := got["web.example.test"]; w.Key != KeyFile || w.Provider != "/srv/web.key" || len(w.Services) != 2 {
		t.Errorf("one certificate, two services: %+v", w)
	}
	issuers := []string{}
	for _, c := range result.Pool {
		issuers = append(issuers, c.Subject.CommonName)
	}
	if !strings.Contains(strings.Join(issuers, ","), "Old CA") || strings.Contains(strings.Join(issuers, ","), "plain") {
		t.Errorf("issuers: %v", issuers)
	}
}

// certDER is certPEM's certificate in DER.
func certDER(t testing.TB, name string) []byte {
	t.Helper()
	block, _ := pem.Decode(certPEM(t, name, true))
	return block.Bytes
}
