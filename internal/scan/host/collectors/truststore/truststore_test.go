package truststore

import (
	"bytes"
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
	"testing/iotest"
	"time"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// newRoot makes a self-signed P-256 root certificate (DER).
func newRoot(t testing.TB, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// asPEM writes certificates as PEM blocks of the given type.
func asPEM(blockType string, ders ...[]byte) string {
	text := ""
	for _, der := range ders {
		text += string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}))
	}
	return text
}

// put writes a sample file under root.
func put(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseCertificates(t *testing.T) {
	a, b := newRoot(t, "A"), newRoot(t, "B")

	// Red Hat's "TRUSTED CERTIFICATE": the certificate followed by its
	// trust settings (here a made-up SEQUENCE), which must be ignored.
	trusted := append(append([]byte{}, b...), 0x30, 0x03, 0x06, 0x01, 0x00)
	text := "comment\n" + asPEM("CERTIFICATE", a) + asPEM("TRUSTED CERTIFICATE", trusted) +
		asPEM("CERTIFICATE", []byte{0x30, 0x00}) + asPEM("PRIVATE KEY", []byte{1})
	certificates, bad := certread.ParseCertificates([]byte(text))
	if len(certificates) != 2 || bad != 1 || certificates[0].Subject.CommonName != "A" || certificates[1].Subject.CommonName != "B" {
		t.Fatalf("got %d certificates, %d bad", len(certificates), bad)
	}

	// A DER file holds one certificate; other files hold none.
	if certificates, _ := certread.ParseCertificates(a); len(certificates) != 1 {
		t.Error("DER certificate not read")
	}
	if certificates, _ := certread.ParseCertificates([]byte("# just a comment\n")); len(certificates) != 0 {
		t.Error("text read as a certificate")
	}
}

func TestRead(t *testing.T) {
	root := t.TempDir()
	a, b, local, pending, refused := newRoot(t, "A"), newRoot(t, "B"), newRoot(t, "Local"), newRoot(t, "Pending"), newRoot(t, "Refused")

	// Debian's layout: the bundle, and OPENSSLDIR /usr/lib/ssl whose
	// cert.pem is the bundle and whose certs/ folder holds the same
	// certificates under hash names (plus other files OpenSSL ignores).
	bundle := asPEM("CERTIFICATE", a, b, local, a) // a repeat is read once
	put(t, root, "etc/ssl/certs/ca-certificates.crt", bundle)
	put(t, root, "usr/lib/ssl/cert.pem", bundle)
	put(t, root, "usr/lib/ssl/certs/0a1b2c3d.0", asPEM("CERTIFICATE", a))
	put(t, root, "usr/lib/ssl/certs/0a1b2c3d.1", asPEM("CERTIFICATE", b))
	put(t, root, "usr/lib/ssl/certs/12345678.0", asPEM("CERTIFICATE", local))
	put(t, root, "usr/lib/ssl/certs/extra.pem", asPEM("CERTIFICATE", pending))

	// A vendor's OpenSSL with its own, different list.
	put(t, root, "opt/vendor/ssl/cert.pem", asPEM("CERTIFICATE", a))

	// Locally added CAs (one not yet in the bundle), and refused ones.
	put(t, root, "usr/local/share/ca-certificates/corp/local.crt", asPEM("CERTIFICATE", local))
	put(t, root, "usr/local/share/ca-certificates/pending.crt", string(pending)) // DER
	put(t, root, "etc/ca-certificates.conf", "mozilla/A.crt\n!mozilla/Old.crt\n!mozilla/Older.crt\n")
	put(t, root, "etc/pki/ca-trust/source/blocklist/bad.pem", asPEM("CERTIFICATE", refused))
	put(t, root, "etc/pki/trust/blocklist/worse.pem", asPEM("CERTIFICATE", newRoot(t, "SUSE's"))) // SUSE

	result := Read(root, []string{"/usr/lib/ssl", "/opt/vendor/ssl"})
	if len(result.Problems) != 0 {
		t.Errorf("problems: %v", result.Problems)
	}
	if len(result.Stores) != 2 {
		t.Fatalf("want 2 stores, got %+v", result.Stores)
	}
	system := result.Stores[0]
	if system.Kind != KindSystem || system.Path != "/etc/ssl/certs/ca-certificates.crt" || len(system.Certificates) != 3 ||
		strings.Join(system.AlsoAt, ",") != "/usr/lib/ssl/cert.pem,/usr/lib/ssl/certs" ||
		strings.Join(system.OpenSSLDirs, ",") != "/usr/lib/ssl" {
		t.Errorf("system store: %s %s %d %v %v", system.Kind, system.Path, len(system.Certificates), system.AlsoAt, system.OpenSSLDirs)
	}
	vendor := result.Stores[1]
	if vendor.Kind != KindOpenSSLFile || vendor.Path != "/opt/vendor/ssl/cert.pem" || len(vendor.Certificates) != 1 {
		t.Errorf("vendor store: %+v", vendor)
	}

	if len(result.AddedLocally) != 2 {
		t.Errorf("added locally: %v", result.AddedLocally)
	}
	for _, file := range result.AddedLocally {
		if file != "/usr/local/share/ca-certificates/corp/local.crt" && file != "/usr/local/share/ca-certificates/pending.crt" {
			t.Errorf("added from %s", file)
		}
	}
	got := []string{}
	for _, r := range result.Refused {
		got = append(got, r.Path+"="+string(rune('0'+r.Count)))
	}
	if strings.Join(got, ",") != "/etc/pki/ca-trust/source/blocklist=1,/etc/pki/trust/blocklist=1,/etc/ca-certificates.conf=2" {
		t.Errorf("refused: %v", got)
	}
	if !strings.HasSuffix(result.RefusedCAs[certread.Fingerprint(&x509.Certificate{Raw: refused})], "blocklist/bad.pem") {
		t.Errorf("refused CAs: %v", result.RefusedCAs)
	}
}

func TestReadNothing(t *testing.T) {
	result := Read(t.TempDir(), []string{"/usr/lib/ssl"})
	if len(result.Stores) != 0 || len(result.AddedLocally) != 0 || len(result.Refused) != 0 || len(result.Problems) != 0 {
		t.Errorf("got %+v", result)
	}
}

// TestGoRootList: the DER certificates one after another inside a program
// file (with a little padding between, as in Chromium's list) are found; a
// lone certificate, and bytes that only look like the start of one, are not.
func TestGoRootList(t *testing.T) {
	var program []byte
	program = append(program, []byte("program code \x30\x82\x01\x00 not a certificate ")...)
	program = append(program, newRoot(t, "alone")...) // one only: not a list
	program = append(program, []byte("more code, well over sixteen bytes of it")...)
	for _, name := range []string{"a", "b", "c", "d"} {
		program = append(program, newRoot(t, name)...)
		program = append(program, []byte("\x00\x00\x00\x00\x00\x00\x00")...) // padding
	}
	program = append(program, []byte("end \x30\x82")...)

	root := t.TempDir()
	put(t, root, "/usr/local/bin/tool", string(program))
	var read Result
	read.AddGoLists(root, []string{"/usr/local/bin/tool"})
	if len(read.Stores) != 1 || len(read.Stores[0].Certificates) != 4 {
		t.Fatalf("want one store of four certificates, got %+v", read.Stores)
	}

	// A browser's main library is far larger than the files read whole
	// elsewhere: the list in it must still be found. (Truncate makes the
	// file longer without using disk space.)
	if err := os.Truncate(filepath.Join(root, "usr/local/bin/tool"), regularfile.MaxRead+1); err != nil {
		t.Fatal(err)
	}
	read = Result{}
	read.AddChromiumLists(root, []string{"/usr/local/bin/tool"})
	if len(read.Stores) != 1 {
		t.Errorf("the list in a large program was not found")
	}
}

// TestRubyGemsCertificates: the single files of RubyGems' ssl_certs folder
// become one store, however many host folders there are.
func TestRubyGemsCertificates(t *testing.T) {
	folder := "/usr/lib/ruby/3.3.0/rubygems/ssl_certs"
	root := t.TempDir()
	paths := []string{folder + "/rubygems.org/A.pem", folder + "/rubygems.org/B.pem", folder + "/index.rubygems.org/C.pem"}
	for i, path := range paths {
		put(t, root, path, asPEM("CERTIFICATE", newRoot(t, string(rune('a'+i)))))
		if !IsRubyGemsCertificate(path) {
			t.Errorf("%s is not seen as RubyGems' certificate", path)
		}
	}
	if IsRubyGemsCertificate("/etc/ssl/certs/a.pem") || IsRubyGemsCertificate(folder+"/readme.txt") {
		t.Error("another file is taken for RubyGems'")
	}
	var read Result
	read.AddRubyGems(root, paths)
	if len(read.Stores) != 1 || len(read.Stores[0].Certificates) != 3 || read.Stores[0].Path != folder {
		t.Fatalf("want one store of three certificates at %s, got %+v", folder, read.Stores)
	}
}

// TestMarkLinks checks that another name for a store is called a link when
// it is a symbolic link to the store's file, and a copy when it is a file
// of its own with the same certificates.
func TestMarkLinks(t *testing.T) {
	root := longTempDir(t)
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc", "store.pem"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, "etc", "copy.pem"), []byte("x"), 0o644)
	os.Symlink("store.pem", filepath.Join(root, "etc", "link.pem"))
	r := &Result{Stores: []Store{{Path: "/etc/store.pem", AlsoAt: []string{"/etc/link.pem", "/etc/copy.pem"}}}}
	r.MarkLinks(root)
	if got := r.Stores[0].Links; len(got) != 1 || got[0] != "/etc/link.pem" {
		t.Errorf("links: %v", got)
	}
}

// TestSearchAcrossBlocks: a list is found whole wherever it lies against the
// joins of the pieces the file is read in, and when it is longer than them.
func TestSearchAcrossBlocks(t *testing.T) {
	var list []byte
	for _, name := range []string{"a", "b", "c", "d"} {
		list = append(list, newRoot(t, name)...)
		list = append(list, 0, 0, 0)
	}
	check := func(before, copies, block int) {
		t.Helper()
		program := append(make([]byte, before), bytes.Repeat(list, copies)...)
		found, err := searchDER(iotest.HalfReader(bytes.NewReader(program)), block)
		if err != nil || len(found) != 4*copies {
			t.Fatalf("list after %d bytes, block %d: found %d of %d, %v", before, block, len(found), 4*copies, err)
		}
	}
	join := lookAhead + 1 // the buffer's size with a block of one byte
	for before := join - len(list) - 2; before <= join+2; before += 3 {
		check(before, 1, 1)
	}
	check(100, 2*lookAhead/len(list), 1)

	if _, err := searchDER(iotest.ErrReader(os.ErrPermission), searchBlock); err == nil {
		t.Error("a file that cannot be read gave no error")
	}
}
