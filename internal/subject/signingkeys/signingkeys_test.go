package signingkeys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The test keyrings were made with gpg 2.4 in a throwaway home folder:
//
//	rsa-with-subkeys.gpg: an RSA-3072 primary key that only certifies,
//	  with an RSA-2048 signing subkey and an RSA-2048 encryption subkey
//	  (left out: it cannot sign);
//	expired-and-revoked.asc: an Ed25519 key made with the clock set to
//	  2020 and a one-year life (expired 2020-12-31), and a P-256 key with
//	  its revocation imported.

func readTestFile(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReadBinaryKeyring(t *testing.T) {
	keys, err := ReadKeyring(readTestFile(t, "rsa-with-subkeys.gpg"))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("want the primary key and its signing subkey, got %+v", keys)
	}
	primary, sub := keys[0], keys[1]
	if primary.Algorithm != "RSA" || primary.Bits != 3072 || primary.Subkey || primary.CanSign ||
		primary.KeyID != "FE235FDF012D0207" || primary.UserID != "Test Packages <rsa@example.test>" || primary.Version != 4 {
		t.Errorf("primary: %+v", primary)
	}
	if sub.Algorithm != "RSA" || sub.Bits != 2048 || !sub.Subkey || !sub.CanSign || sub.KeyID != "7FCA1369BB2BDF22" ||
		sub.Primary != primary.Fingerprint || sub.UserID != primary.UserID || !sub.Expires.IsZero() {
		t.Errorf("subkey: %+v", sub)
	}
}

func TestReadArmouredKeyring(t *testing.T) {
	keys, err := ReadKeyring(readTestFile(t, "expired-and-revoked.asc"))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("keys: %+v", keys)
	}
	byName := map[string]OpenPGPKey{}
	for _, k := range keys {
		byName[k.Algorithm] = k
	}
	ed := byName["Ed25519"]
	if ed.Bits != 256 || ed.KeyID != "2464E11C97D41334" || ed.Expires.Format("2006-01-02") != "2020-12-31" || ed.Revoked || !ed.CanSign {
		t.Errorf("Ed25519: %+v", ed)
	}
	p256 := byName["ECDSA"]
	if p256.Curve != "P-256" || p256.Bits != 256 || !p256.Revoked || !p256.Expires.IsZero() {
		t.Errorf("P-256: %+v", p256)
	}
}

// newPacket writes a packet in the new format, with a one-, two- or
// five-byte length as its size needs.
func newPacket(tag int, body []byte) []byte {
	header := []byte{0xc0 | byte(tag)}
	switch n := len(body); {
	case n < 192:
		header = append(header, byte(n))
	case n < 8384:
		n -= 192
		header = append(header, byte(n>>8)+192, byte(n))
	default:
		header = append(header, 255, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(header, body...)
}

// v6Key writes a version 6 key packet for an algorithm, with key
// material of the given size (its bytes do not matter here).
func v6Key(tag, algorithm, size int) []byte {
	body := []byte{6, 0x67, 0, 0, 0, byte(algorithm)} // created 2024-12
	body = binary.BigEndian.AppendUint32(body, uint32(size))
	return newPacket(tag, append(body, make([]byte, size)...))
}

func TestPostQuantumKeys(t *testing.T) {
	// A composite ML-DSA-65+Ed25519 primary key (material: 32 + 1952
	// bytes), its SLH-DSA signing subkey, and an ML-KEM encryption subkey
	// that is left out.
	data := v6Key(tagPublicKey, 30, 32+1952)
	data = append(data, newPacket(tagUserID, []byte("PQ Packages <pq@example.test>"))...)
	data = append(data, v6Key(tagSubkey, 32, 32)...)
	data = append(data, v6Key(tagSubkey, 35, 32+1184)...)
	keys, err := ReadKeyring(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("keys: %+v", keys)
	}
	if k := keys[0]; k.Algorithm != "ML-DSA-65+Ed25519" || k.Version != 6 || len(k.Fingerprint) != 64 ||
		k.KeyID != k.Fingerprint[:16] || k.UserID != "PQ Packages <pq@example.test>" {
		t.Errorf("primary: %+v", k)
	}
	if k := keys[1]; k.Algorithm != "SLH-DSA-SHAKE-128s" || !k.Subkey || !k.CanSign {
		t.Errorf("subkey: %+v", k)
	}
}

func TestKeyboxIsRefused(t *testing.T) {
	keybox := append(make([]byte, 8), []byte("KBXf")...)
	if _, err := ReadKeyring(append(keybox, make([]byte, 20)...)); err != ErrKeybox {
		t.Errorf("got %v", err)
	}
}

// write puts a file under root, making its folders.
func write(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAptKeyrings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/apt/sources.list", `# the main archive
deb http://deb.debian.org/debian trixie main
deb-src http://deb.debian.org/debian trixie main
deb [arch=amd64 signed-by=/usr/share/keyrings/vendor.gpg] https://vendor.example/apt stable main
`)
	write(t, root, "etc/apt/sources.list.d/other.list", "deb [ signed-by=/usr/share/keyrings/vendor.gpg ] https://vendor.example/apt testing main\n")
	write(t, root, "etc/apt/sources.list.d/debian.sources", `Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie-backports
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp

Types: deb
URIs: https://off.example/apt
Suites: stable
Enabled: no
Signed-By: /usr/share/keyrings/off.gpg

Types: deb
URIs: https://inline.example/apt
Suites: stable
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 mDMEZ...
 -----END PGP PUBLIC KEY BLOCK-----
`)
	write(t, root, "etc/apt/trusted.gpg.d/debian-archive-trixie-stable.asc", "key")
	write(t, root, "etc/apt/trusted.gpg.d/notes.txt", "not a keyring")

	got := map[string]Keyring{}
	keyrings, _ := AptKeyrings(root)
	for _, k := range keyrings {
		got[k.Path] = k
	}
	if len(got) != 4 {
		t.Errorf("keyrings: %+v", got)
	}
	if k := got["/usr/share/keyrings/vendor.gpg"]; strings.Join(k.Repositories, ",") != "https://vendor.example/apt stable,https://vendor.example/apt testing" {
		t.Errorf("vendor.gpg: %+v", k)
	}
	if k := got["/usr/share/keyrings/debian-archive-keyring.pgp"]; strings.Join(k.Repositories, ",") != "http://deb.debian.org/debian trixie-backports" {
		t.Errorf("debian-archive-keyring.pgp: %+v", k)
	}
	if k := got["key written in /etc/apt/sources.list.d/debian.sources"]; !bytes.Contains(k.Inline, []byte("\n\nmDMEZ...")) {
		t.Errorf("inline key: %q", k.Inline)
	}
	if k := got["/etc/apt/trusted.gpg.d/debian-archive-trixie-stable.asc"]; !k.AllRepositories ||
		strings.Join(k.Repositories, ",") != "http://deb.debian.org/debian trixie" {
		t.Errorf("global keyring: %+v", k)
	}
}

func TestRPMKeyrings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/os-release", "NAME=\"AlmaLinux\"\nVERSION_ID=\"10.0\"\n")
	write(t, root, "etc/yum.repos.d/almalinux.repo", `[baseos]
name=AlmaLinux $releasever - BaseOS
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-$releasever_major
enabled=1

[extras]
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10,
  file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Extra
  https://example.test/KEY

[off]
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Off
enabled=0
`)
	for _, name := range []string{"RPM-GPG-KEY-AlmaLinux-10", "RPM-GPG-KEY-Extra", "RPM-GPG-KEY-Off"} {
		write(t, root, "etc/pki/rpm-gpg/"+name, "key")
	}
	keyrings, _ := RPMKeyrings(root)
	if len(keyrings) != 2 || keyrings[0].Path != "/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10" ||
		strings.Join(keyrings[0].Repositories, ",") != "baseos,extras" || keyrings[1].Path != "/etc/pki/rpm-gpg/RPM-GPG-KEY-Extra" {
		t.Errorf("keyrings: %+v", keyrings)
	}
}

func TestPkgKeyrings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/pkg/FreeBSD.conf", `FreeBSD-ports: {
  url: "pkg+https://pkg.FreeBSD.org/${ABI}/quarterly",
  signature_type: "fingerprints",
  fingerprints: "/usr/share/keys/pkg",
  enabled: yes
}
FreeBSD-base: {
  signature_type: "fingerprints",
  fingerprints: "/usr/share/keys/pkgbase-${VERSION_MAJOR}",
  enabled: no
}
`)
	write(t, root, "usr/local/etc/pkg/repos/local.conf", `FreeBSD-base: { enabled: yes }
mine: {
  url: "file:///srv/repo",
  signature_type: "pubkey",
  pubkey: "/usr/local/etc/ssl/repo.pub"
}
unchecked: {
  url: "http://example.test/repo"
}
`)
	write(t, root, "usr/share/keys/pkg/trusted/pkg.freebsd.org.2013102301", "function: \"sha256\"\nfingerprint: \"b0170035\"\n")
	write(t, root, "usr/share/keys/pkg/trusted/old", "function: \"sha256\"\nfingerprint: \"0123\"\n")
	write(t, root, "usr/share/keys/pkg/revoked/old", "function: \"sha256\"\nfingerprint: \"0123\"\n")
	write(t, root, "usr/share/keys/pkgbase-15/trusted/awskms-15", "function: \"sha256\"\nfingerprint: \"1d7b45d2\"\n")

	result := PkgKeyrings(root, "15.1-RELEASE")
	got := []string{}
	for _, k := range result.Keyrings {
		got = append(got, k.Path+"="+k.Fingerprint+"/"+strings.Join(k.Repositories, ","))
	}
	want := "/usr/local/etc/ssl/repo.pub=/mine;" +
		"/usr/share/keys/pkg/trusted/pkg.freebsd.org.2013102301=b0170035/FreeBSD-ports;" +
		"/usr/share/keys/pkgbase-15/trusted/awskms-15=1d7b45d2/FreeBSD-base"
	if strings.Join(got, ";") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, ";"), want)
	}
	if strings.Join(result.Unsigned, ",") != "unchecked" {
		t.Errorf("unsigned: %v", result.Unsigned)
	}
}

func TestReadPEMPublicKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	algorithm, bits, curve, err := ReadPEMPublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil || algorithm != "ECDSA" || bits != 384 || curve != "P-384" {
		t.Errorf("got %s %d %s %v", algorithm, bits, curve, err)
	}
}

// signatureList writes one EFI signature list of entries of one type.
func signatureList(kind [16]byte, owner [16]byte, entries ...[]byte) []byte {
	size := 16 + len(entries[0])
	list := append([]byte{}, kind[:]...)
	list = binary.LittleEndian.AppendUint32(list, uint32(28+size*len(entries)))
	list = binary.LittleEndian.AppendUint32(list, 0)
	list = binary.LittleEndian.AppendUint32(list, uint32(size))
	for _, entry := range entries {
		list = append(list, owner[:]...)
		list = append(list, entry...)
	}
	return list
}

// The GUIDs as stored (the first three parts little-endian).
var (
	x509GUID      = [16]byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}
	sha256GUID    = [16]byte{0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28}
	microsoftGUID = [16]byte{0xbd, 0x9a, 0xfa, 0x77, 0x59, 0x03, 0x32, 0x4d, 0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b}
)

// testCertificate makes a self-signed P-256 certificate.
func testCertificate(t testing.TB, name string, notAfter time.Time) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: notAfter.AddDate(-10, 0, 0), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParseSignatureLists(t *testing.T) {
	certificate := testCertificate(t, "Test UEFI CA", time.Now().AddDate(1, 0, 0))
	data := signatureList(x509GUID, microsoftGUID, certificate)
	data = append(data, signatureList(sha256GUID, [16]byte{1}, make([]byte, 32), make([]byte, 32))...)
	entries, err := ParseSignatureLists(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || entries[0].Kind != "X.509" || entries[0].Owner != "Microsoft" ||
		!bytes.Equal(entries[0].Data, certificate) || entries[1].Kind != "SHA-256" || entries[2].Owner != "00000001-0000-0000-0000-000000000000" {
		t.Errorf("entries: %+v", entries)
	}
	if _, err := ParseSignatureLists(data[:40]); err == nil {
		t.Error("a list cut short should be an error")
	}
}

// Sizes that do not fit are an error, and what came before them is kept.
func TestDamagedSignatureLists(t *testing.T) {
	good := signatureList(sha256GUID, [16]byte{1}, make([]byte, 32))
	damaged := func(at int, value uint32) []byte {
		list := bytes.Clone(good)
		binary.LittleEndian.PutUint32(list[at:], value)
		return append(bytes.Clone(good), list...)
	}
	for what, data := range map[string][]byte{
		"list smaller than its head":    damaged(16, 27),
		"list larger than the data":     damaged(16, uint32(len(good)+1)),
		"list of the largest size":      damaged(16, 0xffffffff),
		"header larger than the list":   damaged(20, uint32(len(good)-27)),
		"header of the largest size":    damaged(20, 0xffffffff),
		"entry with only an owner":      damaged(24, 16),
		"entry of the largest size":     damaged(24, 0xffffffff),
		"entry larger than the list":    damaged(24, uint32(len(good)+1)),
		"a second list cut to 27 bytes": append(bytes.Clone(good), good[:27]...),
	} {
		if entries, err := ParseSignatureLists(data); err == nil || len(entries) != 1 {
			t.Errorf("%s: %d entries, %v", what, len(entries), err)
		}
	}
	// An empty list is not an error, whatever size it gives its entries.
	empty := bytes.Clone(good[:28])
	binary.LittleEndian.PutUint32(empty[16:], 28)
	if entries, err := ParseSignatureLists(append(empty, good...)); err != nil || len(entries) != 1 {
		t.Errorf("an empty list: %+v, %v", entries, err)
	}
	// A header is passed over.
	list := append(append(bytes.Clone(good[:28]), 1, 2, 3, 4), good[28:]...)
	binary.LittleEndian.PutUint32(list[16:], uint32(len(list)))
	binary.LittleEndian.PutUint32(list[20:], 4)
	if entries, err := ParseSignatureLists(list); err != nil || len(entries) != 1 || !bytes.Equal(entries[0].Data, make([]byte, 32)) {
		t.Errorf("with a header: %+v, %v", entries, err)
	}
}

// Several repositories in one file that share a key are listed in the same
// order on every run.
func TestPkgRepositoryOrder(t *testing.T) {
	root := t.TempDir()
	conf := ""
	for _, name := range []string{"e", "b", "d", "a", "c"} {
		conf += name + ": { signature_type: \"pubkey\", pubkey: \"/usr/local/etc/repo.pub\" }\n"
	}
	folder := filepath.Join(root, "usr/local/etc/pkg/repos")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "all.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		keyrings := PkgKeyrings(root, "15.0").Keyrings
		if len(keyrings) != 1 || strings.Join(keyrings[0].Repositories, " ") != "a b c d e" {
			t.Fatalf("got %+v", keyrings)
		}
	}
}
