package certificates

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// What each kind of file found by the disk search is said to hold.
func TestReadDiskFile(t *testing.T) {
	keystore := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("..", "certread", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	one := certPEM(t, "one", false)
	block, _ := pem.Decode(one)
	broken := append([]byte{}, block.Bytes...)
	broken[4] = 0x31 // the certificate's body is no longer a SEQUENCE
	brokenPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: broken})
	key := []byte("-----BEGIN PRIVATE KEY-----\nMIIsecret\n-----END PRIVATE KEY-----\n")
	const damaged = "1 certificate in it (damaged, or in a form that is not allowed)"

	twoList, err := os.ReadFile(filepath.Join("testdata", "two.p7b"))
	if err != nil {
		t.Fatal(err)
	}
	// PKCS #7 lists, put together by hand: der wraps parts in a tag.
	der := func(tag int, class int, parts ...[]byte) []byte {
		data, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: join(parts...)})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	sequence := func(parts ...[]byte) []byte { return der(asn1.TagSequence, asn1.ClassUniversal, parts...) }
	signedData, plainData := []byte{6, 9, 42, 0x86, 0x48, 0x86, 0xf7, 13, 1, 7, 2}, []byte{6, 9, 42, 0x86, 0x48, 0x86, 0xf7, 13, 1, 7, 1}
	version, digests, signers := []byte{2, 1, 1}, []byte{0x31, 0}, []byte{0x31, 0}
	message := func(signed []byte) []byte { return sequence(signedData, der(0, asn1.ClassContextSpecific, signed)) }
	list := func(certificates ...[]byte) []byte {
		return message(sequence(version, digests, sequence(plainData), der(0, asn1.ClassContextSpecific, certificates...), der(1, asn1.ClassContextSpecific), signers))
	}
	shortList := message(sequence(version, digests))
	// A Bouncy Castle FIPS keystore's outside: PBES2, what it encrypts, a check.
	bcfks := sequence(sequence(sequence([]byte{6, 9, 42, 0x86, 0x48, 0x86, 0xf7, 13, 1, 5, 13}, sequence()), []byte{4, 2, 1, 2}), sequence())

	for _, test := range []struct {
		name, file         string
		data               []byte
		format             string // "" for ErrNotCertificateFile
		certificates, keys int
		unread             string // the start of Unread
		bundle, encrypted  bool
	}{
		{name: "PEM", file: "a.pem", data: one, format: "PEM", certificates: 1},
		{name: "a key before and after", file: "a.pem", data: join(key, one, key), format: "PEM", certificates: 1, keys: 2},
		{name: "Windows line ends, no last line end", file: "a.crt", data: bytes.TrimSpace(bytes.ReplaceAll(one, []byte("\n"), []byte("\r\n"))),
			format: "PEM", certificates: 1},
		{name: "trusted", file: "a.crt", data: bytes.ReplaceAll(one, []byte(" CERTIFICATE"), []byte(" TRUSTED CERTIFICATE")), format: "PEM", certificates: 1},
		{name: "20 certificates", file: "a.pem", data: bytes.Repeat(one, 20), format: "PEM", certificates: 20},
		{name: "21 certificates", file: "a.pem", data: bytes.Repeat(one, 21), format: "PEM", bundle: true},
		{name: "one of two broken", file: "a.pem", data: join(brokenPEM, one), format: "PEM", certificates: 1, unread: damaged},
		{name: "no END line", file: "a.crt", data: one[:len(one)-30], format: "PEM", unread: damaged},
		{name: "a broken one with a key", file: "a.pem", data: join(key, brokenPEM), format: "PEM", keys: 1, unread: damaged},
		{name: "DER", file: "a.der", data: block.Bytes, format: "DER", certificates: 1},
		{name: "broken DER", file: "a.cer", data: block.Bytes[:len(block.Bytes)-1], format: "DER", unread: "the certificate (damaged"},
		{name: "DER, not a certificate", file: "a.der", data: []byte{0x30, 3, 2, 1, 0}},
		{name: "text that starts with 0", file: "a.pem", data: join([]byte("0 s:CN=one\n"), one), format: "PEM", certificates: 1},
		{name: "a key alone", file: "a.pem", data: key},
		{name: "text", file: "a.pem", data: []byte("hello\n")},
		{name: "empty", file: "a.pem"},
		{name: "over the largest size", file: "a.pem", data: join(one, bytes.Repeat([]byte("\n"), maxFile))},
		{name: "JKS", file: "a.jks", data: keystore("java.jks"), format: "JKS", certificates: 2, keys: 1},
		{name: "PKCS #12", file: "a.PFX", data: keystore("java-plain.p12"), format: "PKCS #12", certificates: 2, keys: 1},
		{name: "encrypted", file: "a.p12", data: keystore("java-aes.p12"), format: "PKCS #12", keys: 2, encrypted: true},
		{name: "a secret key", file: "a.keystore", data: keystore("java-secret-key.jceks"), format: "JCEKS", certificates: 1, unread: "entry 2 is a secret key"},
		{name: "a keystore cut short", file: "a.jks", data: keystore("java.jks")[:100], format: "JKS", keys: 1, unread: "the file ends too early"},
		{name: "PKCS #12 cut short", file: "a.p12", data: keystore("java-plain.p12")[:300], format: "PKCS #12", unread: "the file is damaged"},
		{name: "Java's other endings", file: "client.TrustStore", data: keystore("java.jks"), format: "JKS", certificates: 2, keys: 1},
		{name: "JCEKS by its ending", file: "a.jceks", data: keystore("java-secret-key.jceks"), format: "JCEKS", certificates: 1, unread: "entry 2 is a secret key"},
		{name: "BCFKS", file: "a.bcfks", data: bcfks, format: "BCFKS", encrypted: true},
		{name: "PKCS #7", file: "a.p7b", data: list(block.Bytes, block.Bytes), format: "PKCS #7", certificates: 2},
		{name: "PKCS #7 made by OpenSSL", file: "a.p7b", data: twoList, format: "PKCS #7", certificates: 2},
		{name: "PKCS #7 in a .cer", file: "a.cer", data: list(block.Bytes), format: "PKCS #7", certificates: 1},
		{name: "PKCS #7 as text", file: "a.p7c", data: pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: list(block.Bytes)}), format: "PKCS #7", certificates: 1},
		{name: "a key and PKCS #7", file: "a.pem", data: join(key, pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: list(block.Bytes)})), format: "PKCS #7", certificates: 1, keys: 1},
		{name: "PKCS #7, one broken", file: "a.p7b", data: list(broken, block.Bytes), format: "PKCS #7", certificates: 1, unread: damaged},
		{name: "PKCS #7, many", file: "a.p7b", data: list(slices.Repeat([][]byte{block.Bytes}, 21)...), format: "PKCS #7", bundle: true},
		{name: "PKCS #7 with none", file: "a.p7b", data: list()},
		{name: "PKCS #7 cut short inside", file: "a.p7b", data: shortList, format: "PKCS #7", unread: "expected at least 3"},
		{name: "no keystore", file: "a.keystore", data: []byte("storePassword=x\n")},
	} {
		path := filepath.Join(t.TempDir(), test.file)
		if err := os.WriteFile(path, test.data, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadDiskFile(path)
		if (test.format == "") != errors.Is(err, ErrNotCertificateFile) || test.format != "" && err != nil {
			t.Errorf("%s: error %v", test.name, err)
		}
		if got.Format != test.format || len(got.Certificates) != test.certificates || got.PrivateKeys != test.keys ||
			got.Bundle != test.bundle || got.Encrypted != test.encrypted ||
			!strings.HasPrefix(got.Unread, test.unread) || (got.Unread == "") != (test.unread == "") {
			t.Errorf("%s: %+v", test.name, got)
		}
	}
	if _, err := ReadDiskFile(filepath.Join(t.TempDir(), "missing.pem")); !os.IsNotExist(err) {
		t.Errorf("a missing file: %v", err)
	}
	if _, err := ReadDiskFile(t.TempDir()); err == nil {
		t.Error("a folder was read")
	}
}
