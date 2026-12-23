package certread

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// More test keystores, made like those in pkcs12password_test.go with
// throwaway keys and the password "changeit":
//
//	java-hmac-HASH-aesN.p12: Java 21's keytool, one trusted certificate, each
//	  with another of the ways it can encrypt (keystore.pkcs12.
//	  certProtectionAlgorithm in java.security);
//	openssl-aes192.p12: OpenSSL 3.5, one certificate and no key;
//	java-plain.p12: keytool with certProtectionAlgorithm=NONE: a private key
//	  with its certificate (own.example.com), and a trusted certificate;
//	java.jks: the same two in Java's older format;
//	java-secret-key.jceks: a trusted certificate, then an AES key.

func contentsOf(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// names gives the certificates' common names, in order.
func names(certificates []*x509.Certificate) string {
	list := []string{}
	for _, c := range certificates {
		list = append(list, strings.TrimSuffix(c.Subject.CommonName, ".example.com"))
	}
	return strings.Join(list, " ")
}

// Every way of encrypting that is understood opens with the password.
func TestEachEncryptionOpens(t *testing.T) {
	for _, name := range []string{"java-hmac-sha1-aes128.p12", "java-hmac-sha224-aes256.p12", "java-hmac-sha384-aes128.p12",
		"java-hmac-sha512-aes256.p12", "openssl-aes192.p12"} {
		data := contentsOf(t, name)
		store, err := ReadKeystoreWithPassword(data, "changeit")
		if err != nil || names(store.Certificates) != "trusted" || store.PrivateKeys != 0 || store.Format != "PKCS #12" {
			t.Errorf("%s: %+v, %v", name, store, err)
		}
		if _, err := ReadKeystoreWithPassword(data, "wrong"); !errors.Is(err, ErrWrongPassword) {
			t.Errorf("%s with a wrong password: %v", name, err)
		}
	}
}

// The inventory lists every certificate of a keystore; a trust store only
// those marked trusted, as a private key's chain is not trusted by being there.
func TestKeystoreContents(t *testing.T) {
	for _, test := range []struct {
		file, format, all, trusted string
		keys                       int
	}{
		{"java-plain.p12", "PKCS #12", "trusted own", "trusted", 1},
		{"java.jks", "JKS", "trusted own", "trusted", 1},
	} {
		data := contentsOf(t, test.file)
		store, err := ReadKeystore(data)
		if err != nil || store.Format != test.format || names(store.Certificates) != test.all || store.PrivateKeys != test.keys {
			t.Errorf("%s: %s [%s], %d keys, %v", test.file, store.Format, names(store.Certificates), store.PrivateKeys, err)
		}
		trusted, format, err := ParseKeystore(data)
		if err != nil || format != test.format || names(trusted) != test.trusted {
			t.Errorf("%s as a trust store: %s [%s], %v", test.file, format, names(trusted), err)
		}
	}
}

// A secret key in a JCEKS store cannot be passed over, so what was read before
// it is given with an error that says the rest was not read.
func TestSecretKeyEndsTheReading(t *testing.T) {
	store, err := ReadKeystore(contentsOf(t, "java-secret-key.jceks"))
	if err == nil || !strings.Contains(err.Error(), "the rest was not read") || store.Format != "JCEKS" || names(store.Certificates) != "trusted" {
		t.Errorf("%s [%s], %v", store.Format, names(store.Certificates), err)
	}
}

// A keystore cut short anywhere is never taken for a whole one. (The last 20
// bytes of a JKS file are its checksum, which needs the password to check.)
func TestCutShort(t *testing.T) {
	for name, tail := range map[string]int{"java.jks": 20, "java-plain.p12": 0, "openssl-aes192.p12": 0} {
		data := contentsOf(t, name)
		for length := 0; length < len(data)-tail; length++ {
			if store, err := ReadKeystore(data[:length]); err == nil {
				t.Fatalf("%s cut to %d of %d bytes was read without an error: %+v", name, length, len(data), store)
			}
			if _, _, err := ParseKeystore(data[:length]); err == nil {
				t.Fatalf("%s cut to %d of %d bytes was read as a trust store without an error", name, length, len(data))
			}
		}
	}
}

// One certificate that cannot be read is named, and the others are still
// given. Here the first byte inside each copy of one certificate is damaged,
// which leaves the keystore's own structure whole.
func TestOneBadCertificate(t *testing.T) {
	for _, name := range []string{"java.jks", "java-plain.p12"} {
		for _, damaged := range []string{"trusted", "own"} {
			data := contentsOf(t, name)
			store, _ := ReadKeystore(data)
			for _, c := range store.Certificates {
				if names([]*x509.Certificate{c}) == damaged {
					at := bytes.Index(data, c.Raw)
					data[at+4] = 0x31 // the certificate's body: a SET where a SEQUENCE belongs
				}
			}
			left := map[string]string{"trusted": "own", "own": "trusted"}[damaged]
			var partly *PartError
			store, err := ReadKeystore(data)
			if !errors.As(err, &partly) || !strings.HasPrefix(err.Error(), "1 certificate could not be read: ") || names(store.Certificates) != left {
				t.Errorf("%s with %s damaged: [%s], %v", name, damaged, names(store.Certificates), err)
			}
		}
	}
	if _, _, err := ParseKeystore([]byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 9, 0, 0, 0, 0}); err == nil || !strings.Contains(err.Error(), "version 9") {
		t.Errorf("a version that does not exist: %v", err)
	}
}

func TestNotKeystores(t *testing.T) {
	for _, data := range [][]byte{nil, {}, {0xFE, 0xED}, []byte("-----BEGIN CERTIFICATE-----")} {
		if store, err := ReadKeystore(data); err == nil || store.Format != "" {
			t.Errorf("%q: %+v, %v", data, store, err)
		}
		if _, format, err := ParseKeystore(data); err == nil || format != "unknown format" {
			t.Errorf("%q as a trust store: %s, %v", data, format, err)
		}
	}
}

// A certificate in each form a file may hold.
func TestParseCertificates(t *testing.T) {
	store, _ := ReadKeystore(contentsOf(t, "java.jks"))
	der := store.Certificates[0].Raw
	block := func(label string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der}) }
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	broken := append([]byte{}, der...)
	broken[4] = 0x31
	for name, test := range map[string]struct {
		data       []byte
		found, bad int
	}{
		"PEM":                              {block("CERTIFICATE", der), 1, 0},
		"DER":                              {der, 1, 0},
		"trusted, with settings after it":  {block("TRUSTED CERTIFICATE", join(der, []byte{0x30, 0})), 1, 0},
		"text, a key and two certificates": {join([]byte("Bag\n"), block("PRIVATE KEY", []byte{1}), block("CERTIFICATE", der), block("CERTIFICATE", der)), 2, 0},
		"a broken one between two":         {join(block("CERTIFICATE", der), block("CERTIFICATE", broken), block("CERTIFICATE", der)), 2, 1},
		"broken DER":                       {broken, 0, 0},
		"text":                             {[]byte("hello"), 0, 0},
		"nothing":                          {nil, 0, 0},
	} {
		found, bad := ParseCertificates(test.data)
		if len(found) != test.found || bad != test.bad {
			t.Errorf("%s: %d found, %d bad", name, len(found), bad)
		}
	}
	if !LooksLikeCertificate(der) {
		t.Error("a certificate does not look like one")
	}
	if !LooksLikeCertificate(der[:len(der)-1]) {
		t.Error("a certificate cut short does not look like one")
	}
	public, _ := x509.MarshalPKIXPublicKey(store.Certificates[0].PublicKey)
	for name, data := range map[string][]byte{"a public key": public, "a keystore": contentsOf(t, "java-plain.p12"),
		"nothing": nil, "a length and no more": {0x30, 0x82}, "an empty sequence": {0x30, 0}} {
		if LooksLikeCertificate(data) {
			t.Errorf("%s looks like a certificate", name)
		}
	}
}

// A Windows store's Blob is a list of properties: ID, reserved, length, data.
func TestBlobProperties(t *testing.T) {
	property := func(id, length byte, data string) string {
		return string([]byte{id, 0, 0, 0, 1, 0, 0, 0, length, 0, 0, 0}) + data
	}
	whole := property(11, 6, "a\x00b\x00") + "\x00\x00" + property(32, 3, "DER") + property(2, 0, "")
	got := BlobProperties([]byte(whole))
	if len(got) != 3 || string(got[PropCertificate]) != "DER" || FriendlyName(got) != "ab" {
		t.Errorf("%v", got)
	}
	// A length past the end: what came before is kept.
	if got := BlobProperties([]byte(property(32, 3, "DER") + property(11, 9, "short"))); len(got) != 1 || string(got[PropCertificate]) != "DER" {
		t.Errorf("damaged: %v", got)
	}
	if FriendlyName(nil) != "" {
		t.Error("a name from nothing")
	}
}
