package certread

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The files in testdata were made for these tests with throwaway keys,
// both protected by the password "changeit": java-aes.p12 by Java 21's
// keytool (PBES2 with AES-256 and HMAC-SHA256, two certificates) and
// openssl-3des.p12 by OpenSSL's legacy triple DES method (one certificate).

func readTestStore(t *testing.T, name, password string) (Keystore, error) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return ReadKeystoreWithPassword(data, password)
}

func TestKeystoreOpensWithPassword(t *testing.T) {
	for name, want := range map[string][]string{
		"java-aes.p12":     {"shop.example.com", "blog.example.com"},
		"openssl-3des.p12": {"legacy.example.com"},
	} {
		store, err := readTestStore(t, name, "changeit")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(store.Certificates) != len(want) || store.PrivateKeys != len(want) {
			t.Fatalf("%s: %d certificates, %d keys", name, len(store.Certificates), store.PrivateKeys)
		}
		for i, c := range store.Certificates {
			if c.Subject.CommonName != want[i] && len(want) == 1 {
				t.Errorf("%s: got %s", name, c.Subject.CommonName)
			}
		}
	}
}

func TestKeystoreWithoutPasswordIsNotOpened(t *testing.T) {
	for _, name := range []string{"java-aes.p12", "openssl-3des.p12"} {
		if _, err := readTestStore(t, name, ""); !errors.Is(err, ErrEncrypted) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeystoreWrongPassword(t *testing.T) {
	for _, name := range []string{"java-aes.p12", "openssl-3des.p12"} {
		for _, password := range []string{"changeit2", "Changeit", "x"} {
			store, err := readTestStore(t, name, password)
			if !errors.Is(err, ErrWrongPassword) || len(store.Certificates) != 0 {
				t.Errorf("%s with %q: %v, %d certificates", name, password, err, len(store.Certificates))
			}
		}
	}
}

func TestPKCS12DeriveDependsOnPassword(t *testing.T) {
	// The OpenSSL file above is the real check of the derivation (it only
	// opens if the key and vector are right); this checks the shape.
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	a := pkcs12Derive(salt, "smeg", 1, 1, 24)
	if len(a) != 24 || string(a) != string(pkcs12Derive(salt, "smeg", 1, 1, 24)) || string(a) == string(pkcs12Derive(salt, "smeh", 1, 1, 24)) {
		t.Error("derive is not stable")
	}
}

func FuzzKeystoreWithPassword(f *testing.F) {
	for _, name := range []string{"java-aes.p12", "openssl-3des.p12"} {
		if data, err := os.ReadFile(filepath.Join("testdata", name)); err == nil {
			f.Add(data, "changeit")
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, password string) {
		ReadKeystoreWithPassword(data, password) // must not panic or hang
	})
}
