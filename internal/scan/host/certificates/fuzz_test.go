package certificates

// Fuzz tests: they feed the reading of certificate files found on disk with
// random changes of real ones, to find input that makes it crash (a
// "panic"), hang or use too much memory. The host scan reads such files
// from anywhere on the machine, and anyone who can write a file there
// decides what is in it.
//
// "go test" runs each fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./host/certificates -run '^$' -fuzz '^FuzzCertificateFile$' -fuzztime 5m

import (
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// FuzzCertificateFile checks ReadDiskFile, as the disk search calls it.
// The file's name decides how it is read, so each input is tried under
// several names: a PEM or DER file, and a keystore.
func FuzzCertificateFile(f *testing.F) {
	certificate := certPEM(f, "fuzz.test", false)
	block, _ := pem.Decode(certificate)
	f.Add(certificate)
	f.Add(append(certPEM(f, "Fuzz CA", true), certificate...))
	f.Add(block.Bytes)
	// A PKCS #7 list, made with "openssl crl2pkcs7 -nocrl".
	if list, err := os.ReadFile(filepath.Join("testdata", "two.p7b")); err != nil {
		f.Fatal(err)
	} else {
		f.Add(list)
	}
	// And keystores and lists in BER.
	for _, name := range []string{"nss-ber.p12", "openssl-streamed.p7b"} {
		if data, err := os.ReadFile(filepath.Join("..", "certread", "testdata", name)); err != nil {
			f.Fatal(err)
		} else {
			f.Add(data)
		}
	}
	folder := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, name := range []string{"server.pem", "server.crt", "store.p12", "store.jks"} {
			path := filepath.Join(folder, name)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			ReadDiskFile(path)
		}
	})
}

// FuzzKeyLocation checks the reading of the key provider property of a
// certificate in a Windows store. It starts from two real ones.
func FuzzKeyLocation(f *testing.F) {
	for _, captured := range []string{softwareProvider, enhancedProvider} {
		data, err := hex.DecodeString(captured)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		keyLocation(data)
	})
}
