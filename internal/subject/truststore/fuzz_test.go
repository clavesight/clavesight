package truststore

// Fuzz tests: they feed the readers of certificate files, Java keystores,
// certificates built into programs and the Windows certificate stores with
// random changes of real ones, to find input that makes them crash (a
// "panic"), hang or use too much memory. The host scan reads such files
// from anywhere on the machine, and anyone who can write a file there
// decides what is in it.
//
// "go test" runs each fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./host/truststore -run '^$' -fuzz '^FuzzKeystore$' -fuzztime 5m

import (
	"bytes"
	"encoding/base64"
	"os"
	"testing"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
)

// FuzzKeystore checks the reading of Java keystores (JKS, JCEKS) and
// PKCS #12 files. It starts from the real ones in testdata, made by
// keytool and openssl.
func FuzzKeystore(f *testing.F) {
	entries, err := os.ReadDir("testdata")
	if err != nil {
		f.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			f.Add(readTestdata(f, entry.Name()))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		certread.ReadKeystore(data)
	})
}

// FuzzCertificateBundle checks the reading of a file of certificates (PEM
// or DER), and the search for certificates built into a program file.
func FuzzCertificateBundle(f *testing.F) {
	f.Add(readTestdata(f, "corp.crt"))
	f.Add(readTestdata(f, "pending.crt"))
	root := newRoot(f, "Fuzz Root")
	f.Add(root)
	// Two certificates one after the other, as in a program file, and
	// two PEM ones separated by a zero byte.
	f.Add(append(append([]byte("program text"), root...), root...))
	f.Add([]byte(asPEM("CERTIFICATE", root) + "\x00" + asPEM("CERTIFICATE", root)))
	f.Fuzz(func(t *testing.T, data []byte) {
		certread.ParseCertificates(data)
		searchDER(bytes.NewReader(data), 1)
		parseEmbeddedCertificates(data)
	})
}

// FuzzWindowsStore checks the reading of Windows' certificate stores, as
// kept in the registry: a certificate's Blob of properties, and Microsoft's
// list of roots (EncodedCtl).
func FuzzWindowsStore(f *testing.F) {
	g2, err := base64.StdEncoding.DecodeString(digiCertG2)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(g2, makeCTL(g2))
	f.Fuzz(func(t *testing.T, blob, ctl []byte) {
		registry := fakeRegistry{
			systemCertificates + `\AuthRoot\Certificates\DF3C24F9BFD666761B268073FE06D1CC8D4F82A4`: {"Blob": blob},
			autoUpdateKey: {"EncodedCtl": ctl, "DisallowedCertEncodedCtl": ctl},
		}
		ReadWindows(registry)
	})
}
