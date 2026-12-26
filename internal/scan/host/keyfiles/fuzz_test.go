package keyfiles

// Fuzz tests: they feed the reading of private key files with random
// changes of real ones, to find input that makes it crash (a "panic"),
// hang or use too much memory. The host scan reads such files from
// anywhere on the machine, and anyone who can write a file there decides
// what is in it.
//
// "go test" runs the fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run:
//
//	go test ./host/keyfiles -run '^$' -fuzz '^FuzzKeyFile$' -fuzztime 5m

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/ssh"
)

// FuzzKeyFile checks the reading of a key file in each form the host scan
// knows: PKCS #1, SEC 1 and PKCS #8 (PEM and DER), OpenSSH and PuTTY. The
// keys are made afresh each time and are of no use to anyone.
func FuzzKeyFile(f *testing.F) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	ecdsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ed25519Key, _ := ed25519.GenerateKey(rand.Reader)

	sec1, _ := x509.MarshalECPrivateKey(ecdsaKey)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(ed25519Key)
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}))
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2Vw\n"))
	f.Add(sec1)
	f.Add(withLength(withLength(withLength(nil, []byte("ssh-rsa")), []byte{1, 0, 1}), make([]byte, 256)))
	f.Add(withLength(nil, []byte("ssh-ed25519")))
	f.Add(pkcs8)
	openSSH, err := ssh.MarshalPrivateKey(ed25519Key, "fuzz")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pem.EncodeToMemory(openSSH))
	f.Add([]byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: fuzz\nPublic-Lines: 2\n" +
		"AAAAC3NzaC1lZDI1NTE5AAAAIOn0BXLkOMuTR5ypcJ2CBH5pd0LGjljm3Wv0VVJq\nPP9n\n" +
		"Private-Lines: 1\nAAAAIA==\nPrivate-MAC: 00\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxFile {
			return // Read does not open a larger file
		}
		readKey(&fileBytes{file: bytes.NewReader(data)})
		readKey(&fileBytes{file: bytes.NewReader(data), pastCertificates: true})
	})
}
