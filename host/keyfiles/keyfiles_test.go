package keyfiles

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ssh"
)

// countingReader counts the bytes read from it.
type countingReader struct {
	reader *bytes.Reader
	count  int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	c.count += n
	return n, err
}

// readCounting describes a key file's content and says how many of its
// bytes were read.
func readCounting(t *testing.T, content []byte) (Key, int) {
	t.Helper()
	counter := &countingReader{reader: bytes.NewReader(content)}
	key, err := readKey(&fileBytes{file: counter})
	if err != nil {
		t.Fatalf("readKey: %v", err)
	}
	return key, counter.count
}

// offsetIn gives where inner starts within whole (inner is part of it).
func offsetIn(whole, inner []byte) int {
	return cap(whole) - cap(inner)
}

// pemLimit gives how far into a PEM file reading may go without decoding
// the secret byte at DER offset secret: up to the start of the base64
// group (four characters, three bytes) that holds it.
func pemLimit(t *testing.T, file []byte, secret int) int {
	t.Helper()
	body := bytes.Index(file, []byte("-----\n")) + len("-----\n") // after the BEGIN line
	group := secret / 3 * 4                                       // base64 characters before the group
	chars := 0
	for i := body; i < len(file); i++ {
		if isBase64(file[i]) {
			if chars == group {
				return i
			}
			chars++
		}
	}
	t.Fatal("the secret is past the end of the file")
	return 0
}

// checkStopsBefore fails if reading went as far as the secret.
func checkStopsBefore(t *testing.T, read, limit int) {
	t.Helper()
	if read > limit {
		t.Errorf("read %d bytes; the secret starts at %d", read, limit)
	}
}

// skipElements reads past count DER elements of a SEQUENCE's content.
func skipElements(t *testing.T, s *cryptobyte.String, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		var element cryptobyte.String
		if !s.ReadAnyASN1Element(&element, nil) {
			t.Fatal("could not walk the DER")
		}
	}
}

// pkcs1Secret gives where RSA's private exponent d starts in a PKCS #1
// key: after the version, n and e.
func pkcs1Secret(t *testing.T, der []byte) int {
	t.Helper()
	input := cryptobyte.String(der)
	var key, d cryptobyte.String
	input.ReadASN1(&key, cbasn1.SEQUENCE)
	skipElements(t, &key, 3)
	if !key.ReadASN1(&d, cbasn1.INTEGER) {
		t.Fatal("no d")
	}
	return offsetIn(der, d)
}

// sec1Secret gives where a SEC1 EC key's private value starts.
func sec1Secret(t *testing.T, der []byte, offset int) int {
	t.Helper()
	input := cryptobyte.String(der[offset:])
	var key, secret cryptobyte.String
	input.ReadASN1(&key, cbasn1.SEQUENCE)
	skipElements(t, &key, 1)
	if !key.ReadASN1(&secret, cbasn1.OCTET_STRING) {
		t.Fatal("no private value")
	}
	return offsetIn(der, secret)
}

// pkcs8Inner gives where the key inside a PKCS #8 file starts.
func pkcs8Inner(t *testing.T, der []byte) int {
	t.Helper()
	input := cryptobyte.String(der)
	var key, inner cryptobyte.String
	input.ReadASN1(&key, cbasn1.SEQUENCE)
	skipElements(t, &key, 2)
	if !key.ReadASN1(&inner, cbasn1.OCTET_STRING) {
		t.Fatal("no key inside")
	}
	return offsetIn(der, inner)
}

func pemFile(label string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
}

func TestRSA(t *testing.T) {
	private, _ := rsa.GenerateKey(rand.Reader, 2048)

	pkcs1 := x509.MarshalPKCS1PrivateKey(private)
	file := pemFile("RSA PRIVATE KEY", pkcs1)
	key, read := readCounting(t, file)
	if key.Format != "PKCS #1" || key.Algorithm != "RSA" || key.Bits != 2048 || key.Encrypted != No {
		t.Errorf("PKCS #1 PEM: %+v", key)
	}
	checkStopsBefore(t, read, pemLimit(t, file, pkcs1Secret(t, pkcs1)))

	key, read = readCounting(t, pkcs1) // DER
	if key.Format != "PKCS #1" || key.Algorithm != "RSA" || key.Bits != 2048 {
		t.Errorf("PKCS #1 DER: %+v", key)
	}
	checkStopsBefore(t, read, pkcs1Secret(t, pkcs1))

	pkcs8, _ := x509.MarshalPKCS8PrivateKey(private)
	inner := pkcs8Inner(t, pkcs8)
	secret := inner + pkcs1Secret(t, pkcs8[inner:])
	file = pemFile("PRIVATE KEY", pkcs8)
	key, read = readCounting(t, file)
	if key.Format != "PKCS #8" || key.Algorithm != "RSA" || key.Bits != 2048 {
		t.Errorf("PKCS #8 PEM: %+v", key)
	}
	checkStopsBefore(t, read, pemLimit(t, file, secret))

	key, read = readCounting(t, pkcs8)
	if key.Format != "PKCS #8" || key.Bits != 2048 {
		t.Errorf("PKCS #8 DER: %+v", key)
	}
	checkStopsBefore(t, read, secret)
}

func TestEC(t *testing.T) {
	for _, c := range []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		name := c.Params().Name
		private, _ := ecdsa.GenerateKey(c, rand.Reader)

		sec1, _ := x509.MarshalECPrivateKey(private)
		file := pemFile("EC PRIVATE KEY", sec1)
		key, read := readCounting(t, file)
		if key.Format != "SEC1" || key.Algorithm != "ECDSA" || key.Curve != name || key.Bits != c.Params().BitSize {
			t.Errorf("%s SEC1 PEM: %+v", name, key)
		}
		checkStopsBefore(t, read, pemLimit(t, file, sec1Secret(t, sec1, 0)))

		key, read = readCounting(t, sec1)
		if key.Format != "SEC1" || key.Curve != name {
			t.Errorf("%s SEC1 DER: %+v", name, key)
		}
		checkStopsBefore(t, read, sec1Secret(t, sec1, 0))

		pkcs8, _ := x509.MarshalPKCS8PrivateKey(private)
		inner := pkcs8Inner(t, pkcs8)
		secret := sec1Secret(t, pkcs8, inner)
		file = pemFile("PRIVATE KEY", pkcs8)
		key, read = readCounting(t, file)
		if key.Format != "PKCS #8" || key.Algorithm != "ECDSA" || key.Curve != name {
			t.Errorf("%s PKCS #8: %+v", name, key)
		}
		checkStopsBefore(t, read, pemLimit(t, file, secret))
	}
}

func TestECParametersBlock(t *testing.T) {
	// As "openssl ecparam -genkey -name prime256v1" writes it.
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sec1, _ := x509.MarshalECPrivateKey(private)
	params, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	file := append(pemFile("EC PARAMETERS", params), pemFile("EC PRIVATE KEY", sec1)...)
	key, _ := readCounting(t, file)
	if key.Format != "SEC1" || key.Curve != "P-256" {
		t.Errorf("got %+v", key)
	}
}

func TestEd25519AndPostQuantum(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(private)
	file := pemFile("PRIVATE KEY", pkcs8)
	key, read := readCounting(t, file)
	if key.Format != "PKCS #8" || key.Algorithm != "Ed25519" {
		t.Errorf("Ed25519: %+v", key)
	}
	checkStopsBefore(t, read, pemLimit(t, file, pkcs8Inner(t, pkcs8)))

	// ML-DSA-65 as OpenSSL 3.5 writes it: the OID, then the seed.
	seed := make([]byte, 32)
	rand.Read(seed)
	mldsa, _ := asn1.Marshal(struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}}, seed})
	file = pemFile("PRIVATE KEY", mldsa)
	key, read = readCounting(t, file)
	if key.Algorithm != "ML-DSA-65" {
		t.Errorf("ML-DSA: %+v", key)
	}
	checkStopsBefore(t, read, pemLimit(t, file, pkcs8Inner(t, mldsa)))
}

func TestDSA(t *testing.T) {
	// OpenSSL's DSA form: version, p, q, g, y, x (x is the secret).
	random := func(bits int) *big.Int {
		n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
		return n.SetBit(n, bits-1, 1)
	}
	der, _ := asn1.Marshal(struct{ Version, P, Q, G, Y, X *big.Int }{
		big.NewInt(0), random(2048), random(256), random(2048), random(2048), random(256)})
	key, _ := readCounting(t, der)
	if key.Format != "OpenSSL DSA" || key.Algorithm != "DSA" || key.Bits != 2048 {
		t.Errorf("DSA DER: %+v", key)
	}
	key, _ = readCounting(t, pemFile("DSA PRIVATE KEY", der))
	if key.Algorithm != "DSA" || key.Bits != 2048 {
		t.Errorf("DSA PEM: %+v", key)
	}
}

func TestEncrypted(t *testing.T) {
	// Encrypted PKCS #8: only the label is needed.
	file := pemFile("ENCRYPTED PRIVATE KEY", bytes.Repeat([]byte{0x30}, 300))
	key, read := readCounting(t, file)
	if key.Format != "PKCS #8" || key.Encrypted != Yes || key.Algorithm != "" {
		t.Errorf("encrypted PKCS #8: %+v", key)
	}
	checkStopsBefore(t, read, len("-----BEGIN ENCRYPTED PRIVATE KEY-----\n")+lookahead)

	// OpenSSL's older form: headers, then the encrypted key, not read.
	text := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0011223344556677\n\n"
	key, read = readCounting(t, []byte(text+"SECRETSECRET\n-----END RSA PRIVATE KEY-----\n"))
	if key.Algorithm != "RSA" || key.Encrypted != Yes {
		t.Errorf("older encrypted form: %+v", key)
	}
	checkStopsBefore(t, read, len(text)-1)

	// A DER encrypted PKCS #8: SEQUENCE { SEQUENCE { OID...
	der, _ := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}}, []byte("ciphertext")})
	if key, _ := readCounting(t, der); key.Encrypted != Yes {
		t.Errorf("encrypted PKCS #8 DER: %+v", key)
	}
}

// openSSHSecret gives where the private part of an OpenSSH key starts: the
// magic text, three strings, the number of keys, the public key, then the
// private part's length.
func openSSHSecret(t *testing.T, der []byte) int {
	t.Helper()
	input := cryptobyte.String(der[len(openSSHMagic):])
	readString := func() {
		var length uint32
		var skipped []byte
		if !input.ReadUint32(&length) || !input.ReadBytes(&skipped, int(length)) {
			t.Fatal("could not walk the OpenSSH key")
		}
	}
	var count, privateLength uint32
	readString() // cipher
	readString() // key derivation
	readString() // its settings
	input.ReadUint32(&count)
	readString() // the public key
	if !input.ReadUint32(&privateLength) {
		t.Fatal("could not walk the OpenSSH key")
	}
	return len(der) - len(input)
}

func TestOpenSSH(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	sshPublic, _ := ssh.NewPublicKey(public)
	for _, encrypted := range []bool{false, true} {
		var block *pem.Block
		if encrypted {
			block, _ = ssh.MarshalPrivateKeyWithPassphrase(private, "comment", []byte("password"))
		} else {
			block, _ = ssh.MarshalPrivateKey(private, "comment")
		}
		file := pem.EncodeToMemory(block)
		key, read := readCounting(t, file)
		want := No
		if encrypted {
			want = Yes
		}
		if key.Format != "OpenSSH" || key.Algorithm != "Ed25519" || key.SSHType != "ssh-ed25519" ||
			key.Encrypted != want || key.SHA256Fingerprint != ssh.FingerprintSHA256(sshPublic) {
			t.Errorf("encrypted %v: %+v", encrypted, key)
		}
		checkStopsBefore(t, read, pemLimit(t, file, openSSHSecret(t, block.Bytes)))
	}
}

func TestPuTTY(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPublic, _ := ssh.NewPublicKey(public)
	text := "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: test\nPublic-Lines: 2\n"
	encoded := base64.StdEncoding.EncodeToString(sshPublic.Marshal())
	text += encoded[:40] + "\n" + encoded[40:] + "\n"
	key, read := readCounting(t, []byte(text+"Key-Derivation: Argon2id\nPrivate-Lines: 1\nSECRET\n"))
	if key.Format != "PuTTY" || key.Algorithm != "Ed25519" || key.Encrypted != Yes {
		t.Errorf("got %+v", key)
	}
	checkStopsBefore(t, read, len(text))
}

func TestNotKeys(t *testing.T) {
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	publicDER, _ := x509.MarshalPKIXPublicKey(&private.PublicKey)
	for name, content := range map[string][]byte{
		"certificate PEM": pemFile("CERTIFICATE", der),
		"certificate DER": der,
		"public key":      pemFile("PUBLIC KEY", publicDER),
		"text":            []byte("hello\nworld\n"),
		"binary":          {0x00, 0x01, 0x02},
	} {
		counter := &countingReader{reader: bytes.NewReader(content)}
		if _, err := readKey(&fileBytes{file: counter}); err == nil {
			t.Errorf("%s: taken for a key", name)
		}
		if name == "certificate DER" && counter.count > 10 {
			t.Errorf("certificate DER: read %d bytes to tell", counter.count)
		}
	}
}

func TestDescribeFromPublicFile(t *testing.T) {
	folder := t.TempDir()
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPublic, _ := ssh.NewPublicKey(public)
	path := filepath.Join(folder, "id_ed25519")
	// The key file holds nothing readable: had it been opened, it would
	// not be described.
	os.WriteFile(path, []byte("not opened"), 0o600)
	os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(sshPublic), 0o644)
	key, err := Describe(path)
	if err != nil || key.Format != "SSH" || key.From != path+".pub" || key.Algorithm != "Ed25519" || key.Encrypted != "" {
		t.Errorf("got %+v, %v", key, err)
	}
	if _, err := Describe(filepath.Join(folder, "missing")); err == nil {
		t.Error("a missing file was described")
	}
}

func TestMayBeKey(t *testing.T) {
	for name, want := range map[string]bool{
		"server.key": true, "id_rsa": true, "id_ed25519_sk": true, "key.p8": true, "user.PPK": true,
		"id_rsa.pub": false, "server.crt": false, "keys.txt": false, "id_rsa.old": false,
	} {
		if MayBeKey(filepath.Join("folder", name)) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	if !strings.HasPrefix(ErrNotKey.Error(), "not a private key") {
		t.Error("error text changed")
	}
}
