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

// derKey writes a key's DER from its parts.
func derKey(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// The shapes below are those of files OpenSSL 3.5 wrote (openssl ecparam,
// dsaparam and genpkey), with zeros for the secret.
func TestParametersNameTheCurve(t *testing.T) {
	brainpool := func(n int) asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, n} }
	// sec1 is a SEC1 key of a curve whose numbers are size bytes long.
	sec1 := func(curve asn1.ObjectIdentifier, size int) []byte {
		return derKey(t, struct {
			Version int
			Secret  []byte
			Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
			Public  asn1.BitString        `asn1:"explicit,tag:1"`
		}{1, make([]byte, size), curve, asn1.BitString{Bytes: make([]byte, 2*size+1), BitLength: 8 * (2*size + 1)}})
	}
	sm2 := asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 301}
	p192, sec160 := asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 1}, asn1.ObjectIdentifier{1, 3, 132, 0, 8}
	for _, test := range []struct {
		name   string
		oid    asn1.ObjectIdentifier
		size   int
		curve  string // named by the block before the key
		bits   int
		guess  string // without the block: from the key's length
		prefix string // the labels' first word
	}{
		{"P-192", p192, 24, "P-192", 192, "P-192", "EC"},
		{"secp256k1", asn1.ObjectIdentifier{1, 3, 132, 0, 10}, 32, "secp256k1", 256, "secp256k1", "EC"},
		{"brainpoolP224r1", brainpool(5), 28, "brainpoolP224r1", 224, "", "EC"},
		{"brainpoolP256r1", brainpool(7), 32, "brainpoolP256r1", 256, "brainpoolP256r1", "EC"},
		{"brainpoolP256t1", brainpool(8), 32, "brainpoolP256t1", 256, "brainpoolP256r1", "EC"},
		{"brainpoolP320r1", brainpool(9), 40, "brainpoolP320r1", 320, "", "EC"},
		{"brainpoolP384r1", brainpool(11), 48, "brainpoolP384r1", 384, "brainpoolP384r1", "EC"},
		{"brainpoolP384t1", brainpool(12), 48, "brainpoolP384t1", 384, "brainpoolP384r1", "EC"},
		{"brainpoolP512r1", brainpool(13), 64, "brainpoolP512r1", 512, "brainpoolP512r1", "EC"},
		{"brainpoolP512t1", brainpool(14), 64, "brainpoolP512t1", 512, "brainpoolP512r1", "EC"},
		{"SM2", sm2, 32, "SM2", 256, "SM2", "SM2"},
		{"a curve with no name here", sec160, 20, "", 0, "", "EC"},
		// Made up: as long as a P-256 key, which it must not be taken for.
		{"unknown, P-256's length", asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 99}, 32, "", 0, "P-256", "EC"},
	} {
		der := sec1(test.oid, test.size)
		key := pemFile(test.prefix+" PRIVATE KEY", der)
		file := append(pemFile(test.prefix+" PARAMETERS", derKey(t, test.oid)), key...)
		got, read := readCounting(t, file)
		if got.Format != "SEC1" || got.Algorithm != "ECDSA" || got.Curve != test.curve || got.Bits != test.bits || got.Encrypted != No || !got.PEM {
			t.Errorf("%s: %+v", test.name, got)
		}
		checkStopsBefore(t, read, len(file)-len(key)+pemLimit(t, key, sec1Secret(t, der, 0)))
		if got, _ := readCounting(t, key); got.Curve != test.guess {
			t.Errorf("%s with no block before it: %+v", test.name, got)
		}
	}

	// The older encrypted form keeps the block, so its curve is known too.
	encrypted := "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END EC PRIVATE KEY-----\n"
	got, _ := readCounting(t, append(pemFile("EC PARAMETERS", derKey(t, p192)), encrypted...))
	if got.Curve != "P-192" || got.Bits != 192 || got.Encrypted != Yes {
		t.Errorf("encrypted, with its curve: %+v", got)
	}
	if got, _ := readCounting(t, []byte(encrypted)); got.Curve != "" || got.Bits != 0 || got.Algorithm != "ECDSA" {
		t.Errorf("encrypted, with no block: %+v", got)
	}
}

// Diffie-Hellman's and DSA's numbers come before the secret, in the file of the
// key and, for "openssl dsaparam -genkey", in a block of their own.
func TestPublicNumbersGiveTheSize(t *testing.T) {
	prime := new(big.Int).SetBit(big.NewInt(1), 2047, 1)
	numbers := derKey(t, []*big.Int{prime, big.NewInt(2)})
	pkcs8 := func(oid ...int) []byte {
		return derKey(t, struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
			Key       []byte
		}{0, pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: numbers}}, make([]byte, 32)})
	}
	for name, test := range map[string]struct {
		der  []byte
		want string
	}{
		"DSA":        {pkcs8(1, 2, 840, 10040, 4, 1), "DSA"},
		"DH":         {pkcs8(1, 2, 840, 113549, 1, 3, 1), "DH"},
		"X9.42's DH": {pkcs8(1, 2, 840, 10046, 2, 1), "DH"},
	} {
		key, read := readCounting(t, test.der)
		if key.Algorithm != test.want || key.Bits != 2048 || key.Format != "PKCS #8" {
			t.Errorf("%s: %+v", name, key)
		}
		checkStopsBefore(t, read, pkcs8Inner(t, test.der))
	}
	file := append(pemFile("DSA PARAMETERS", numbers), pemFile("PRIVATE KEY", pkcs8(1, 2, 840, 10040, 4, 1))...)
	if key, _ := readCounting(t, file); key.Algorithm != "DSA" || key.Bits != 2048 {
		t.Errorf("DSA after its parameters: %+v", key)
	}
	// An algorithm not known here is said by its number.
	if key, _ := readCounting(t, pkcs8(1, 2, 3, 4)); key.Algorithm != "not known (1.2.3.4)" || key.Bits != 0 {
		t.Errorf("an unknown algorithm: %+v", key)
	}
	// Parameters and no key after them.
	if _, err := readKey(&fileBytes{file: bytes.NewReader(pemFile("DH PARAMETERS", numbers))}); err == nil {
		t.Error("parameters alone were taken for a key")
	}
}

// Text before the key, Windows line ends and an unencrypted PuTTY file.
func TestFormsOfText(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(private)
	file := pemFile("PRIVATE KEY", der)
	for name, content := range map[string][]byte{
		"Bag Attributes":    append([]byte("Bag Attributes\n\tfriendlyName: a\nKey Attributes: <No Attributes>\n"), file...),
		"Windows line ends": bytes.ReplaceAll(file, []byte("\n"), []byte("\r\n")),
		"a blank line":      bytes.Replace(file, []byte("KEY-----\n"), []byte("KEY-----\n\n"), 1),
		"no last line end":  bytes.TrimSpace(file),
	} {
		if key, _ := readCounting(t, content); key.Algorithm != "Ed25519" || !key.PEM {
			t.Errorf("%s: %+v", name, key)
		}
	}
	sshPublic, _ := ssh.NewPublicKey(private.Public())
	putty := "PuTTY-User-Key-File-2: ssh-ed25519\r\nEncryption: none\r\nComment: a\r\nPublic-Lines: 1\r\n" +
		base64.StdEncoding.EncodeToString(sshPublic.Marshal()) + "\r\nPrivate-Lines: 1\r\n"
	if key, _ := readCounting(t, []byte(putty)); key.Encrypted != No || key.SHA256Fingerprint != ssh.FingerprintSHA256(sshPublic) || key.PEM {
		t.Errorf("PuTTY without a password: %+v", key)
	}
}

// A key file cut short before its public part ends is not described, and never
// gives another error: the file is there, it is just not a key.
func TestReadCutShort(t *testing.T) {
	private, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs1 := x509.MarshalPKCS1PrivateKey(private)
	public, edKey, _ := ed25519.GenerateKey(rand.Reader)
	sshPublic, _ := ssh.NewPublicKey(public)
	block, _ := ssh.MarshalPrivateKey(edKey, "comment")
	path := filepath.Join(t.TempDir(), "a.key")
	for name, test := range map[string]struct {
		content []byte
		public  int // the length that holds all that is described
	}{
		"PKCS #1":     {pkcs1, 4 + 3 + 4 + 257 + 2}, // SEQUENCE, version, n, and the tag and length of e
		"PKCS #1 PEM": {pemFile("RSA PRIVATE KEY", pkcs1), len("-----BEGIN RSA PRIVATE KEY-----\n") + 12},
		"OpenSSH":     {pem.EncodeToMemory(block), 0},
		"PuTTY": {[]byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPublic-Lines: 1\n" +
			base64.StdEncoding.EncodeToString(sshPublic.Marshal()) + "\n"), 0},
	} {
		for length := 0; length < len(test.content); length++ {
			os.WriteFile(path, test.content[:length], 0o600)
			key, err := Read(path)
			if err != nil && err != ErrNotKey {
				t.Fatalf("%s cut to %d bytes: %v", name, length, err)
			}
			if err == nil && length < test.public {
				t.Fatalf("%s cut to %d bytes was described: %+v", name, length, key)
			}
			if err == nil && key.Algorithm != "RSA" && key.Algorithm != "Ed25519" {
				t.Fatalf("%s cut to %d bytes: %+v", name, length, key)
			}
			if length > 600 {
				break // the public part is long past
			}
		}
	}
	os.WriteFile(path, bytes.Repeat([]byte("\n"), maxFile+1), 0o600)
	if _, err := Read(path); err != ErrNotKey {
		t.Errorf("a file too big for a key: %v", err)
	}
	if _, err := Read(filepath.Dir(path)); err == nil {
		t.Error("a folder was read")
	}
}

// Sizes are counted to the bit: a modulus need not fill its first byte.
func TestOddSizes(t *testing.T) {
	for _, bits := range []int{1023, 2041, 2047, 2048, 2049, 4096} {
		modulus := new(big.Int).SetBit(big.NewInt(1), bits-1, 1)
		der := derKey(t, struct{ Version, N, E, D *big.Int }{big.NewInt(0), modulus, big.NewInt(65537), big.NewInt(1)})
		for form, content := range map[string][]byte{"DER": der, "PEM": pemFile("RSA PRIVATE KEY", der)} {
			if key, _ := readCounting(t, content); key.Bits != bits || key.Algorithm != "RSA" {
				t.Errorf("%d bits, %s: %+v", bits, form, key)
			}
		}
	}
}

// A .pub file that does not hold a key is passed over, and the key file read.
func TestUselessPublicFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id_ed25519")
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(private, "")
	os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
	os.WriteFile(path+".pub", []byte("hello\n"), 0o644)
	if key, err := Describe(path); err != nil || key.Format != "OpenSSH" || key.From != "" || key.Encrypted != No {
		t.Errorf("a .pub with no key in it: %+v, %v", key, err)
	}
}

// The first bytes say what a DER file is; these are near misses.
func TestNearMisses(t *testing.T) {
	for name, der := range map[string][]byte{
		"PKCS #12: version 3":           {0x30, 6, 2, 1, 3, 0x30, 1, 0},
		"a two-byte version":            {0x30, 8, 2, 2, 0, 0, 0x30, 2, 6, 0},
		"version 0 and an octet string": {0x30, 6, 2, 1, 0, 4, 1, 0},
		"version 1 and an integer":      {0x30, 8, 2, 1, 1, 2, 1, 5, 2, 0},
		"a sequence with no version":    {0x30, 3, 4, 1, 0},
		"a length of four bytes":        {0x30, 0x84, 0, 0, 0, 3, 2, 1, 0},
	} {
		if key, err := readKey(&fileBytes{file: bytes.NewReader(der)}); err == nil {
			t.Errorf("%s was taken for a key: %+v", name, key)
		}
	}
	for name, text := range map[string]string{
		"an empty block":       "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
		"a BEGIN line cut":     "-----BEGIN PRIVATE KEY\nMC4CAQAw\n",
		"PuTTY, no lines":      "PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 0\n\n",
		"PuTTY, too many":      "PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 65\n",
		"not OpenSSH's format": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjIAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n",
	} {
		if key, err := readKey(&fileBytes{file: strings.NewReader(text)}); err == nil {
			t.Errorf("%s was taken for a key: %+v", name, key)
		}
	}
}

// TestKeyBehindCertificates: a file named as a key may start with its
// certificates. They are kept as they are, and the key is described as if it
// stood alone, stopping before its secret. Read, for other names, stops at the
// first certificate.
func TestKeyBehindCertificates(t *testing.T) {
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(private)
	certificate := pemFile("CERTIFICATE", []byte("not looked at here"))
	trusted := pemFile("TRUSTED CERTIFICATE", []byte("nor this"))
	key := pemFile("PRIVATE KEY", der)
	for name, test := range map[string]struct {
		before []byte
		is     bool
	}{
		"one":         {certificate, true},
		"two kinds":   {append(append([]byte{}, certificate...), trusted...), true},
		"none":        {nil, true},
		"another one": {append(append([]byte{}, certificate...), pemFile("PUBLIC KEY", []byte("x"))...), false},
	} {
		content := append(append([]byte{}, test.before...), key...)
		path := filepath.Join(t.TempDir(), "site.key")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := Describe(path)
		if (err == nil) != test.is {
			t.Errorf("%s: error %v", name, err)
		}
		if test.is && (got.Before != string(test.before) || got.Algorithm != "ECDSA" || got.Curve != "P-256" || !got.PEM) {
			t.Errorf("%s: %+v", name, got)
		}
		if _, err := Read(path); (err == nil) != (test.before == nil) {
			t.Errorf("%s: Read gave %v", name, err)
		}
		counter := &countingReader{reader: bytes.NewReader(content)}
		readKey(&fileBytes{file: counter, pastCertificates: true})
		if limit := len(test.before) + 120; counter.count > limit {
			t.Errorf("%s: read %d bytes, more than %d", name, counter.count, limit)
		}
	}
}
