package keyfiles

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The files end where the secret would begin, so reading any of it would fail.
func TestDropbearKeys(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := func(key any) ssh.PublicKey {
		p, err := ssh.NewPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	read := func(data []byte) (Key, error) {
		path := filepath.Join(t.TempDir(), "dropbear_rsa_host_key")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if !MayBeKey(path) {
			t.Fatal("not taken for a key by its name")
		}
		return Read(path)
	}
	for _, test := range []struct {
		key       ssh.PublicKey
		algorithm string
		bits      int
		curve     string
	}{{public(&rsaKey.PublicKey), "RSA", 2048, ""}, {public(&ecKey.PublicKey), "ECDSA", 384, "P-384"}} {
		key, err := read(test.key.Marshal())
		if err != nil || key.Format != "Dropbear" || key.Algorithm != test.algorithm || key.Bits != test.bits || key.Curve != test.curve ||
			key.Encrypted != No || key.SHA256Fingerprint != ssh.FingerprintSHA256(test.key) {
			t.Errorf("%s: %v %+v", test.algorithm, err, key)
		}
	}
	if key, err := read(withLength(nil, []byte("ssh-ed25519"))); err != nil || key.Algorithm != "Ed25519" || key.Bits != 256 {
		t.Errorf("Ed25519: %v %+v", err, key)
	}
	for name, data := range map[string][]byte{
		"another kind": withLength(nil, []byte("ssh-other")), "cut short": withLength(nil, []byte("ssh-rsa")),
		"nonsense inside": withLength(withLength(withLength(nil, []byte("ecdsa-sha2-nistp256")), []byte("x")), []byte("y")),
		"zeros":           make([]byte, 64), "a huge length": {0, 0xff, 0xff, 0xff, 1},
	} {
		if key, err := read(data); err != ErrNotKey {
			t.Errorf("%s: %v %+v", name, err, key)
		}
	}
}
