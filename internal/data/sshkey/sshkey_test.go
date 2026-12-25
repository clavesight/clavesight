package sshkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math"
	"reflect"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
)

// newSigner makes an SSH signing key from a private key.
func newSigner(t *testing.T, key any, err error) ssh.Signer {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// TestDescribe: each kind of key is named with its size and curve, whether it
// is read from a public key file or from SSH's binary form.
func TestDescribe(t *testing.T) {
	rsaKey, rsaErr := rsa.GenerateKey(rand.Reader, 2048)
	ecdsaKey, ecdsaErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edKey, edErr := ed25519.GenerateKey(rand.Reader)
	for _, c := range []struct {
		signer    ssh.Signer
		algorithm string
		bits      scalar.Bits
		curve     string
	}{
		{newSigner(t, rsaKey, rsaErr), "RSA", 2048, ""},
		{newSigner(t, ecdsaKey, ecdsaErr), "ECDSA", 384, "P-384"},
		{newSigner(t, edKey, edErr), "Ed25519", 256, ""},
	} {
		key := c.signer.PublicKey()
		want := sshreport.HostKeyReport{KeyType: key.Type(), Algorithm: c.algorithm, Bits: c.bits, Curve: c.curve,
			SHA256Fingerprint: ssh.FingerprintSHA256(key), UsedFor: []string{}}
		if got, ok := ParseFile(ssh.MarshalAuthorizedKey(key)); !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("file: %+v (%v), want %+v", got, ok, want)
		}
		if got, ok := ParseBlob(key.Marshal()); !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("binary: %+v (%v), want %+v", got, ok, want)
		}
	}
	if got, ok := ParseFile([]byte("no key here")); ok {
		t.Errorf("text without a key was read as %+v", got)
	}
	if got, ok := ParseBlob([]byte("no key here")); ok {
		t.Errorf("bytes that are not a key were read as %+v", got)
	}
}

// TestDescribeCertificate: an OpenSSH certificate is described by the key in
// it, with who signed it, for which names and for how long.
func TestDescribeCertificate(t *testing.T) {
	_, hostKey, hostErr := ed25519.GenerateKey(rand.Reader)
	authorityKey, authorityErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	host, authority := newSigner(t, hostKey, hostErr), newSigner(t, authorityKey, authorityErr)
	for _, c := range []struct {
		name             string
		principals       []string
		after, before    uint64
		wantPrincipals   []string
		wantFrom, wantTo string
	}{
		{"with limits", []string{"web.example"}, 1_700_000_000, 1_800_000_000, []string{"web.example"}, "2023-11-14T22:13:20Z", "2027-01-15T08:00:00Z"},
		{"without limits", nil, 0, math.MaxUint64, []string{}, "no start limit", "no end limit"},
	} {
		certificate := &ssh.Certificate{Key: host.PublicKey(), KeyId: "web", Serial: 7, CertType: ssh.HostCert,
			ValidPrincipals: c.principals, ValidAfter: c.after, ValidBefore: c.before}
		if c.principals == nil {
			// Go does not sign a certificate for no name in particular, but
			// other programs do. Its signature is not looked at here.
			certificate.SignatureKey = authority.PublicKey()
		} else if err := certificate.SignCert(rand.Reader, authority); err != nil {
			t.Fatal(err)
		}
		got := Describe(certificate)
		if got.KeyType != ssh.CertAlgoED25519v01 || got.Algorithm != "Ed25519" || got.Bits != 256 || got.SHA256Fingerprint != ssh.FingerprintSHA256(host.PublicKey()) {
			t.Errorf("%s: the key is described as %+v", c.name, got)
		}
		want := &sshreport.CertificateReport{KeyID: "web", Serial: 7, ValidPrincipals: c.wantPrincipals, ValidAfter: c.wantFrom, ValidBefore: c.wantTo,
			SigningKeyType: "ecdsa-sha2-nistp256", SigningKeySHA256: ssh.FingerprintSHA256(authority.PublicKey()),
			SigningKeyAlgorithm: "ECDSA", SigningKeyBits: 256, SigningKeyCurve: "P-256"}
		if !reflect.DeepEqual(got.Certificate, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got.Certificate, want)
		}
	}
}

// opaqueKey is a key of a type that Go's ssh package does not take apart.
type opaqueKey struct{ ssh.PublicKey }

func (opaqueKey) Type() string { return "ssh-new" }

// TestUnknownKey: a key that cannot be taken apart is named by its SSH type.
func TestUnknownKey(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	got := Describe(opaqueKey{newSigner(t, key, err).PublicKey()})
	if got.Algorithm != "ssh-new" || got.Bits != 0 || got.Curve != "" || got.Certificate != nil {
		t.Errorf("%+v", got)
	}
}
