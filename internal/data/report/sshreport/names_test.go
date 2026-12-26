package sshreport

import (
	"slices"
	"testing"
)

// TestKeyExchangeType has names from real servers, and some made up.
func TestKeyExchangeType(t *testing.T) {
	for name, want := range map[string]string{
		"mlkem768x25519-sha256":                TypeHybridPQ,
		"mlkem1024nistp384-sha384":             TypeHybridPQ,
		"sntrup761x25519-sha512@openssh.com":   TypeHybridPQ,
		"x25519-kyber-512r3-sha256-d00@amazon": TypeHybridPQ,
		"mlkem1024-sha384":                     TypePostQuantum,
		"kyber-512":                            TypePostQuantum,
		"sntrup761-sha512":                     TypePostQuantum,
		"curve25519-sha256@libssh.org":         TypeEllipticCurve,
		"curve448-sha512":                      TypeEllipticCurve,
		"ecdh-sha2-nistp256":                   TypeEllipticCurve,
		"diffie-hellman-group-exchange-sha256": TypeGroupExchange,
		"diffie-hellman-group14-sha1":          TypeFiniteField,
		"gss-curve25519-sha256-abc==":          TypeGSSAPI,
		"rsa2048-sha256":                       TypeRSA,
		"something-else":                       TypeUnknown,
	} {
		if got := KeyExchangeType(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if got := primitivesForKeyExchange("gss-group14-sha256-abc=="); !slices.Equal(got, []string{"GSS-API"}) {
		t.Errorf("GSS-API: %q", got)
	}
	if got := primitivesForKeyExchange("something-else"); got != nil {
		t.Errorf("an unknown name: %q", got)
	}
}

func TestDescribeHostKeys(t *testing.T) {
	for name, want := range map[string]string{
		"ssh-ed25519":                      "Ed25519",
		"ssh-ed25519-cert-v01@openssh.com": "Ed25519, as an OpenSSH certificate",
		"ssh-mldsa44-ed25519-cert":         "ML-DSA-44 with Ed25519 (post-quantum, hybrid), as an OpenSSH certificate",
		"x509v3-ecdsa-sha2-nistp256":       "X.509 certificate (ecdsa-sha2-nistp256)",
		"made-up":                          TypeUnknown,
	} {
		if got := DescribeHostKeyAlgorithm(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if got := DescribeCompression("made-up"); got != "unknown" {
		t.Errorf("compression: %q", got)
	}
	if got := DescribeCompression("zlib@openssh.com"); got == "unknown" || got == "" {
		t.Errorf("zlib: %q", got)
	}
	if got := DescribeMAC("made-up"); got != "unknown" {
		t.Errorf("MAC: %q", got)
	}
	if _, is := ExtensionMarker("kexguess2@matt.ucc.asn.au"); !is {
		t.Error("Dropbear's kexguess2 is a marker")
	}
	if text, is := ExtensionMarker("ext-info-c"); !is || text == "" {
		t.Error("ext-info-c is a marker")
	}
	if _, is := ExtensionMarker("curve25519-sha256"); is {
		t.Error("a key exchange is no marker")
	}
}

// TestRefused has the two lines OpenSSH sends in place of its banner.
func TestRefused(t *testing.T) {
	for greeting, want := range map[string]bool{
		"Not allowed at this time\r\n": true, "Exceeded MaxStartups\r\n": true, "SSH-2.0-OpenSSH_10.0": false, "": false,
	} {
		if got := Refused(greeting); got != want {
			t.Errorf("%q: %v", greeting, got)
		}
	}
}

// TestLists checks the names and building blocks a policy file is compared
// with: something of each table is there, and one certificate form of each host
// key algorithm.
func TestLists(t *testing.T) {
	names := AllAlgorithmNames()
	for _, name := range []string{"mlkem768x25519-sha256", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", mldsaKeyType, mldsaCertificate,
		"sk-ssh-ed25519-cert-v01@openssh.com", "aes256-ctr", "hmac-sha2-256"} {
		if !slices.Contains(names, name) {
			t.Errorf("%s is not in the names", name)
		}
	}
	for _, name := range []string{mldsaCertificate + certificateSuffix, mldsaCertificate + "-cert", "ssh-ed25519-cert-v01-cert-v01@openssh.com"} {
		if slices.Contains(names, name) {
			t.Errorf("%s is in the names", name)
		}
	}
	all := AllPrimitives()
	for _, primitive := range []string{"GSS-API", "ML-KEM-768", "Ed25519", "ML-DSA-44", "AES-256", "HMAC-SHA-1"} {
		if !slices.Contains(all, primitive) {
			t.Errorf("%s is not in the building blocks", primitive)
		}
	}
}
