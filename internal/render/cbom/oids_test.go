package cbom

import "testing"

// TestOIDs pins the OID of each kind of algorithm component, using the
// names and primitives the scanners record, and checks that the ones
// without an exact registered OID get none.
func TestOIDs(t *testing.T) {
	cases := []struct {
		role, name string
		primitives []string
		want       string
	}{
		// Ciphers: TLS suites' parts, SSH and IKE.
		{roleEncryption, "AES-256-GCM", []string{"AES-256", "GCM"}, "2.16.840.1.101.3.4.1.46"},
		{roleEncryption, "AES-128-CBC", []string{"AES-128", "CBC"}, "2.16.840.1.101.3.4.1.2"},
		{roleEncryption, "AES-128-CCM-8", []string{"AES-128", "CCM-8"}, "2.16.840.1.101.3.4.1.7"},
		{roleEncryption, "AES-GCM-12 (192-bit key)", []string{"AES-192", "GCM-12"}, "2.16.840.1.101.3.4.1.26"},
		{roleEncryption, "ChaCha20-Poly1305", []string{"ChaCha20-Poly1305"}, "1.2.840.113549.1.9.16.3.18"},
		{roleEncryption, "chacha20-poly1305@openssh.com", []string{"ChaCha20-Poly1305"}, ""},
		{roleEncryption, "3des-cbc", []string{"3DES", "CBC"}, "1.2.840.113549.3.7"},
		{roleEncryption, "3DES", []string{"3DES"}, "1.2.840.113549.3.7"}, // IKE: always CBC
		{roleEncryption, "RC4", []string{"RC4"}, "1.2.840.113549.3.4"},
		{roleEncryption, "Camellia-256-CBC", []string{"Camellia-256", "CBC"}, "1.2.392.200011.61.1.1.1.4"},
		{roleEncryption, "aes256-ctr", []string{"AES-256", "CTR"}, ""},
		{roleEncryption, "twofish-cbc", []string{"Twofish", "CBC"}, ""},
		{roleEncryption, "NULL-cipher", []string{"NULL-cipher"}, ""},

		// MACs: full length only.
		{roleMAC, "HMAC-SHA-1", []string{"HMAC-SHA-1"}, "1.2.840.113549.2.7"},
		{roleMAC, "HMAC-SHA-256", []string{"SHA-256"}, "1.2.840.113549.2.9"}, // a TLS CBC suite's MAC
		{roleMAC, "hmac-sha2-512-etm@openssh.com", []string{"HMAC-SHA-512"}, "1.2.840.113549.2.11"},
		{roleMAC, "HMAC-SHA2-256", []string{"HMAC-SHA-256"}, "1.2.840.113549.2.9"}, // IKE PRF
		{roleMAC, "HMAC-MD5", []string{"HMAC-MD5"}, "1.3.6.1.5.5.8.1.1"},
		{roleMAC, "hmac-sha1-96", []string{"HMAC-SHA-1"}, ""},
		{roleMAC, "HMAC-SHA2-256-128", []string{"HMAC-SHA-256"}, ""},
		{roleMAC, "HMAC-SHA1-160", []string{"HMAC-SHA-1"}, "1.2.840.113549.2.7"}, // full length
		{roleMAC, "hmac-ripemd160", []string{"HMAC-RIPEMD-160"}, ""},
		{roleMAC, "umac-128@openssh.com", []string{"UMAC-128"}, ""},

		// Key derivation and hashes.
		{roleKDF, "HKDF-SHA-384", []string{"SHA-384"}, "1.2.840.113549.1.9.16.3.29"},
		{roleKDF, "TLS-PRF-SHA-256", []string{"SHA-256"}, ""},
		{roleHash, "SHA2-256", []string{"SHA-256"}, "2.16.840.1.101.3.4.2.1"},
		{roleHash, "Identity (used with Ed25519/Ed448)", []string{"EdDSA-identity-hash"}, ""},

		// Key exchange: only the algorithms named by one primitive.
		{roleKeyExchange, "x25519", []string{"X25519"}, "1.3.101.110"},
		{roleKeyExchange, "ML-KEM-768", []string{"ML-KEM-768"}, "2.16.840.1.101.3.4.4.2"},
		{roleKeyExchange, "secp256r1 (P-256)", []string{"P-256"}, ""},
		{roleKeyExchange, "X25519MLKEM768", []string{"X25519", "ML-KEM-768"}, ""},
		{roleKeyExchange, "curve25519-sha256", []string{"X25519", "SHA-256"}, ""},
		{roleKeyExchange, "MODP-2048", []string{"FFDH-2048"}, ""},
		{roleKeyTransport, "RSA key transport", []string{"RSA-key-transport"}, "1.2.840.113549.1.1.1"},

		// Signatures: TLS schemes, certificate signatures, SSH host keys.
		{roleSignature, "ecdsa_secp256r1_sha256", []string{"ECDSA", "P-256", "SHA-256"}, "1.2.840.10045.4.3.2"},
		{roleSignature, "ECDSA-SHA384 by ECDSA P-384", []string{"ECDSA", "SHA-384", "P-384"}, "1.2.840.10045.4.3.3"},
		{roleSignature, "rsa_pss_rsae_sha256", []string{"RSA", "RSA-PSS", "SHA-256"}, "1.2.840.113549.1.1.10"},
		{roleSignature, "SHA256-RSA by RSA-2048", []string{"RSA", "PKCS1-v1.5", "SHA-256", "RSA-2048"}, "1.2.840.113549.1.1.11"},
		{roleSignature, "ssh-rsa", []string{"RSA", "PKCS1-v1.5", "SHA-1"}, "1.2.840.113549.1.1.5"},
		{roleSignature, "ssh-dss", []string{"DSA", "SHA-1"}, "1.2.840.10040.4.3"},
		{roleSignature, "dsa_sha256 (legacy)", []string{"DSA", "SHA-256"}, "2.16.840.1.101.3.4.3.2"},
		{roleSignature, "ssh-ed25519", []string{"Ed25519"}, "1.3.101.112"},
		{roleSignature, "mldsa65", []string{"ML-DSA-65"}, "2.16.840.1.101.3.4.3.18"},
		{roleSignature, "sk-ecdsa-sha2-nistp256@openssh.com", []string{"ECDSA", "P-256", "SHA-256"}, ""},
		{roleSignature, "sk-ssh-ed25519@openssh.com", []string{"Ed25519"}, ""},
		{roleSignature, "ML-DSA-65 with RSA (composite)", []string{"ML-DSA-65", "RSA"}, ""},
		{roleSignature, "mldsa65-ecdsa-p256 (composite)", []string{"ML-DSA-65", "ECDSA", "P-256", "SHA-256"}, ""},

		{roleSignature, "RSA 2048", []string{"RSA", "RSA-2048"}, "1.2.840.113549.1.1.1"}, // a machine's key
		{roleSignature, "ECDSA 256 P-256", []string{"ECDSA", "P-256"}, "1.2.840.10045.2.1"},
		{roleSignature, "MD2-RSA", []string{"RSA", "PKCS1-v1.5", "MD2"}, "1.2.840.113549.1.1.2"},

		{roleSignature, "rsa_unknown", []string{"SHA-256"}, ""},
		{roleSignature, "ecdsa by its curve", []string{"SHA-256", "P-256"}, ""},
		{roleEncryption, "DES", []string{"DES"}, "1.3.14.3.2.7"}, // IKE: always CBC
		{roleEncryption, "AES of no known mode", []string{"AES-128"}, ""},
		{roleMAC, "HMAC-SHA1-96", []string{"HMAC-SHA-1"}, ""}, // IKE's spelling
		{roleMAC, "HMAC-SHA2-384-192", []string{"HMAC-SHA-384"}, ""},
		{roleMAC, "HMAC-SHA2-512-256", []string{"HMAC-SHA-512"}, ""},
		// Keys.
		{roleKey, "RSA-2048", []string{"RSA", "RSA-2048"}, "1.2.840.113549.1.1.1"},
		{roleKey, "ECDSA-P-256", []string{"ECDSA", "P-256"}, "1.2.840.10045.2.1"},
		{roleKey, "DSA", []string{"DSA"}, "1.2.840.10040.4.1"},
		{roleKey, "Ed25519", []string{"Ed25519"}, "1.3.101.112"},
	}
	for _, c := range cases {
		if got := oidOf(c.role, c.name, c.primitives); got != c.want {
			t.Errorf("%s (%s): got %q, want %q", c.name, c.role, got, c.want)
		}
	}
}
