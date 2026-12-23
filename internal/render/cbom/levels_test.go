package cbom

import "testing"

// TestFamiliesAndLevels checks algorithmFamily and classicalSecurityLevel
// for each kind of algorithm, with the primitives the scanners record
// (0 below means "left out").
func TestFamiliesAndLevels(t *testing.T) {
	cases := []struct {
		role       string
		primitives []string
		family     string
		level      int
	}{
		{roleEncryption, []string{"AES-256", "GCM"}, "AES", 256},
		{roleEncryption, []string{"Camellia-128", "CBC"}, "CAMELLIA", 128},
		{roleEncryption, []string{"3DES", "CBC"}, "3DES", 112},
		{roleEncryption, []string{"ChaCha20-Poly1305"}, "ChaCha20", 256},
		{roleEncryption, []string{"RC4"}, "RC4", 0},
		{roleEncryption, []string{"Twofish", "CBC"}, "Twofish", 0},
		{roleEncryption, []string{"CAST-128", "CBC"}, "CAST5", 128},
		{roleEncryption, []string{"NULL-cipher"}, "", 0},
		{roleMAC, []string{"HMAC-SHA-256"}, "HMAC", 0},
		{roleMAC, []string{"SHA-1"}, "HMAC", 0}, // a TLS CBC suite's MAC
		{roleMAC, []string{"UMAC-128"}, "UMAC", 0},
		{roleMAC, []string{"AES-XCBC"}, "", 0},
		{roleHash, []string{"SHA-384"}, "SHA-2", 192},
		{roleHash, []string{"SHA-1"}, "SHA-1", 0},
		{roleKeyExchange, []string{"X25519"}, "ECDH", 128},
		{roleKeyExchange, []string{"P-384"}, "ECDH", 192},
		{roleKeyExchange, []string{"FFDH-2048"}, "FFDH", 112},
		{roleKeyExchange, []string{"FFDH-4096", "SHA-512"}, "FFDH", 128}, // between 3072 and 7680
		{roleKeyExchange, []string{"FFDH-server-chosen", "SHA-256"}, "FFDH", 0},
		{roleKeyExchange, []string{"ML-KEM-768"}, "ML-KEM", 192},
		{roleKeyExchange, []string{"X25519", "ML-KEM-768"}, "", 192}, // hybrid: the stronger part
		{roleKeyExchange, []string{"sntrup761", "X25519", "SHA-512"}, "", 0},
		{roleKeyExchange, []string{"X25519", "SHA-256"}, "ECDH", 128}, // SSH: the hash does not count
		{roleKeyTransport, []string{"RSA-key-transport"}, "RSAES-PKCS1", 0},
		{roleSignature, []string{"ECDSA", "P-256", "SHA-256"}, "ECDSA", 128},
		{roleSignature, []string{"ECDSA", "SHA-384", "P-521"}, "ECDSA", 192}, // the hash is weaker
		{roleSignature, []string{"RSA", "PKCS1-v1.5", "SHA-256", "RSA-2048"}, "RSASSA-PKCS1", 112},
		{roleSignature, []string{"RSA", "RSA-PSS", "SHA-256"}, "RSASSA-PSS", 0}, // key size not known
		{roleSignature, []string{"RSA", "PKCS1-v1.5", "SHA-1", "RSA-4096"}, "RSASSA-PKCS1", 0},
		{roleSignature, []string{"Ed25519"}, "EdDSA", 128},
		{roleSignature, []string{"ML-DSA-65"}, "ML-DSA", 192},
		{roleSignature, []string{"SLH-DSA-SHAKE-256f"}, "SLH-DSA", 256},
		{roleKey, []string{"SLH-DSA-SHA2-128s"}, "SLH-DSA", 128},
		{roleKey, []string{"RSA", "RSA-3072"}, "", 128},
		{roleKey, []string{"ECDSA", "P-384"}, "ECDSA", 192},
		{roleKey, []string{"Ed448"}, "EdDSA", 224},
		{roleKey, []string{"DSA"}, "DSA", 0},
		{roleKey, []string{"RSA", "RSA-below-1024"}, "", 0},
		{roleKey, []string{"RSA", "RSA-512"}, "", 0}, // smaller than NIST's table
		{roleKeyExchange, []string{"FFDH-2048-subgroup"}, "FFDH", 112},
		{roleKeyExchange, []string{"FFDH-1024"}, "FFDH", 80},
		{roleKeyExchange, []string{"FFDH-15360"}, "FFDH", 256},
		{roleMAC, []string{"AES-CMAC"}, "CMAC", 0},
		{roleMAC, []string{"SHA-384"}, "HMAC", 0},
		{roleMAC, []string{"MD5"}, "HMAC", 0},
		{roleMAC, []string{"RIPEMD-160"}, "", 0},
		{roleHash, []string{"MD5"}, "MD5", 0},
		{roleHash, []string{"RIPEMD-160"}, "", 0},
		{roleKDF, []string{"SHA-256"}, "", 0},
		{roleEncryption, []string{"CBC", "Unknown-x", "AES-128"}, "AES", 128}, // the cipher need not come first
		{roleEncryption, []string{"Unknown-128"}, "", 0},
		{roleSignature, []string{"RSA", "PKCS1-v1.5", "MD5", "RSA-2048"}, "RSASSA-PKCS1", 0},
		{roleSignature, []string{"RSA", "PKCS1-v1.5", "MD2", "RSA-2048"}, "RSASSA-PKCS1", 0},
	}
	for _, c := range cases {
		family := familyOf(c.role, c.primitives)
		level := 0
		if got := classicalLevel(c.role, c.primitives); got != nil {
			level = *got
		}
		if family != c.family || level != c.level {
			t.Errorf("%s %v: family %q level %d, want %q and %d", c.role, c.primitives, family, level, c.family, c.level)
		}
	}
}

func TestSLHDSAQuantumLevel(t *testing.T) {
	for name, want := range map[string]int{"SLH-DSA-SHA2-128f": 1, "SLH-DSA-SHAKE-192s": 3, "SLH-DSA-SHA2-256s": 5} {
		if got := quantumLevel([]string{name}); got == nil || *got != want {
			t.Errorf("%s: %v, want %d", name, got, want)
		}
	}
}
