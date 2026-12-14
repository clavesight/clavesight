package sshreport

import "testing"

func TestHostKeyBaseName(t *testing.T) {
	tests := map[string]string{
		"ssh-ed25519":                         "ssh-ed25519",
		"ssh-ed25519-cert-v01@openssh.com":    "ssh-ed25519",
		"sk-ssh-ed25519@openssh.com":          "sk-ssh-ed25519@openssh.com",
		"sk-ssh-ed25519-cert-v01@openssh.com": "sk-ssh-ed25519@openssh.com",
	}
	for name, want := range tests {
		if got := hostKeyBaseName(name); got != want {
			t.Errorf("hostKeyBaseName(%q) = %q, want %q", name, got, want)
		}
	}
	if primitives := HostKeyAlgorithmPrimitives("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"); len(primitives) == 0 {
		t.Error("the certificate version of a security key type should have primitives")
	}
}

// TestDescribeSymmetric checks the descriptions of a few names.
func TestDescribeSymmetric(t *testing.T) {
	for name, want := range map[string]string{
		"aes256-ctr":                    "AES-256 in CTR mode",
		"chacha20-poly1305@openssh.com": "ChaCha20 with Poly1305 (authenticated: no separate MAC)",
		"arcfour":                       "RC4",
		"none":                          "no encryption",
		"made-up-cipher":                "unknown",
	} {
		if got := DescribeCipher(name); got != want {
			t.Errorf("DescribeCipher(%q) = %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]string{
		"hmac-sha1-96":                 "HMAC-SHA-1, cut to 96 bits",
		"hmac-sha1-96-etm@openssh.com": "HMAC-SHA-1, cut to 96 bits, encrypt-then-MAC",
		"umac-128@openssh.com":         "UMAC-128",
		"none":                         "no integrity check",
	} {
		if got := DescribeMAC(name); got != want {
			t.Errorf("DescribeMAC(%q) = %q, want %q", name, got, want)
		}
	}
}
