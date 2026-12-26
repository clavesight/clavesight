package output

import (
	"html"
	"strings"
	"testing"
)

// Each text has its exact names between brackets, as they are to be drawn.
func TestMarkNames(t *testing.T) {
	for _, want := range []string{
		// As they are in reports of Linux, FreeBSD and Windows machines, and of servers.
		"[aes256-gcm@openssh.com] (cipher)", "[aes128-ctr], [aes256-ctr]", "[chacha20-poly1305@openssh.com]",
		"[hmac-sha2-256-etm@openssh.com,hmac-sha2-512,umac-128@openssh.com]",
		"[mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256]",
		"[+mlkem768nistp256-sha256]", "[ssh-ed25519], [ssh-rsa], [rsa-sha2-512], [ecdsa-sha2-nistp256-cert-v01@openssh.com], [sk-ssh-ed25519@openssh.com]",
		"OpenSSH's [ssh-mldsa44-ed25519]", "has [mlkem768x25519-sha256] and [sntrup761x25519-sha512].",
		"[X25519MLKEM768]", "[X25519Kyber768Draft00]", "[SecP256r1MLKEM768], [secp256r1] (P-256), [x448], [ffdhe2048]", "[X25519_MLKEM768] [SECP384R1_MLKEM1024] [NistP256]",
		"[TLS_AES_256_GCM_SHA384]", "TLS 1.2 cipher suite [TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA] (ECDHE: quantum-vulnerable)", "[TLS_RSA_*]", "[TLS_DHE_RSA_WITH_AES_128_CCM]",
		"[ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:AES128-SHA]", "HIGH:[AES256-SHA]:!aNULL",
		"[rsa_pss_rsae_sha256]", "[ecdsa_secp256r1_sha256] [ecdsa_brainpoolP256r1tls13_sha256] [mldsa65] [ed25519]", "[RSAE-PSS/SHA256] [ECDSA/SHA384] [ECDSA_P256] [ML-DSA:44/NoHash]",
		"[aes256gcm16-prfsha384-ecp256-ke1_mlkem768-ke1_none]", "[aes_gcm256-sha2_512+sha2_256-dh19+dh14]", "AES-256-XTS ([aes-xts-plain64], 512-bit key)", "[aes256-cts-hmac-sha384-192]",
		// General names, and other words.
		"AES-256, AES-128-GCM, SHA-256, HMAC-SHA-256, X25519, P-256, ML-KEM-768, ML-DSA-65, Ed25519, 3DES",
		"RSA 4096 bits, RSA with SHA-256, ECDSA P-256, RSA-PSS, ECDHE, Diffie-Hellman, ChaCha20-Poly1305",
		"MySQL/MariaDB, TLS/SSH, ssh-keygen, ssh-agent, sshd_config, id_ed25519.pub, rsasigkey, openssl-libs, hmac, aes, sntrup761",
		"https://example.com:8443/x25519, my-aes256-ctr", "", ".,:", "a:,b",
	} {
		text := strings.NewReplacer("[", "", "]", "").Replace(want)
		got := markNames(text, func(s string) string { return s })
		got = strings.NewReplacer(`<span class="name">`, "[", "</span>", "]").Replace(got)
		if got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	if got := markExact(`<b>x25519 in /etc/x25519&`, html.EscapeString); got != `&lt;b&gt;<span class="name">x25519</span> in <span class="path">/etc/x25519&amp;</span>` {
		t.Errorf("with a path, escaped: %s", got)
	}
}
