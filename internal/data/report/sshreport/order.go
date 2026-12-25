package sshreport

import "strings"

// This file ranks the SSH algorithm names best first. The SSH scanner only
// reads the lists a server or client sends, in that side's own order, so
// the tables in registry.go and symmetric.go are lookups with no order of
// their own. The reports need one to put their findings best first, so
// that they do not depend on the order a client or server sent.
//
// The order is roughly the one a careful OpenSSH client uses: post-quantum
// key exchanges first, then the sound classical ones, then the weak or
// obsolete ones; within a kind, the stronger or newer form first. A test
// checks that every name the tables know is here.

// bestFirstKeyExchange ranks the key exchange methods.
var bestFirstKeyExchange = []string{
	"mlkem768x25519-sha256",
	"mlkem768nistp256-sha256",
	"mlkem1024nistp384-sha384",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"curve448-sha512",
	"ecdh-sha2-nistp256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
	"diffie-hellman-group18-sha512",
	"diffie-hellman-group17-sha512",
	"diffie-hellman-group16-sha512",
	"diffie-hellman-group15-sha512",
	"diffie-hellman-group-exchange-sha256",
	"diffie-hellman-group14-sha256",
	"diffie-hellman-group14-sha1",
	"diffie-hellman-group-exchange-sha1",
	"diffie-hellman-group1-sha1",
}

// bestFirstHostKey ranks the host key algorithms. An OpenSSH certificate
// form ("...-cert-v01@openssh.com") is ranked as the algorithm it is a
// certificate for (see hostKeyBaseName).
var bestFirstHostKey = []string{
	"ssh-mldsa44-ed25519", // the post-quantum types
	"ssh-mldsa-87",
	"ssh-mldsa-65",
	"ssh-mldsa-44",
	"ssh-ed25519",
	"sk-ssh-ed25519@openssh.com",
	"ssh-ed448",
	"ecdsa-sha2-nistp256",
	"sk-ecdsa-sha2-nistp256@openssh.com",
	"ecdsa-sha2-nistp384",
	"ecdsa-sha2-nistp521",
	"rsa-sha2-512",
	"rsa-sha2-256",
	"ssh-rsa",
	"ssh-dss",
}

// bestFirstCipher ranks the ciphers: authenticated ones (GCM, ChaCha20)
// first, then counter mode, then CBC, then the obsolete ones. "none" (no
// encryption, and as a MAC no integrity check) is in neither list on
// purpose: a name with no place goes after all the others, so it comes
// last as a cipher and as a MAC. Had it a place among the ciphers, the
// MAC "none" would take that place too, ahead of every MAC.
var bestFirstCipher = []string{
	"aes256-gcm@openssh.com",
	"AEAD_AES_256_GCM",
	"chacha20-poly1305@openssh.com",
	"aes128-gcm@openssh.com",
	"AEAD_AES_128_GCM",
	"aes256-ctr",
	"aes192-ctr",
	"aes128-ctr",
	"camellia256-ctr",
	"camellia192-ctr",
	"camellia128-ctr",
	"aes256-cbc",
	"rijndael-cbc@lysator.liu.se",
	"aes192-cbc",
	"aes128-cbc",
	"camellia256-cbc",
	"camellia192-cbc",
	"camellia128-cbc",
	"twofish256-ctr",
	"twofish192-ctr",
	"twofish128-ctr",
	"serpent256-ctr",
	"serpent192-ctr",
	"serpent128-ctr",
	"twofish256-cbc",
	"twofish192-cbc",
	"twofish128-cbc",
	"twofish-cbc",
	"serpent256-cbc",
	"serpent192-cbc",
	"serpent128-cbc",
	"3des-ctr",
	"3des-cbc",
	"blowfish-ctr",
	"blowfish-cbc",
	"cast128-ctr",
	"cast128-cbc",
	"idea-ctr",
	"idea-cbc",
	"des-cbc",
	"des-cbc@ssh.com",
	"arcfour256",
	"arcfour128",
	"arcfour",
}

// bestFirstMAC ranks the MACs: encrypt-then-MAC ("-etm") forms before the
// others of the same strength, SHA-2 before UMAC before SHA-1, MD5 last.
// "AEAD_AES_256_GCM" and "AEAD_AES_128_GCM" (RFC 5647) are a cipher and a
// MAC at once; a name has one place in BestFirst, and their early place
// as ciphers puts them first among MACs too, as it should.
var bestFirstMAC = []string{
	"hmac-sha2-512-etm@openssh.com",
	"hmac-sha2-256-etm@openssh.com",
	"umac-128-etm@openssh.com",
	"hmac-sha2-512",
	"hmac-sha2-256",
	"hmac-sha512@ssh.com",
	"hmac-sha256@ssh.com",
	"umac-128@openssh.com",
	"umac-64-etm@openssh.com",
	"umac-64@openssh.com",
	"hmac-sha1-etm@openssh.com",
	"hmac-sha1",
	"hmac-sha1-96-etm@openssh.com",
	"hmac-sha1-96",
	"hmac-ripemd160-etm@openssh.com",
	"hmac-ripemd160",
	"hmac-ripemd160@openssh.com",
	"hmac-md5-etm@openssh.com",
	"hmac-md5",
	"hmac-md5-96-etm@openssh.com",
	"hmac-md5-96",
}

// BestFirst lists the SSH algorithm names best first within each kind
// (key exchange, host key, cipher, MAC), with each host key algorithm's
// OpenSSH certificate form just after it. Each name has one place, even
// one used in two kinds (see bestFirstMAC and bestFirstCipher).
func BestFirst() []string {
	names := append([]string{}, bestFirstKeyExchange...)
	for _, name := range bestFirstHostKey {
		names = append(names, name, certificateName(name))
	}
	names = append(names, bestFirstCipher...)
	return append(names, bestFirstMAC...)
}

// certificateName gives the OpenSSH certificate form of a host key
// algorithm, as AllAlgorithmNames does: "ssh-ed25519" becomes
// "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com"
// becomes "sk-ssh-ed25519-cert-v01@openssh.com".
func certificateName(name string) string {
	if strings.HasPrefix(name, "ssh-mldsa-") {
		return name + goCertificateSuffix
	}
	if name == mldsaKeyType {
		return mldsaCertificate
	}
	return strings.TrimSuffix(name, "@openssh.com") + certificateSuffix
}
