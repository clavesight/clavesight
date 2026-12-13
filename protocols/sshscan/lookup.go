package sshscan

// This file looks up SSH algorithms by name, for other parts of clavesight
// that read names from configuration files rather than from a server's
// KEXINIT. The host scan uses it for Red Hat's crypto policy, so that an
// algorithm allowed by the configuration and one offered on the wire get
// the same primitives and classification.

import "golang.org/x/crypto/ssh"

// KeyExchangePrimitives returns the building blocks of a key exchange
// algorithm name ("curve25519-sha256"), or nil for an unknown name.
func KeyExchangePrimitives(name string) []string {
	return primitivesForKeyExchange(name)
}

// HostKeyAlgorithmPrimitives returns the building blocks of a host key or
// public key algorithm name ("rsa-sha2-256", including the "-cert-v01"
// certificate forms), or nil for an unknown name.
func HostKeyAlgorithmPrimitives(name string) []string {
	return primitivesForHostKeyAlgorithm(name)
}

// CipherPrimitives and MACPrimitives return the building blocks of an SSH
// cipher ("aes256-gcm@openssh.com") or MAC ("hmac-sha2-256") name, or nil
// for an unknown name. The host scan uses them for the Ciphers and MACs
// settings.
func CipherPrimitives(name string) []string {
	return cipherPrimitives[name]
}

// MACPrimitives: see CipherPrimitives.
func MACPrimitives(name string) []string {
	return macPrimitives[name]
}

// ParsePublicKeyFile describes the key in an OpenSSH public key file, such
// as /etc/ssh/ssh_host_ed25519_key.pub ("ssh-ed25519 AAAA... comment"). The
// host scan uses it for a server's own host keys. ok is false if the file
// holds no key.
func ParsePublicKeyFile(data []byte) (report HostKeyReport, ok bool) {
	key, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return HostKeyReport{}, false
	}
	return describeHostKey(key), true
}

// ParsePublicKeyBlob describes a public key in SSH's binary form, as
// OpenSSH and PuTTY private key files keep it in clear beside the private
// part. ok is false if the bytes are not a key.
func ParsePublicKeyBlob(blob []byte) (report HostKeyReport, ok bool) {
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return HostKeyReport{}, false
	}
	return describeHostKey(key), true
}
