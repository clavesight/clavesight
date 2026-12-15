package sshreport

// Lookups of an SSH algorithm name's building blocks, for parts of
// clavesight that read names from configuration files rather than from a
// server's KEXINIT (the host scan, for Red Hat's crypto policy and
// sshd_config), so that an algorithm allowed by the configuration and one
// offered on the wire get the same primitives and classification.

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
