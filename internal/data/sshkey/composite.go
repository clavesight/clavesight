package sshkey

// MLDSA44Ed25519 is the post-quantum SSH key type of OpenSSH 10.4 and later,
// ML-DSA-44 and Ed25519 together, and CompositeName the name Clavesight gives
// its algorithm: the ML-DSA half decides the answer, as for the OpenPGP
// composite keys (see certinfo.KeyPrimitives). Go's ssh package reads such a
// key, but does not say what is inside it.
const (
	MLDSA44Ed25519 = "ssh-mldsa44-ed25519"
	CompositeName  = "ML-DSA-44+Ed25519"
)
