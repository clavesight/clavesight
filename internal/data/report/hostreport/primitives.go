package hostreport

import "slices"

// The policy's rule names, and status words, that a host report's facts
// lead to. The readers in host/ and the policy both use them, so they are
// defined here, where both can read them.

// The policy's rule names for OpenSSH itself: the sshd server and the ssh
// client. They are judged on the key exchanges they really use, whether
// OpenSSH's built-in list or what their settings make of it, so no version
// rules are needed: an old OpenSSH, or a setting that leaves out the
// post-quantum key exchanges, gets the "no-post-quantum" rule.
const (
	PrimitiveSSHServerPQ   = "SSH-server-post-quantum"
	PrimitiveSSHServerNoPQ = "SSH-server-no-post-quantum"
	// The client's rules are the ones other SSH clients (PuTTY, WinSCP
	// and so on) are given too.
	PrimitiveSSHClientPQ   = "SSH-client-post-quantum"
	PrimitiveSSHClientNoPQ = "SSH-client-no-post-quantum"
)

// The policy's rule names for Bouncy Castle's algorithms part (bcprov, or
// bc-fips) found in a Java archive. They go by what its class files hold,
// not by version: ML-KEM's classes are there or not. Like Libgcrypt, it is
// a toolbox of algorithms rather than TLS, so it is judged on having
// ML-KEM, though not counted in the TLS answer.
const (
	PrimitiveBouncyCastlePQ   = "Bouncy-Castle-with-ML-KEM"
	PrimitiveBouncyCastleNoPQ = "Bouncy-Castle-without-ML-KEM"
)

// The policy's rule names for Bouncy Castle's TLS part (bctls, or
// bctls-fips), which is a TLS stack of its own and counts in the TLS
// answer (see host/java/bctls.go for what each version does).
const (
	PrimitiveBCTLSFirst   = "Bouncy-Castle-TLS-with-ML-KEM"            // X25519MLKEM768 offered first (1.87 and later)
	PrimitiveBCTLSLater   = "Bouncy-Castle-TLS-ML-KEM-after-classical" // offered after the classical groups (1.81 to 1.86)
	PrimitiveBCTLSWithout = "Bouncy-Castle-TLS-without-ML-KEM"         // not offered (1.80 and older, the FIPS edition)
)

// The capabilities that say what Bouncy Castle's TLS part offers. The Java
// reader's java.CapabilityBCTLSHybridFirst and Later are these values.
const (
	JavaBCTLSHybridLater = "X25519MLKEM768 in TLS (offered after the classical groups)"
	JavaBCTLSHybridFirst = "X25519MLKEM768 in TLS (offered first)"
)

// Status values for an SChannel protocol version, cipher suite, group or
// signature scheme.
const (
	StatusEnabled      = "enabled"
	StatusDisabled     = "disabled"
	StatusOnRequest    = "only if an application asks for it"
	StatusNotSupported = "not supported by this Windows"
)

// BouncyCastleTLSPrimitive is Bouncy Castle's TLS part's policy rule name,
// from what its class files hold (host/java/bctls.go).
func BouncyCastleTLSPrimitive(l JavaLibrary) string {
	switch {
	case slices.Contains(l.Capabilities, JavaBCTLSHybridFirst):
		return PrimitiveBCTLSFirst
	case slices.Contains(l.Capabilities, JavaBCTLSHybridLater):
		return PrimitiveBCTLSLater
	}
	return PrimitiveBCTLSWithout
}
