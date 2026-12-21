package java

// This file turns a Java version into what it can do (capabilities, for
// people to read) and its primitives (for the security policy, which
// classifies them in default-policy.json).

import (
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// The version primitives. Each Java version falls into exactly one.
const (
	primitiveJava7  = "Java-7-or-older"  // no TLS 1.3; no longer updated by most vendors
	primitiveJava8  = "Java-8"           // no post-quantum algorithms; TLS 1.3 only from 8u261
	primitiveJava9  = "Java-9-to-23"     // no ML-KEM or ML-DSA
	primitiveJava24 = "Java-24-to-26"    // ML-KEM and ML-DSA as APIs, but TLS does not use ML-KEM
	primitiveJava27 = "Java-27-or-later" // TLS offers X25519MLKEM768 first by default (JEP 527)

	// primitiveFIPSNSS is added, whatever the version, when Red Hat's Java
	// runs in FIPS mode through the NSS FIPS module (see fipsLimited).
	primitiveFIPSNSS = "Java-FIPS-no-post-quantum"

	// primitiveTLSMLKEMOff is added to Java 27 or later when
	// jdk.tls.disabledAlgorithms refuses X25519MLKEM768, its only default
	// post-quantum group (see tlsMLKEMRefused), or when the group is not in
	// its files (tlsgroups.go).
	primitiveTLSMLKEMOff = "Java-TLS-ML-KEM-disabled"

	// primitiveTLSMLKEMBackport replaces the version's primitive for a
	// Java older than 27 whose files hold X25519MLKEM768: the group was
	// backported, but whether it is on by default there is not known yet
	// (see tlsgroups.go).
	primitiveTLSMLKEMBackport = "Java-TLS-ML-KEM-backported"
)

// CapabilityTLSMLKEMBackport is the capability of a Java older than 27
// whose TLS code holds X25519MLKEM768: it may need switching on.
const CapabilityTLSMLKEMBackport = "ML-KEM in TLS (backported; may be off by default)"

// CapabilityTLSMLKEM is the capability of a Java whose TLS offers ML-KEM.
// Java 24 added ML-KEM only as an API (KEM); TLS 1.3 gained the hybrid
// groups X25519MLKEM768 (on by default, first), SecP256r1MLKEM768 and
// SecP384r1MLKEM1024 in Java 27 (JEP 527). Checked with Temurin 27.0.1.1
// and, without it, 25.0.5.1 and Red Hat's 25.0.5.1 (December 2026). Vendors
// are backporting it (Oracle: 17.0.22, 21.0.14, 25.0.5), so the Java's own
// files are searched for the group (tlsgroups.go) and the version only
// decides when they tell nothing.
const CapabilityTLSMLKEM = hostreport.JavaTLSMLKEM

// The policy's rule names for Bouncy Castle's algorithms part (bcprov, or
// bc-fips) found in a Java archive. They go by what its class files hold,
// not by version: ML-KEM's classes are there or not. Like Libgcrypt, it is
// a toolbox of algorithms rather than TLS, so it is judged on having
// ML-KEM, though not counted in the TLS answer.
const (
	PrimitiveBouncyCastlePQ   = hostreport.PrimitiveBouncyCastlePQ
	PrimitiveBouncyCastleNoPQ = hostreport.PrimitiveBouncyCastleNoPQ
)

// The policy's rule names for Bouncy Castle's TLS part (bctls, or
// bctls-fips), which is a TLS stack of its own and counts in the TLS
// answer (see bctls.go for what each version does).
const (
	PrimitiveBCTLSFirst   = hostreport.PrimitiveBCTLSFirst   // X25519MLKEM768 offered first (1.87 and later)
	PrimitiveBCTLSLater   = hostreport.PrimitiveBCTLSLater   // offered after the classical groups (1.81 to 1.86)
	PrimitiveBCTLSWithout = hostreport.PrimitiveBCTLSWithout // not offered (1.80 and older, the FIPS edition)
)

// AllPrimitives lists every primitive this package can give, so the
// policy tests can check that the built-in policy classifies them all.
func AllPrimitives() []string {
	return []string{primitiveJava7, primitiveJava8, primitiveJava9, primitiveJava24, primitiveJava27, primitiveFIPSNSS, primitiveTLSMLKEMOff,
		primitiveTLSMLKEMBackport, PrimitiveBouncyCastlePQ, PrimitiveBouncyCastleNoPQ,
		PrimitiveBCTLSFirst, PrimitiveBCTLSLater, PrimitiveBCTLSWithout}
}

// version is a Java version split into the numbers that matter.
type version struct {
	major  int // 8 for "1.8.0_514", 21 for "21.0.5"
	update int // 514 for "1.8.0_514", 5 for "21.0.5"; 0 if not given
}

// parseVersion reads a Java version string. Java 8 and older call
// themselves "1.x" ("1.8.0_514", where 514 is the update); Java 9 and
// later start with the real number ("21.0.13.1", "25"). Anything after
// "-" or "+" ("1.8.0_514-b01", "21.0.5+11") is a build number and is
// ignored.
func parseVersion(text string) (version, bool) {
	text = strings.TrimSpace(text)
	if cut := strings.IndexAny(text, "-+ "); cut >= 0 {
		text = text[:cut]
	}
	if text == "" {
		return version{}, false
	}
	update := 0
	if before, after, found := strings.Cut(text, "_"); found {
		text = before
		update, _ = strconv.Atoi(after)
	}
	parts := strings.Split(text, ".")
	if parts[0] == "1" && len(parts) > 1 {
		parts = parts[1:] // "1.8.0" is Java 8
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 1 {
		return version{}, false
	}
	// From Java 9 the update is the third number ("21.0.5"; "25" has none).
	if major >= 9 && len(parts) > 2 {
		update, _ = strconv.Atoi(parts[2])
	}
	return version{major: major, update: update}, true
}

// details gives what a Java version can do and its primitive. Only facts
// that are certain from the version are given.
func details(v version) (capabilities, primitives []string) {
	capabilities = []string{}
	if v.major >= 11 || (v.major == 8 && v.update >= 261) {
		capabilities = append(capabilities, "TLS 1.3")
	}
	if v.major >= 15 {
		capabilities = append(capabilities, "EdDSA")
	}
	if v.major >= 24 {
		capabilities = append(capabilities, "ML-KEM", "ML-DSA")
	}
	if v.major >= 27 {
		capabilities = append(capabilities, CapabilityTLSMLKEM)
	}

	switch {
	case v.major <= 7:
		primitives = []string{primitiveJava7}
	case v.major == 8:
		primitives = []string{primitiveJava8}
	case v.major <= 23:
		primitives = []string{primitiveJava9}
	case v.major <= 26:
		primitives = []string{primitiveJava24}
	default:
		primitives = []string{primitiveJava27}
	}
	return capabilities, primitives
}

// notInNSSFIPS are the capabilities Red Hat's Java loses in FIPS mode,
// where it uses only the NSS FIPS module (the SunPKCS11 provider) for
// cryptography. Checked on AlmaLinux 10 (NSS 3.124) with Java 21 and 25:
// ML-KEM, ML-DSA, X25519 and Ed25519 were all "not available", and TLS
// offered only the P-256/384/521 and FFDHE groups. This is a limit of
// Java's SunPKCS11 provider, not of NSS: NSS's own TLS, on the same
// machine in FIPS mode, negotiated SecP256r1MLKEM768 (checked with a small
// NSS client, December 2026).
var notInNSSFIPS = map[string]bool{"EdDSA": true, "ML-KEM": true, "ML-DSA": true, CapabilityTLSMLKEM: true, CapabilityTLSMLKEMBackport: true}

// fipsNote explains the shortened capabilities.
const fipsNote = "FIPS mode is on, so Java gets its cryptography from the system's NSS library, and Java's link to NSS cannot use EdDSA, X25519, ML-KEM or ML-DSA"

// limitToNSSFIPS takes away what the NSS FIPS module cannot do, and adds
// the FIPS primitive.
func limitToNSSFIPS(capabilities, primitives []string) ([]string, []string) {
	kept := []string{}
	for _, capability := range capabilities {
		if !notInNSSFIPS[capability] {
			kept = append(kept, capability)
		}
	}
	return kept, append(primitives, primitiveFIPSNSS)
}
