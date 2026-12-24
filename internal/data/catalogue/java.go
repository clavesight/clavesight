package catalogue

import (
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// The version primitives. Each Java version falls into exactly one.
const (
	java7  = "Java-7-or-older"  // no TLS 1.3; no longer updated by most vendors
	java8  = "Java-8"           // no post-quantum algorithms; TLS 1.3 only from 8u261
	java9  = "Java-9-to-23"     // no ML-KEM or ML-DSA
	java24 = "Java-24-to-26"    // ML-KEM and ML-DSA as APIs, but TLS does not use ML-KEM
	java27 = "Java-27-or-later" // TLS offers X25519MLKEM768 first by default (JEP 527)

	// javaFIPS is added, whatever the version, when Red Hat's Java runs in
	// FIPS mode through the NSS FIPS module.
	javaFIPS = "Java-FIPS-no-post-quantum"

	// javaTLSOff is added to Java 27 or later when its settings refuse
	// X25519MLKEM768, its only default post-quantum group, or when the group
	// is not in its files; and to any Java that has it but not by default.
	javaTLSOff = "Java-TLS-ML-KEM-disabled"

	// javaBackport replaces the version's primitive for a Java older than 27
	// whose files hold X25519MLKEM768 when its default list could not be
	// read: the group was backported, but whether it is on is not known.
	javaBackport = "Java-TLS-ML-KEM-backported"
)

const (
	// JavaTLSMLKEM is the capability of a Java whose TLS offers ML-KEM.
	// Java 24 added ML-KEM only as an API (KEM); TLS 1.3 gained the hybrid
	// groups X25519MLKEM768 (on by default, first), SecP256r1MLKEM768 and
	// SecP384r1MLKEM1024 in Java 27 (JEP 527). Vendors are backporting it
	// (Oracle: 17.0.22, 21.0.14, 25.0.5), so the Java's own files are read
	// (collectors/java) and the version only decides when they tell nothing.
	JavaTLSMLKEM = "ML-KEM in TLS"

	// JavaTLSMLKEMBackport is the capability of a Java older than 27 whose
	// TLS code holds X25519MLKEM768 when it is not known whether it is on.
	JavaTLSMLKEMBackport = "ML-KEM in TLS (backported; may be off by default)"

	eddsa = "EdDSA"
)

// JavaEvidence is what a scan saw of a Java installation.
type JavaEvidence struct {
	Vendor, Version string

	// HybridGroup says whether X25519MLKEM768 is in the Java's TLS code;
	// Unknown if its files could not tell.
	HybridGroup scalar.Tri

	// ByDefault says whether the group is in the list its TLS offers unless
	// told otherwise; Unknown if the list could not be read.
	ByDefault scalar.Tri

	// Refused is set when its settings refuse X25519MLKEM768, and NSSFIPS
	// when all its cryptography is the NSS FIPS module's.
	Refused, NSSFIPS bool
}

// JavaLimit says why a Java can do less than its version suggests.
type JavaLimit int

const (
	JavaNotLimited   JavaLimit = iota
	JavaWithoutGroup           // X25519MLKEM768 is not in its files
	JavaNotByDefault           // it has the group, but offers it only when told to
	JavaRefuses                // its settings refuse the group
	JavaInFIPSMode             // it has only what the NSS FIPS module gives it
)

// notInNSSFIPS are the capabilities Red Hat's Java loses in FIPS mode,
// where it uses only the NSS FIPS module (the SunPKCS11 provider) for
// cryptography. Checked on AlmaLinux 10 (NSS 3.124) with Java 21 and 25:
// ML-KEM, ML-DSA, X25519 and Ed25519 were all "not available", and TLS
// offered only the P-256/384/521 and FFDHE groups. This is a limit of
// Java's SunPKCS11 provider, not of NSS: NSS's own TLS, on the same
// machine in FIPS mode, negotiated SecP256r1MLKEM768 (checked with a small
// NSS client, December 2026).
var notInNSSFIPS = []string{eddsa, MLKEM, MLDSA, JavaTLSMLKEM, JavaTLSMLKEMBackport}

// Java gives what a Java installation can do, and what limits it.
func Java(seen JavaEvidence) (Abilities, JavaLimit) {
	result := Abilities{Capabilities: []string{}, Primitives: []string{}}
	limit := JavaNotLimited
	v, known := parseJavaVersion(seen.Version)
	if known {
		result = v.abilities()
	}
	lose := func(capabilities ...string) {
		result.Capabilities = slices.DeleteFunc(result.Capabilities, func(c string) bool { return slices.Contains(capabilities, c) })
	}

	// What its own files say, which can overrule the version.
	switch {
	case seen.HybridGroup.IsYes() && seen.ByDefault.IsNo():
		if result.Can(JavaTLSMLKEM) { // a Java 27, by its version
			lose(JavaTLSMLKEM)
			result.Primitives = append(result.Primitives, javaTLSOff)
		} else {
			result.Primitives = []string{javaTLSOff}
		}
		limit = JavaNotByDefault
	case seen.HybridGroup.IsYes() && (seen.ByDefault.IsYes() || backportOnByDefault(seen.Vendor, v)):
		// Judged like a Java 27, to which its settings then apply too.
		lose(JavaTLSMLKEM) // a Java 27 has it already
		result.Capabilities = append(result.Capabilities, JavaTLSMLKEM)
		result.Primitives = []string{java27}
	case seen.HybridGroup.IsYes() && known && v.major < 27:
		result.Capabilities = append(result.Capabilities, JavaTLSMLKEMBackport)
		result.Primitives = []string{javaBackport}
	case seen.HybridGroup.IsNo():
		if result.Can(JavaTLSMLKEM) {
			lose(JavaTLSMLKEM)
			result.Primitives = append(result.Primitives, javaTLSOff)
		}
		limit = JavaWithoutGroup
	}

	if seen.Refused {
		switch {
		case result.Can(JavaTLSMLKEMBackport):
			result.Primitives = []string{javaTLSOff}
			limit = JavaRefuses
		case result.Can(JavaTLSMLKEM):
			result.Primitives = append(result.Primitives, javaTLSOff)
			limit = JavaRefuses
		}
		lose(JavaTLSMLKEM, JavaTLSMLKEMBackport)
	}
	if seen.NSSFIPS {
		lose(notInNSSFIPS...)
		result.Primitives = append(result.Primitives, javaFIPS)
		limit = JavaInFIPSMode
	}
	return result, limit
}

// backportOnByDefault says whether a Java's backported hybrid group is
// known to be on without any setting, for when its default list was not read:
// results saved before Clavesight read it. Only Oracle's Java 25.0.5 and later
// updates of 25 have been seen: 25.0.5.1 offered X25519MLKEM768 as a client
// and accepted it as a server (December 2026). Other vendors, and Oracle's
// backports to 17 and 21, have not been tried.
func backportOnByDefault(vendor string, v javaVersion) bool {
	return vendor == "Oracle Corporation" && v.major == 25 && v.update >= 5
}

// javaVersion is a Java version split into the numbers that matter.
type javaVersion struct {
	major  int // 8 for "1.8.0_514", 21 for "21.0.5"
	update int // 514 for "1.8.0_514", 5 for "21.0.5"; 0 if not given
}

// parseJavaVersion reads a Java version string. Java 8 and older call
// themselves "1.x" ("1.8.0_514", where 514 is the update); Java 9 and
// later start with the real number ("21.0.13.1", "25"). Anything after
// "-" or "+" ("1.8.0_514-b01", "21.0.5+11") is a build number and is
// ignored.
func parseJavaVersion(text string) (javaVersion, bool) {
	text = strings.TrimSpace(text)
	if cut := strings.IndexAny(text, "-+ "); cut >= 0 {
		text = text[:cut]
	}
	if text == "" {
		return javaVersion{}, false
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
		return javaVersion{}, false
	}
	// From Java 9 the update is the third number ("21.0.5"; "25" has none).
	if major >= 9 && len(parts) > 2 {
		update, _ = strconv.Atoi(parts[2])
	}
	return javaVersion{major: major, update: update}, true
}

// JavaFollowsIncludes says whether a Java follows the "include <file>" lines
// of its security files: from 24 on, and one whose version is not known is
// taken to be new. An older one takes "include" for a setting.
func JavaFollowsIncludes(version string) bool {
	v, known := parseJavaVersion(version)
	return !known || v.major >= 24
}

// abilities gives what a version can do. Only facts that are certain from
// the version are given.
func (v javaVersion) abilities() Abilities {
	capabilities := []string{}
	if v.major >= 11 || (v.major == 8 && v.update >= 261) {
		capabilities = append(capabilities, TLS13)
	}
	if v.major >= 15 {
		capabilities = append(capabilities, eddsa)
	}
	if v.major >= 24 {
		capabilities = append(capabilities, MLKEM, MLDSA)
	}
	if v.major >= 27 {
		capabilities = append(capabilities, JavaTLSMLKEM)
	}
	primitive := java27
	switch {
	case v.major <= 7:
		primitive = java7
	case v.major == 8:
		primitive = java8
	case v.major <= 23:
		primitive = java9
	case v.major <= 26:
		primitive = java24
	}
	return Abilities{Capabilities: capabilities, Primitives: []string{primitive}}
}

// The policy's rule names for Bouncy Castle's algorithms part (bcprov, or
// bc-fips) found in a Java archive. They go by what its class files hold,
// not by version: ML-KEM's classes are there or not. Like Libgcrypt, it is
// a toolbox of algorithms rather than TLS, so it is judged on having
// ML-KEM, though not counted in the TLS answer.
const (
	bouncyCastleWith    = "Bouncy-Castle-with-ML-KEM"
	bouncyCastleWithout = "Bouncy-Castle-without-ML-KEM"
)

// The policy's rule names for Bouncy Castle's TLS part (bctls, or
// bctls-fips), which is a TLS stack of its own and counts in the TLS answer.
const (
	BouncyCastleTLSFirst   = "Bouncy-Castle-TLS-with-ML-KEM"            // X25519MLKEM768 offered first (1.87 and later)
	BouncyCastleTLSLater   = "Bouncy-Castle-TLS-ML-KEM-after-classical" // offered after the classical groups (1.81 to 1.86)
	BouncyCastleTLSWithout = "Bouncy-Castle-TLS-without-ML-KEM"         // not offered (1.80 and older, the FIPS edition)
)

// What a Java archive's class files can hold besides the algorithms.
const (
	// ArchiveTLS: Bouncy Castle's TLS code, so it is a TLS stack.
	ArchiveTLS = "TLS"
	// ArchiveHybridFirst: that code's default list of groups starts with
	// HybridGroup.
	ArchiveHybridFirst = HybridGroup + " first"
)

// BouncyCastle is the name of the library.
const BouncyCastle = "Bouncy Castle"

// JavaLibrary gives what a library in a Java archive can do. found is what its
// class files hold: algorithms, ArchiveTLS, HybridGroup, ArchiveHybridFirst.
// part is Bouncy Castle's part ("bcprov", "bctls-fips"). The other parts
// (bcpkix, bcmail, ...) hold no algorithms of their own, and the other
// libraries found in archives have no rules yet.
//
// The FIPS edition of the TLS part does not offer the group though its code
// names it: with bc-fips, which has no ML-KEM, it offered no ML-KEM group at
// all.
func JavaLibrary(name, part string, found []string) Abilities {
	result := Abilities{Capabilities: []string{}, Primitives: []string{}}
	for _, algorithm := range []string{MLKEM, MLDSA, SLHDSA, ArchiveTLS} {
		if slices.Contains(found, algorithm) {
			result.Capabilities = append(result.Capabilities, algorithm)
		}
	}
	switch {
	case name != BouncyCastle:
	case result.Can(ArchiveTLS):
		primitive := BouncyCastleTLSWithout
		switch {
		case slices.Contains(found, ArchiveHybridFirst):
			primitive = BouncyCastleTLSFirst
			result.Capabilities = append(result.Capabilities, HybridGroup+" in TLS (offered first)")
		case slices.Contains(found, HybridGroup) && !strings.Contains(part, "fips"):
			primitive = BouncyCastleTLSLater
			result.Capabilities = append(result.Capabilities, HybridGroup+" in TLS (offered after the classical groups)")
		}
		result.Primitives = []string{primitive}
	case part == "bcprov" || part == "bc-fips":
		result.Primitives = []string{bouncyCastleWithout}
		if result.Can(MLKEM) {
			result.Primitives = []string{bouncyCastleWith}
		}
	}
	return result
}

func javaPrimitives() []string {
	return []string{java7, java8, java9, java24, java27, javaFIPS, javaTLSOff, javaBackport,
		bouncyCastleWith, bouncyCastleWithout, BouncyCastleTLSFirst, BouncyCastleTLSLater, BouncyCastleTLSWithout}
}
