package catalogue

import (
	"slices"

	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// SSH libraries in Java archives. What each offers was measured on 2026-12-26 with Java 21 and
// 25, by reading the first message that a client made with it sent:
//
//   - JSch (the one that is kept up, com.github.mwiede) offers ML-KEM from 0.2.25, on Java 24
//     and later, or with Bouncy Castle: 0.2.25 with 1.81, but 2.28.10 only with 1.84. The code
//     is in 0.2.22 to 0.2.24 too, switched off. The first JSch (com.jcraft) ended at 0.1.55;
//   - Apache MINA SSHD takes it all from Bouncy Castle, whatever the Java: sntrup761 from 2.13
//     (with 1.78.1), and ML-KEM behind it from 2.15 (2.21 only with 1.84);
//   - SSHJ offers it from 0.50, with Bouncy Castle 1.79 (which it cannot do without);
//   - Trilead (Jenkins' copy too) and Ganymed SSH-2 have none.

// The names of these libraries.
const (
	JSch    = "JSch"
	MinaSSH = "Apache MINA SSHD"
	SSHJ    = "SSHJ"
	Trilead = "Trilead SSH-2"
	Ganymed = "Ganymed SSH-2"
)

// IsJavaSSH says whether a name is that of one of these libraries.
func IsJavaSSH(name string) bool {
	return slices.Contains([]string{JSch, MinaSSH, SSHJ, Trilead, Ganymed}, name)
}

// JavaSSHOffer says whether one of these libraries offers post-quantum key exchange, and why.
// found is what its class files hold. bouncyCastle is the version of the Bouncy Castle beside
// it, "" if there is none or its version is not known.
func JavaSSHOffer(name, version string, found []string, bouncyCastle string) (offer Offer, why string) {
	known := vercmp.Readable(version)
	with := func(want ...int) bool { return vercmp.Readable(bouncyCastle) && vercmp.AtLeast(bouncyCastle, want...) }
	const none = "this version has no ML-KEM. To fix: "
	switch name {
	case JSch:
		switch {
		case known && !vercmp.AtLeast(version, 0, 2, 25), !known && !slices.Contains(found, MLKEM):
			return OfferNo, none + "upgrade to 0.2.25 or later of `com.github.mwiede:jsch`, and run it on Java 24 or later"
		case known && with(1, 84):
			return OfferYes, "offers mlkem768x25519-sha256 first, with the Bouncy Castle beside it"
		}
		return OfferUnknown, "it offers ML-KEM if it runs on Java 24 or later, or has Bouncy Castle 1.84 or later beside it"
	case MinaSSH:
		switch {
		case !known:
			return OfferUnknown, "version not known"
		case !vercmp.AtLeast(version, 2, 13):
			return OfferNo, "this version has no post-quantum key exchange. To fix: upgrade to 2.15 or later, with Bouncy Castle 1.84 or later beside it"
		case with(1, 78, 1):
			return OfferYes, "offers sntrup761x25519-sha512 first, with the Bouncy Castle beside it"
		case vercmp.Readable(bouncyCastle):
			return OfferNo, "it takes post-quantum key exchange from Bouncy Castle, and version " + bouncyCastle + " is too old. To fix: use Bouncy Castle 1.84 or later"
		}
		return OfferUnknown, "it has post-quantum key exchange only with Bouncy Castle, which was not found beside it"
	case SSHJ:
		switch {
		case known && !vercmp.AtLeast(version, 0, 50), !known && !slices.Contains(found, MLKEM):
			return OfferNo, none + "upgrade to 0.50 or later"
		case with(1, 79):
			return OfferYes, "offers mlkem768x25519-sha256 first"
		case vercmp.Readable(bouncyCastle):
			return OfferNo, "it takes ML-KEM from Bouncy Castle, and version " + bouncyCastle + " has none. To fix: use Bouncy Castle 1.79 or later"
		}
		return OfferUnknown, "it offers ML-KEM with Bouncy Castle 1.79 or later, which was not found beside it"
	}
	return OfferNo, "this library has no post-quantum key exchange, in any release. To fix: use another, such as JSch 0.2.25 or later on Java 24"
}
