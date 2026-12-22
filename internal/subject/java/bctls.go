package java

// This file looks inside Bouncy Castle's TLS part (bctls) for the
// post-quantum hybrid TLS group X25519MLKEM768, and for whether its
// default list offers it first.
//
// bctls is a whole TLS stack ("BCJSSE"), used by Java programs instead of
// Java's own TLS, so it has its own answer to whether it can use
// post-quantum key exchange. Its class names do not tell: every version
// from 1.80 holds ML-KEM classes. What was found with the jars from Maven
// Central and a small BCJSSE client and server against clavesight
// (December 2026):
//
//   - 1.80 (and older): no hybrid group. org/bouncycastle/tls/NamedGroup
//     names only pure MLKEM512/768/1024, under pre-standard numbers
//     (0x0512, 0x0768, 0x1024), and none is offered by default.
//   - 1.81 to 1.86.2: NamedGroup names X25519MLKEM768 (and from 1.86
//     SecP256r1MLKEM768 and SecP384r1MLKEM1024). A client offers them by
//     default, but after every classical group and with only an x25519
//     key share, so it gets ML-KEM only from a server that prefers it (an
//     OpenSSL 3.5 server asks for it with a HelloRetryRequest; a server
//     that follows the client's order gives x25519).
//   - 1.87: the default list (CANDIDATES_DEFAULT in
//     org/bouncycastle/jsse/provider/NamedGroupInfo) starts with
//     X25519MLKEM768, and the client sends its key share first, as Java 27
//     does.
//   - As a server, every version from 1.81 follows the client's order, so
//     a client that offers ML-KEM first gets it.
//   - The FIPS edition (bctls-fips 2.1.25 with bc-fips 2.1.3, the newest)
//     names X25519MLKEM768 too, but offered only P-256, P-384, P-521 and
//     the FFDHE groups: bc-fips has no ML-KEM, so the name is not enough.
//
// So two things are read: the group's name in NamedGroup.class, and the
// bytes that put X25519MLKEM768 (4588, 0x11EC) first in the default list,
// in NamedGroupInfo.class. Both classes are small (under 20 KB), and a
// "multi-release" jar has a second copy under META-INF/versions/9/; either
// copy counts.

import (
	"archive/zip"
	"bytes"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
)

// The class files read, as their paths end (a shaded copy has more in
// front, a multi-release jar's second copy has META-INF/versions/9/).
const (
	bcNamedGroupClass     = "org/bouncycastle/tls/NamedGroup.class"
	bcNamedGroupInfoClass = "org/bouncycastle/jsse/provider/NamedGroupInfo.class"
)

// bcDefaultFirst is the Java bytecode that stores X25519MLKEM768 as the
// first entry of an int array: dup (0x59), iconst_0 (0x03), sipush 4588
// (0x11 0x11 0xEC), iastore (0x4F). It is how 1.87 builds its default
// list; 1.86 starts the same list with bipush 29 (x25519).
var bcDefaultFirst = []byte{0x59, 0x03, 0x11, 0x11, 0xEC, 0x4F}

// bcTLSFacts is what one archive's Bouncy Castle TLS classes say.
type bcTLSFacts struct {
	read   bool // NamedGroup.class was there and read
	hybrid bool // it names X25519MLKEM768
	first  bool // the default list starts with it
}

// readBCTLSClass reads one of the two classes, if name is one of them,
// and adds what it says to facts. What it unpacks is taken from budget.
func readBCTLSClass(f *zip.File, budget *unpackBudget, name string, facts *bcTLSFacts) {
	isGroup := strings.HasSuffix(name, bcNamedGroupClass)
	isInfo := strings.HasSuffix(name, bcNamedGroupInfoClass)
	if !isGroup && !isInfo {
		return
	}
	content := budget.read(f, 1<<20)
	if content == nil {
		return
	}
	if isGroup {
		facts.read = true
		facts.hybrid = facts.hybrid || bytes.Contains(content, hybridGroupName)
	} else {
		facts.first = facts.first || bytes.Contains(content, bcDefaultFirst)
	}
}

// found names what was read, for the report's FoundInFile.
func (facts bcTLSFacts) found() []string {
	if !facts.read {
		return nil
	}
	found := []string{catalogue.ArchiveTLS}
	if facts.hybrid {
		found = append(found, catalogue.HybridGroup)
		if facts.first {
			found = append(found, catalogue.ArchiveHybridFirst)
		}
	}
	return found
}

// isBCTLSFIPS says whether a Bouncy Castle TLS archive is the FIPS
// edition. Its manifest says "Bundle-SymbolicName: bctls" like the other,
// so the version tells them apart: the ordinary bctls is numbered 1.5x to
// 1.8x, the FIPS edition 1.0.x and 2.x (Maven Central, December 2026).
func isBCTLSFIPS(artifact, version string) bool {
	if strings.Contains(artifact, "fips") {
		return true
	}
	return strings.HasPrefix(version, "1.0.") || strings.HasPrefix(version, "2.")
}
