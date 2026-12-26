package java

// This file looks inside Java archives (JAR, WAR and EAR files, which are
// zip files) for cryptography libraries such as Bouncy Castle.
//
// Applications often carry their libraries inside themselves: a web
// application (WAR) has them in WEB-INF/lib, a Spring Boot application
// (JAR) in BOOT-INF/lib, an enterprise application (EAR) holds whole WARs.
// So an archive inside an archive is opened too, up to maxArchiveDepth
// levels, in memory (nothing is unpacked to disk). How much is unpacked from
// one archive on disk has a limit (unpack.go).
//
// A library is recognised, in order, by:
//   - META-INF/maven/<group>/<artifact>/pom.properties, which Maven
//     builds include: the exact group, artifact and version;
//   - its manifest (META-INF/MANIFEST.MF): Bouncy Castle has no
//     pom.properties, but says "Bundle-SymbolicName: bcprov" and
//     "Bundle-Version: 1.87";
//   - its file name, such as bcprov-jdk18on-1.87.jar.
//
// Without any of those, its class files still show it, with its version
// unknown: at the top of the archive (org/bouncycastle/…) it is the
// library itself or a bundle that includes it ("class files"); moved
// under another package (com/example/shaded/org/bouncycastle/…) it is a
// "shaded" copy, renamed inside another program. Shaded copies are found
// only if the original package path is kept inside the new one.
//
// What a library can do is read from the class files it contains, not
// guessed from its version: a class name containing "MLKEM" means it has
// ML-KEM.

import (
	"archive/zip"
	"bufio"
	"bytes"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
)

// maxArchiveDepth is how many archives inside archives are opened: an EAR
// holding a WAR holding a JAR is three.
const maxArchiveDepth = 3

// maxNestedSize is the largest archive inside an archive that is read
// into memory.
const maxNestedSize = 256 << 20

// ArchiveLibrary is one cryptography library found in an archive.
type ArchiveLibrary struct {
	Name     string // "Bouncy Castle"
	Artifact string // "bcprov", "bctls", "org.bouncycastle:bcprov-jdk18on"
	Version  string // "" if unknown

	// Group and MavenArtifact are set when pom.properties gave them, for
	// the package identifier (purl) "pkg:maven/<group>/<artifact>@<version>".
	Group         string
	MavenArtifact string

	// Archive is the outermost file on disk; Inside is the path within it,
	// "" for the file itself, or "WEB-INF/lib/bcprov.jar" (with "!"
	// between levels: "app.war!WEB-INF/lib/x.jar").
	Archive string
	Inside  string

	IdentifiedBy string // "pom.properties", "manifest", "file name" or "class files (shaded)"
	// FoundInFile is what its class files hold (javareport.Library).
	FoundInFile []string
}

// javaLibrary is one entry of the table of libraries looked for.
type javaLibrary struct {
	name string

	// groups are Maven group IDs ("org.bouncycastle"); artifacts, if
	// given, are the starts of the artifact IDs that count within those
	// groups (io.netty has many artifacts, only netty-tcnative counts).
	// bundles are
	// manifest Bundle-SymbolicName values, files are file name patterns,
	// and classes is the package folder of its class files, for spotting
	// shaded copies.
	groups    []string
	artifacts []string
	bundles   []string
	files     []string
	classes   string
	// notClasses is a folder in classes that is of something else.
	notClasses string

	// capabilities are given when a class name contains the key.
	capabilities map[string]string
}

// pqCapabilities are the post-quantum class name markers.
var pqCapabilities = map[string]string{"mlkem": catalogue.MLKEM, "mldsa": catalogue.MLDSA, "slhdsa": catalogue.SLHDSA}

// javaLibraries is the table, checked against the real jars from Maven
// Central (December 2026) where marked.
var javaLibraries = []javaLibrary{
	// Bouncy Castle: bcprov (the provider), bctls (TLS), bcpkix, bcutil,
	// bc-fips (the FIPS edition, "bcfips"). Checked: bcprov-jdk18on 1.87,
	// bctls-jdk18on 1.87, bcprov-jdk15on 1.70, bc-fips 2.1.3.
	{name: catalogue.BouncyCastle, groups: []string{"org.bouncycastle"},
		bundles: []string{"bcprov", "bctls", "bcpkix", "bcutil", "bcfips", "bctls-fips", "bcpkix-fips", "bcpg", "bcmail", "bcjmail"},
		files: []string{"bcprov-*.jar", "bctls-*.jar", "bcpkix-*.jar", "bcutil-*.jar", "bc-fips-*.jar", "bctls-fips-*.jar", "bcpkix-fips-*.jar",
			"bcmail-*.jar", "bcjmail-*.jar", "bcpg-*.jar"},
		classes: "org/bouncycastle/", capabilities: pqCapabilities},
	// Conscrypt: Google's provider, with BoringSSL built in.
	{name: "Conscrypt (contains BoringSSL)", groups: []string{"org.conscrypt"}, files: []string{"conscrypt-*.jar"}, classes: "org/conscrypt/"},
	// Netty tcnative: OpenSSL or BoringSSL built in, for Netty servers.
	{name: "Netty tcnative (contains OpenSSL or BoringSSL)", groups: []string{"io.netty"}, artifacts: []string{"netty-tcnative"}, files: []string{"netty-tcnative*.jar"}, classes: "io/netty/internal/tcnative/"},
	// Amazon Corretto Crypto Provider: AWS-LC built in.
	{name: "Amazon Corretto Crypto Provider (contains AWS-LC)", groups: []string{"software.amazon.cryptools"}, files: []string{"AmazonCorrettoCryptoProvider-*.jar"}, classes: "com/amazon/corretto/crypto/provider/"},
	// Tink: Google's cryptography library.
	{name: "Tink", groups: []string{"com.google.crypto.tink"}, files: []string{"tink-*.jar"}, classes: "com/google/crypto/tink/", capabilities: pqCapabilities},
	// SSH libraries (catalogue/javassh.go). MINA SSHD is several archives, and the client and
	// the server are in this one.
	{name: catalogue.JSch, groups: []string{"com.jcraft", "com.github.mwiede"}, artifacts: []string{"jsch"}, bundles: []string{"com.jcraft.jsch", "com.github.mwiede.jsch"},
		files: []string{"jsch-[0-9]*.jar", "jsch.jar"}, classes: "com/jcraft/jsch/", notClasses: "com/jcraft/jsch/agentproxy/", capabilities: pqCapabilities},
	{name: catalogue.MinaSSH, groups: []string{"org.apache.sshd"}, artifacts: []string{"sshd-core"}, files: []string{"sshd-core-*.jar"}, classes: "org/apache/sshd/client/"},
	{name: catalogue.SSHJ, groups: []string{"com.hierynomus"}, artifacts: []string{"sshj"}, bundles: []string{"com.hierynomus.sshj"}, files: []string{"sshj-*.jar"},
		classes: "net/schmizz/sshj/", capabilities: pqCapabilities},
	{name: catalogue.Trilead, groups: []string{"com.trilead", "org.jenkins-ci"}, artifacts: []string{"trilead-ssh2"}, files: []string{"trilead-ssh2-*.jar"}, classes: "com/trilead/ssh2/"},
	{name: catalogue.Ganymed, groups: []string{"ch.ethz.ganymed"}, artifacts: []string{"ganymed-ssh2"}, files: []string{"ganymed-ssh2-*.jar"}, classes: "ch/ethz/ssh2/"},
}

// IsArchive says whether a file name is a Java archive.
func IsArchive(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".jar", ".war", ".ear":
		return true
	}
	return false
}

// ScanArchive lists the cryptography libraries in a Java archive on disk
// (path as reported; file is where to open it, which differs only in the
// tests). An archive with more packed inside it than its limit (unpack.go)
// gives what was found and ErrReadInPart.
func ScanArchive(reportPath, file string) ([]ArchiveLibrary, error) {
	archive, opened, err := openZip(file)
	if err != nil {
		return nil, err
	}
	defer opened.Close()
	info, err := opened.Stat()
	if err != nil {
		return nil, err
	}
	budget := newUnpackBudget(info.Size())
	found := scanZip(archive, budget, reportPath, "", path.Base(reportPath), 1)
	sort.SliceStable(found, func(i, j int) bool { return found[i].Inside < found[j].Inside })
	if budget.reached {
		return found, ErrReadInPart
	}
	return found, nil
}

// archiveFacts is what one archive says about itself.
type archiveFacts struct {
	poms         []map[string]string // each pom.properties
	manifest     map[string]string
	classFolders map[string]bool // table entries whose class files are present
	topLevel     map[string]bool // … at the top of the archive, not moved (shaded) under another package
	capabilities map[string]bool // capability markers found in class names
	bcTLS        bcTLSFacts      // Bouncy Castle's TLS classes (bctls.go)
	nested       []*zip.File     // archives inside it
}

// scanZip looks at one archive (on disk or read from another one). What it
// unpacks is taken from budget, the archive on disk's.
func scanZip(r *zip.Reader, budget *unpackBudget, archivePath, inside, fileName string, depth int) []ArchiveLibrary {
	facts := archiveFacts{manifest: map[string]string{}, classFolders: map[string]bool{}, topLevel: map[string]bool{}, capabilities: map[string]bool{}}
	for _, f := range r.File {
		name := f.Name
		switch {
		case strings.HasPrefix(name, "META-INF/maven/") && strings.HasSuffix(name, "/pom.properties"):
			if values := readSmallEntry(f, budget, propertiesValues); values != nil {
				facts.poms = append(facts.poms, values)
			}
		case name == "META-INF/MANIFEST.MF":
			if values := readSmallEntry(f, budget, manifestValues); values != nil {
				facts.manifest = values
			}
		case IsArchive(name) && depth < maxArchiveDepth:
			facts.nested = append(facts.nested, f)
		case strings.HasSuffix(name, ".class"):
			readBCTLSClass(f, budget, name, &facts.bcTLS) // only two of Bouncy Castle's classes are read
			for i, library := range javaLibraries {
				if strings.Contains(name, library.classes) && (library.notClasses == "" || !strings.Contains(name, library.notClasses)) {
					facts.classFolders[javaLibraries[i].name] = true
					// Java 9 "multi-release" jars repeat classes under
					// META-INF/versions/<n>/; those are still top level.
					if strings.HasPrefix(stripVersions(name), library.classes) {
						facts.topLevel[javaLibraries[i].name] = true
					}
					lower := strings.ToLower(name)
					for marker := range library.capabilities {
						if strings.Contains(lower, marker) {
							facts.capabilities[marker] = true
						}
					}
				}
			}
		}
	}

	found := identify(facts, archivePath, inside, fileName)

	// Archives inside this one. One too large for what is left of the
	// budget is not unpacked at all: half an archive cannot be read.
	for _, f := range facts.nested {
		if f.UncompressedSize64 > maxNestedSize || !budget.fits(f) {
			continue
		}
		data := budget.read(f, maxNestedSize)
		if data == nil {
			continue
		}
		nested, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			continue
		}
		where := f.Name
		if inside != "" {
			where = inside + "!" + f.Name
		}
		found = append(found, scanZip(nested, budget, archivePath, where, path.Base(f.Name), depth+1)...)
	}
	return found
}

// identify decides which table libraries one archive is.
func identify(facts archiveFacts, archivePath, inside, fileName string) []ArchiveLibrary {
	found := []ArchiveLibrary{}
	for _, library := range javaLibraries {
		result := ArchiveLibrary{Name: library.name, Archive: archivePath, Inside: inside}

		switch {
		case matchPom(facts.poms, library, &result):
			result.IdentifiedBy = "pom.properties"
		case contains(library.bundles, facts.manifest["Bundle-SymbolicName"]):
			result.IdentifiedBy = "manifest"
			result.Artifact = facts.manifest["Bundle-SymbolicName"]
			result.Version = firstNonEmpty(facts.manifest["Bundle-Version"], facts.manifest["Implementation-Version"])
		case matchesAnyName(fileName, library.files):
			result.IdentifiedBy = "file name"
			result.Artifact, result.Version = nameAndVersion(fileName)
		case isSibling(facts.poms, library):
			continue // it has some of the same package names
		case facts.topLevel[library.name]:
			result.IdentifiedBy = "class files"
		case facts.classFolders[library.name]:
			// Its classes are here, moved under another package: a
			// shaded copy inside another program.
			result.IdentifiedBy = "class files (shaded)"
		default:
			continue
		}

		result.FoundInFile = []string{}
		for _, marker := range []string{"mlkem", "mldsa", "slhdsa"} {
			if facts.capabilities[marker] && library.capabilities[marker] != "" {
				result.FoundInFile = append(result.FoundInFile, library.capabilities[marker])
			}
		}
		if library.name == catalogue.BouncyCastle {
			// The FIPS edition's manifest says "bctls", like the other.
			if result.Artifact == "bctls" && isBCTLSFIPS(result.Artifact, result.Version) {
				result.Artifact = "bctls-fips"
			}
			result.FoundInFile = append(result.FoundInFile, facts.bcTLS.found()...)
		}
		found = append(found, result)
	}
	return found
}

// stripVersions removes a multi-release jar's "META-INF/versions/17/".
func stripVersions(name string) string {
	rest, found := strings.CutPrefix(name, "META-INF/versions/")
	if !found {
		return name
	}
	if _, after, found := strings.Cut(rest, "/"); found {
		return after
	}
	return name
}

// matchPom looks for a pom.properties of one of the library's groups.
func matchPom(poms []map[string]string, library javaLibrary, result *ArchiveLibrary) bool {
	for _, pom := range poms {
		if contains(library.groups, pom["groupId"]) && startsWithAny(pom["artifactId"], library.artifacts) {
			result.Group, result.MavenArtifact, result.Version = pom["groupId"], pom["artifactId"], pom["version"]
			result.Artifact = pom["groupId"] + ":" + pom["artifactId"]
			return true
		}
	}
	return false
}

// isSibling says whether an archive's pom.properties name another part of a library that
// has several, only some of which count (artifacts).
func isSibling(poms []map[string]string, library javaLibrary) bool {
	for _, pom := range poms {
		if len(library.artifacts) > 0 && contains(library.groups, pom["groupId"]) {
			return true
		}
	}
	return false
}

// versionInName finds the version at the end of a jar's name:
// "bcprov-jdk18on-1.87.jar" gives "bcprov-jdk18on" and "1.87".
var versionInName = regexp.MustCompile(`^(.+?)-(\d+(?:\.\d+)+[A-Za-z0-9.-]*)\.jar$`)

func nameAndVersion(fileName string) (string, string) {
	if match := versionInName.FindStringSubmatch(fileName); match != nil {
		return match[1], match[2]
	}
	return strings.TrimSuffix(fileName, path.Ext(fileName)), ""
}

// readSmallEntry reads the start (up to 64 KiB) of a small text entry with a
// parser. What it unpacks is taken from budget.
func readSmallEntry(f *zip.File, budget *unpackBudget, parse func(io.Reader) map[string]string) map[string]string {
	data := budget.read(f, 64*1024)
	if data == nil {
		return nil
	}
	return parse(bytes.NewReader(data))
}

// propertiesValues reads key=value lines (pom.properties).
func propertiesValues(r io.Reader) map[string]string {
	values := map[string]string{}
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if key, value, found := strings.Cut(line, "="); found {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return values
}

// manifestValues reads a manifest's main section (see readManifest).
func manifestValues(r io.Reader) map[string]string {
	values := map[string]string{}
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if line == "" {
			break
		}
		if key, value, found := strings.Cut(line, ":"); found {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return values
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if value != "" && strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}

// startsWithAny is true if value is one of the prefixes, or one and a "-" with
// more, or if there are none.
func startsWithAny(value string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, prefix := range prefixes {
		if value == prefix || strings.HasPrefix(value, prefix+"-") {
			return true
		}
	}
	return false
}

func matchesAnyName(name string, patterns []string) bool {
	for _, pattern := range patterns {
		if matched, _ := path.Match(pattern, name); matched {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
