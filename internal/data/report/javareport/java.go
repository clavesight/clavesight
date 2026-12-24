// Package javareport is the part of a machine's report about Java: the
// installations with their settings, the programs running on them, and the
// cryptography libraries inside Java archives.
package javareport

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// The software's name among the parts of the machine's readiness
// (hostreport.PQPart.Name), which other checks look for.
const NameJava = "Java"

// Program is a Java program that was running.
type Program struct {
	// Name is what the program is called ("Apache Kafka"), NameFrom where
	// that came from ("known server", "jar manifest", "jar file name" or
	// "main class"), and Path the file or folder that gave it: the jar, or a
	// server's home folder. Path may be "".
	Name     string `json:"name"`
	NameFrom string `json:"name_from"`
	Path     string `json:"path,omitempty"`
	// Installation is the Java installation (folder) it ran on, "" if that
	// is not one the scan found. Its answer is the program's.
	Installation string `json:"installation,omitempty"`
	// Ports are the TCP ports it listens on, and Processes how many
	// processes of it ran.
	Ports     []int `json:"ports"`
	Processes int   `json:"processes"`
}

// Installation is one Java installation and its security settings, read from its
// files without running it (see package scan/host/collectors/java).
type Installation struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	Vendor  string `json:"vendor"`

	// ImageType is "JDK" (with the development tools) or "JRE".
	ImageType string `json:"image_type"`

	// FoundBy says how it was found: "JAVA_HOME", "Java folder" or
	// "registry". VersionFrom is the file the version was read from.
	FoundBy     string `json:"found_by"`
	VersionFrom string `json:"version_from,omitempty"`

	// TrustStore is the list of trusted CAs this Java uses by default
	// (its lib/security/cacerts, or jssecacerts if there is one), as named
	// in the report's trust_stores: when it is the same list as another
	// store (Red Hat's Java uses the system's), that store's name. Empty
	// if none was found. A program can still name its own.
	TrustStore string `json:"trust_store,omitempty"`

	// Package is the package it came from, if a package manager knows.
	Package *softwarereport.Package `json:"package"`
	// NotFromPackage: packages could be listed, and none owns this Java,
	// so it is not updated with the system.
	NotFromPackage bool `json:"not_from_package"`

	// HybridGroupInFiles says whether the key exchange group X25519MLKEM768
	// is in this Java's own TLS code, or null if its files could not tell:
	// vendors add the group to versions that came out without it.
	HybridGroupInFiles scalar.Tri `json:"hybrid_group_in_files"`

	// HybridGroupByDefault says whether that group is in the list this Java's
	// TLS offers when no setting says otherwise, or null if the list could not
	// be read (and in results from before Clavesight read it).
	HybridGroupByDefault scalar.Tri `json:"hybrid_group_by_default"`

	// NSSFIPSOnly is true for Red Hat's Java in FIPS mode, which has all its
	// cryptography from the NSS FIPS module and does without EdDSA, ML-KEM
	// and ML-DSA.
	NSSFIPSOnly bool `json:"nss_fips_only"`

	// Capabilities and Primitives are worked out from the facts here, as a
	// library's are, and so is CapabilitiesNote, which says why some
	// capabilities are missing. MLKEMSwitchedOff is true if the reason is a
	// setting that could be changed.
	Capabilities     []string `json:"-"`
	CapabilitiesNote string   `json:"-"`
	Primitives       []string `json:"-"`
	MLKEMSwitchedOff bool     `json:"-"`

	// FollowsCryptoPolicy is true or false, or null when there is no crypto
	// policy on this machine to follow; CryptoPolicyHow says how java.config is
	// brought in.
	FollowsCryptoPolicy scalar.Tri `json:"follows_crypto_policy"`
	CryptoPolicyHow     string     `json:"crypto_policy_how,omitempty"`

	// SettingsFiles lists every settings file read, in order: java.security
	// first, then the files it brings in. Later files win.
	SettingsFiles []string `json:"settings_files"`

	// Providers are the security providers in force, in order of use.
	Providers     []string `json:"security_providers"`
	ProvidersNote string   `json:"security_providers_note,omitempty"`

	// The two settings that refuse algorithms, as in force, with the lists
	// they include written out.
	TLSDisabledAlgorithms      []string `json:"tls_disabled_algorithms"`
	CertPathDisabledAlgorithms []string `json:"certpath_disabled_algorithms"`

	// Running are the programs running on this Java that were started with
	// settings of their own, which override those of its files.
	Running []Run `json:"running"`

	// Checks says, for each known weakness, whether the settings refuse
	// it. What is not refused is classified by the policy. RunningSettings
	// says which running programs were started with settings that switch
	// ML-KEM off or allow what the files refuse. Both are worked out.
	Checks          []settingreport.Check `json:"-"`
	RunningSettings []string              `json:"-"`
}

// Run is a running Java program's own settings.
type Run struct {
	Program string `json:"program"`

	// Container names the container it runs in ("Docker container web"), and is
	// empty for one of the machine's own. SecurityFile is then a file there.
	Container string `json:"container,omitempty"`

	// NamedGroups is the value of -Djdk.tls.namedGroups, the key exchange
	// groups the program was told to use.
	NamedGroups string `json:"named_groups,omitempty"`

	// ClientProtocols and ServerProtocols are the values of
	// -Djdk.tls.client.protocols and -Djdk.tls.server.protocols, the TLS
	// versions the program was told to use, such as "TLSv1.2,TLSv1.3".
	ClientProtocols string `json:"client_protocols,omitempty"`
	ServerProtocols string `json:"server_protocols,omitempty"`

	// SecurityFile is the file that -Djava.security.properties names, which
	// adds to java.security or, if SecurityReplaces is true, takes its place.
	SecurityFile     string `json:"security_file,omitempty"`
	SecurityReplaces bool   `json:"security_file_replaces"`

	// SecurityStatus says what came of that file: "read", "not read" (it
	// could not be) or "ignored" (this Java is set to ignore it). Empty
	// without a file.
	SecurityStatus string `json:"security_file_status,omitempty"`

	// The two settings that refuse algorithms, as in force for this program.
	// Empty unless the file was read.
	TLSDisabledAlgorithms      []string `json:"tls_disabled_algorithms"`
	CertPathDisabledAlgorithms []string `json:"certpath_disabled_algorithms"`
}

// The words for Run.SecurityStatus.
const (
	SecurityRead    = "read"
	SecurityNotRead = "not read"
	SecurityIgnored = "ignored"
)

// Library is a cryptography library found inside a Java archive (JAR,
// WAR or EAR) by the disk search.
type Library struct {
	Name     string `json:"name"`
	Artifact string `json:"artifact,omitempty"`
	Version  string `json:"version,omitempty"`

	// Group and MavenArtifact, when the archive's pom.properties gave
	// them; PURL is then "pkg:maven/<group>/<artifact>@<version>".
	Group         string `json:"group,omitempty"`
	MavenArtifact string `json:"maven_artifact,omitempty"`
	PURL          string `json:"purl,omitempty"`

	// Archive is the file on disk; Inside the path within it ("" for the
	// file itself), with "!" between archives inside archives.
	Archive string `json:"archive"`
	Inside  string `json:"inside,omitempty"`

	// Package is the package the archive came from, if a package manager
	// knows.
	Package *softwarereport.Package `json:"package"`

	IdentifiedBy string `json:"identified_by"`

	// FoundInFile is what its class files hold: algorithms ("ML-KEM"), and
	// for Bouncy Castle's TLS part "TLS", "X25519MLKEM768" if its TLS code
	// has that group, and "X25519MLKEM768 first" if the code lists it first.
	FoundInFile []string `json:"found_in_file"`

	// Capabilities and Primitives are worked out from it, as a library's are.
	Capabilities []string `json:"-"`
	Primitives   []string `json:"-"`
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartJava        = "java"         // Installation.Path
	PartJavaCheck   = "java_check"   // settingreport.CheckItem(Installation.Path, check name)
	PartJavaLibrary = "java_library" // LibraryItem (one archive can hold several)
)

// InstallationItem names a Java installation in the findings.
func InstallationItem(j Installation) string {
	return strings.TrimSpace("Java "+j.Version) + " (" + j.Path + ")"
}

// LibraryPart gives an archive library's part as people call it:
// "org.bouncycastle:bcprov-jdk18on" (from pom.properties) and
// "bcprov-jdk15on" become "bcprov"; "bcprov" stays as it is.
func LibraryPart(l Library) string {
	part := l.Artifact
	if at := strings.LastIndex(part, ":"); at >= 0 {
		part = part[at+1:]
	}
	if at := strings.Index(part, "-jdk"); at > 0 {
		part = part[:at]
	}
	return part
}

// LibraryPath gives where a library inside a Java archive is: the
// archive on disk, then "!" and the path within it, if it is inside
// another archive ("/opt/shop.war!WEB-INF/lib/bctls.jar").
func LibraryPath(l Library) string {
	if l.Inside != "" {
		return l.Archive + "!" + l.Inside
	}
	return l.Archive
}

// LibraryItem names a library inside a Java archive in the findings.
func LibraryItem(l Library) string {
	return strings.TrimSpace(l.Name+" "+l.Version) + " (" + LibraryPart(l) + ", " + LibraryPath(l) + ")"
}

// IsBouncyCastleTLS says whether a library inside a Java archive is
// Bouncy Castle's TLS part (bctls, bctls-fips, or a bundle or shaded copy
// that holds its TLS code): a TLS stack, counted in the TLS answer.
func IsBouncyCastleTLS(l Library) bool {
	return l.Name == "Bouncy Castle" && slices.Contains(l.FoundInFile, "TLS")
}
