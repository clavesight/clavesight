package java

import (
	"archive/zip"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// write writes a sample file under root.
func write(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// javaProgram writes an empty bin/java, which is all isJavaHome needs.
func javaProgram(t *testing.T, root, home string) {
	write(t, root, filepath.Join(home, "bin", "java"), "")
}

// The settings shipped with Temurin 25 (shortened), as in its java.security.
const temurinSettings = `security.provider.1=SUN
security.provider.2=SunRsaSign
security.provider.3=SunEC
jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1 jdkCA & usage TLSServer, \
    RSA keySize < 1024, DSA keySize < 1024, EC keySize < 224, \
    SHA1 usage SignedJAR & denyAfter 2019-01-01
jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, DTLSv1.0, RC4, DES, \
    MD5withRSA, DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL, \
    ECDH, TLS_RSA_*, rsa_pkcs1_sha1 usage HandshakeSignature, \
    ecdsa_sha1 usage HandshakeSignature, dsa_sha1 usage HandshakeSignature
`

// The crypto policy's java.config from RHEL 9 DEFAULT (shortened).
const rhelJavaConfig = `jdk.certpath.disabledAlgorithms=MD2, MD5withRSA, SHA1withRSA, SHA1withDSA, SHA1withECDSA, RSA keySize < 2048, DSA keySize < 2048, DH keySize < 2048, EC keySize < 256, SHA1, MD5
jdk.tls.disabledAlgorithms=MD5withRSA, SHA1withRSA, SHA1withECDSA, RSA keySize < 2048, DH keySize < 2048, EC keySize < 256, TLSv1.1, TLSv1, SSLv3, SSLv2, DH_anon, ECDH_anon, ECDH, 3DES_EDE_CBC, RC4_128, anon, NULL
`

// statuses gives "name=status" for each check, for comparing.
func statuses(checks []settingreport.Check) map[string]string {
	result := map[string]string{}
	for _, c := range checks {
		result[c.Name] = c.Status
	}
	return result
}

// worked is an installation as the report has it, with what it does worked out.
func worked(i Installation) javareport.Installation {
	j := ToReport(i)
	answer(&j)
	return j
}

func TestPropertyLines(t *testing.T) {
	text := "# comment\n! also a comment\n\nkey = one, \\\n    two\npath=C:\\\\temp\\\\\nnext: value\ninclude other.properties\ninclude = a property\n"
	got := strings.Join(propertyLines(text), "|")
	want := `key = one, two|path=C:\\temp\\|next: value|include other.properties|include = a property`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if target, ok := includeTarget("include other.properties"); !ok || target != "other.properties" {
		t.Error("include line not recognised")
	}
	if _, ok := includeTarget("include = a property"); ok {
		t.Error("a property called include taken as an include line")
	}
}

func TestChecksTemurin(t *testing.T) {
	values := map[string]string{}
	for _, line := range propertyLines(temurinSettings) {
		key, value := splitProperty(line)
		values[key] = value
	}
	got := statuses(runChecks(inForce(values, tlsSetting), inForce(values, certPathSetting)))
	want := map[string]string{
		"SSL 3.0": Disabled, "TLS 1.0": Disabled, "TLS 1.1": Disabled,
		"RSA key exchange (TLS_RSA_* cipher suites)": Disabled,
		"Static ECDH key exchange":                   Disabled,
		"Anonymous key exchange":                     Disabled,
		"Diffie-Hellman groups under 2048 bits":      Allowed, // only under 1024 refused
		"SHA-1 handshake signatures":                 Disabled,
		"SHA-1 certificate signatures":               PartlyDisabled,
		"MD5 certificate signatures":                 Disabled,
		"RSA certificate keys under 2048 bits":       Allowed,
		"EC certificate keys under 256 bits":         Allowed,
	}
	for name, status := range want {
		if got[name] != status {
			t.Errorf("%s: %s, want %s", name, got[name], status)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d checks, want %d", len(got), len(want))
	}
}

// TestFindTemurin: an unpacked Java in /opt, with no crypto policy.
// TestChecksRSASuitesByName: RHEL 10's crypto policy refuses RSA key
// exchange by naming each suite.
func TestChecksRSASuitesByName(t *testing.T) {
	all := map[string]string{tlsSetting: "TLSv1, " + strings.Join(javaRSASuites, ", ")}
	if got := statuses(runChecks(inForce(all, tlsSetting), inForce(all, certPathSetting)))["RSA key exchange (TLS_RSA_* cipher suites)"]; got != Disabled {
		t.Errorf("all suites named: %s", got)
	}
	some := map[string]string{tlsSetting: "TLS_RSA_WITH_AES_128_CBC_SHA"}
	if got := statuses(runChecks(inForce(some, tlsSetting), inForce(some, certPathSetting)))["RSA key exchange (TLS_RSA_* cipher suites)"]; got != PartlyDisabled {
		t.Errorf("one suite named: %s", got)
	}
}

func TestFindTemurin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample layout is a Linux one")
	}
	root := t.TempDir()
	home := "/opt/java/openjdk"
	javaProgram(t, root, home)
	write(t, root, home+"/release", "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"25.0.5.1\"\nIMAGE_TYPE=\"JRE\"\n")
	write(t, root, home+"/conf/security/java.security", temurinSettings)
	write(t, root, "/opt/other/readme.txt", "not Java")

	found, problems := Find(root, false)
	if len(problems) != 0 || len(found) != 1 {
		t.Fatalf("found %+v, problems %v", found, problems)
	}
	j := worked(found[0])
	if j.Path != home || j.Version != "25.0.5.1" || j.Vendor != "Eclipse Adoptium" || j.ImageType != "JRE" ||
		j.FollowsCryptoPolicy != scalar.Unknown || strings.Join(j.Providers, ",") != "SUN,SunRsaSign,SunEC" {
		t.Errorf("%+v", j)
	}
	if len(j.TLSDisabledAlgorithms) != 17 || j.TLSDisabledAlgorithms[5] != "DES" {
		t.Errorf("TLS list: %q", j.TLSDisabledAlgorithms)
	}
}

// TestFindRHEL9: Red Hat's older switch, security.useSystemPropertiesFile,
// and a symbolic link to the same installation.
func TestFindRHEL9(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample layout is a Linux one")
	}
	// The real folder: on a Mac the temporary one is reached through a link,
	// and what is found is named by where it really is.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := "/usr/lib/jvm/java-21-openjdk-21.0.13.1.2-1.2.el9.x86_64"
	javaProgram(t, root, home)
	write(t, root, home+"/release", "IMPLEMENTOR=\"Red Hat, Inc.\"\nJAVA_VERSION=\"21.0.13.1\"\n")
	write(t, root, home+"/conf/security/java.security", temurinSettings+
		"fips.provider.1=SunPKCS11 ${java.home}/conf/security/nss.fips.cfg\nfips.provider.2=SUN\nsecurity.useSystemPropertiesFile=true\n")
	write(t, root, cryptoPolicyFile, rhelJavaConfig)
	os.Symlink("java-21-openjdk-21.0.13.1.2-1.2.el9.x86_64", filepath.Join(root, "usr/lib/jvm/jre-21"))

	found, problems := Find(root, false)
	if len(problems) != 0 || len(found) != 1 {
		t.Fatalf("found %+v, problems %v", found, problems)
	}
	j := worked(found[0])
	if j.FollowsCryptoPolicy != scalar.Yes || !strings.Contains(j.CryptoPolicyHow, "useSystemPropertiesFile") ||
		strings.Join(j.SettingsFiles, ",") != home+"/conf/security/java.security,"+cryptoPolicyFile {
		t.Errorf("policy: %+v", j)
	}
	got := statuses(j.Checks)
	if got["SHA-1 certificate signatures"] != Disabled || got["RSA certificate keys under 2048 bits"] != Disabled ||
		got["Diffie-Hellman groups under 2048 bits"] != Disabled || got["SHA-1 handshake signatures"] != Disabled ||
		got["RSA key exchange (TLS_RSA_* cipher suites)"] != Allowed { // java.config replaces the list, without TLS_RSA_*
		t.Errorf("checks: %v", got)
	}

	// In FIPS mode, the fips.provider list is used instead.
	found, _ = Find(root, true)
	if strings.Join(found[0].Providers, "|") != "SunPKCS11 "+home+"/conf/security/nss.fips.cfg|SUN" || found[0].ProvidersNote == "" {
		t.Errorf("FIPS providers: %q", found[0].Providers)
	}
	// ... and Java does its cryptography in the NSS FIPS module, without
	// EdDSA.
	fips := worked(found[0])
	if strings.Join(fips.Capabilities, ",") != "TLS 1.3" || fips.CapabilitiesNote == "" ||
		strings.Join(fips.Primitives, ",") != "Java-9-to-23,Java-FIPS-no-post-quantum" {
		t.Errorf("FIPS capabilities: %v (%s), primitives %v", fips.Capabilities, fips.CapabilitiesNote, fips.Primitives)
	}
}

// TestFindRHEL10: Java 25's include lines, as Red Hat ships them.
func TestFindRHEL10(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample layout is a Linux one")
	}
	root := t.TempDir()
	home := "/usr/lib/jvm/java-25-openjdk"
	security := home + "/conf/security"
	javaProgram(t, root, home)
	write(t, root, home+"/release", "JAVA_VERSION=\"25.0.5.1\"\n")
	write(t, root, security+"/java.security", temurinSettings+"include redhat/${redhat.crypto-policies}/crypto-policies.properties\n")
	write(t, root, security+"/redhat/crypto-policies.properties", "include true/crypto-policies.properties\n")
	write(t, root, security+"/redhat/true/crypto-policies.properties",
		"include /etc/crypto-policies/back-ends/java.config\ninclude ../${__redhat_fips__}/fips.properties\n")
	write(t, root, security+"/redhat/false/crypto-policies.properties", "# Empty on purpose\n")
	write(t, root, security+"/redhat/false/fips.properties", "# Empty on purpose\n")
	write(t, root, security+"/redhat/true/fips.properties",
		"security.provider.1=SunPKCS11 ${java.home}/conf/security/redhat/SunPKCS11-FIPS.cfg\nsecurity.provider.2=SUN\nsecurity.provider.3=\n")
	write(t, root, cryptoPolicyFile, rhelJavaConfig)

	found, problems := Find(root, false)
	if len(problems) != 0 || len(found) != 1 {
		t.Fatalf("found %+v, problems %v", found, problems)
	}
	j := worked(found[0])
	wantFiles := []string{security + "/java.security", security + "/redhat/crypto-policies.properties",
		security + "/redhat/true/crypto-policies.properties", cryptoPolicyFile, security + "/redhat/false/fips.properties"}
	if j.FollowsCryptoPolicy != scalar.Yes || strings.Join(j.SettingsFiles, ",") != strings.Join(wantFiles, ",") {
		t.Errorf("files: %v", j.SettingsFiles)
	}
	if strings.Join(j.Providers, ",") != "SUN,SunRsaSign,SunEC" {
		t.Errorf("providers: %v", j.Providers)
	}
	if strings.Join(j.Capabilities, ",") != "TLS 1.3,EdDSA,ML-KEM,ML-DSA" || j.CapabilitiesNote != "" ||
		strings.Join(j.Primitives, ",") != "Java-24-to-26" {
		t.Errorf("capabilities: %v, primitives %v", j.Capabilities, j.Primitives)
	}

	// In FIPS mode, the FIPS providers replace the list (and the empty
	// security.provider.3 ends it).
	found, _ = Find(root, true)
	if strings.Join(found[0].Providers, "|") != "SunPKCS11 "+home+"/conf/security/redhat/SunPKCS11-FIPS.cfg|SUN" ||
		found[0].ProvidersNote == "" {
		t.Errorf("FIPS providers: %q (%s)", found[0].Providers, found[0].ProvidersNote)
	}
	// Java 25 then has no ML-KEM or ML-DSA (checked on AlmaLinux 10).
	fips := worked(found[0])
	if strings.Join(fips.Capabilities, ",") != "TLS 1.3" ||
		strings.Join(fips.Primitives, ",") != "Java-24-to-26,Java-FIPS-no-post-quantum" {
		t.Errorf("FIPS capabilities: %v, primitives %v", fips.Capabilities, fips.Primitives)
	}

	// With the crypto policy switched off for this Java, it no longer
	// follows the policy.
	write(t, root, security+"/redhat/crypto-policies.properties", "include false/crypto-policies.properties\n")
	found, _ = Find(root, false)
	if found[0].FollowsCryptoPolicy != scalar.No {
		t.Errorf("switched off: %q", found[0].FollowsCryptoPolicy.YesNo())
	}
}

// TestFindJava8: Red Hat's Java 8 has no release file; its version is in
// lib/rt.jar's manifest. A JDK's jre folder is not listed separately.
func TestFindJava8(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample layout is a Linux one")
	}
	root := t.TempDir()
	jre := "/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.514.b01-1.1.el8.x86_64/jre"
	javaProgram(t, root, jre)
	write(t, root, jre+"/lib/security/java.security", temurinSettings)
	rtJar(t, filepath.Join(root, jre, "lib/rt.jar"), "Manifest-Version: 1.0\r\nImplementation-Version: 1.8.0_514\r\nImplementation-Vendor: Red Hat, Inc.\r\n\r\nName: javax/swing/JButton.class\r\n")

	// A full Java 8 JDK: bin/java in the JDK and in its jre folder.
	jdk := "/opt/jdk1.8.0_202"
	javaProgram(t, root, jdk)
	javaProgram(t, root, jdk+"/jre")
	write(t, root, jdk+"/bin/javac", "")
	write(t, root, jdk+"/release", "JAVA_VERSION=\"1.8.0_202\"\n")
	write(t, root, jdk+"/jre/lib/security/java.security", temurinSettings)

	found, problems := Find(root, false)
	if len(problems) != 0 || len(found) != 2 {
		t.Fatalf("found %+v, problems %v", found, problems)
	}
	if j := worked(found[0]); j.Path != jdk || j.Version != "1.8.0_202" || j.ImageType != "JDK" || len(j.Capabilities) != 0 {
		t.Errorf("JDK 8u202 (before TLS 1.3): %+v", j)
	}
	if j := worked(found[1]); j.Version != "1.8.0_514" || j.Vendor != "Red Hat, Inc." || j.VersionFrom != jre+"/lib/rt.jar" ||
		j.ImageType != "JRE" || strings.Join(j.Capabilities, ",") != "TLS 1.3" {
		t.Errorf("RHEL Java 8: %+v", j)
	}
}

// rtJar writes a zip file with the given manifest.
func rtJar(t *testing.T, path, manifest string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	w, _ := archive.Create("META-INF/MANIFEST.MF")
	w.Write([]byte(manifest))
	archive.Close()
	file.Close()
}

// TestJava27TLSMLKEM: Java 27 offers X25519MLKEM768 in TLS unless
// jdk.tls.disabledAlgorithms refuses it, directly or through an include
// line in the list. Refusing x25519 leaves the hybrid group alone
// (checked with Temurin 27.0.1.1).
func TestJava27TLSMLKEM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample layout is a Linux one")
	}
	tests := []struct {
		name, disabled, capability, primitives string
	}{
		{"default", "SSLv3, TLSv1", "ML-KEM in TLS", "Java-27-or-later"},
		{"refused", "SSLv3, X25519MLKEM768", "", "Java-27-or-later,Java-TLS-ML-KEM-disabled"},
		{"refused through an include", "SSLv3, include jdk.disabled.namedCurves", "", "Java-27-or-later,Java-TLS-ML-KEM-disabled"},
		{"only x25519 refused", "SSLv3, x25519", "ML-KEM in TLS", "Java-27-or-later"},
	}
	for _, test := range tests {
		root := t.TempDir()
		home := "/opt/java/openjdk"
		javaProgram(t, root, home)
		write(t, root, home+"/release", "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"27.0.1.1\"\n")
		write(t, root, home+"/conf/security/java.security",
			"security.provider.1=SUN\njdk.tls.disabledAlgorithms="+test.disabled+"\njdk.disabled.namedCurves=secp112r1, X25519MLKEM768\n")
		found, problems := Find(root, false)
		if len(problems) != 0 || len(found) != 1 {
			t.Fatalf("%s: found %+v, problems %v", test.name, found, problems)
		}
		j := worked(found[0])
		has := ""
		if slices.Contains(j.Capabilities, "ML-KEM in TLS") {
			has = "ML-KEM in TLS"
		}
		if has != test.capability || strings.Join(j.Primitives, ",") != test.primitives ||
			(test.capability == "") != (j.CapabilitiesNote != "") {
			t.Errorf("%s: capabilities %v (%q), primitives %v", test.name, j.Capabilities, j.CapabilitiesNote, j.Primitives)
		}
	}
}

// TestTLSGroupFromFiles checks that the Java's own files overrule the
// version: a Java 21 with X25519MLKEM768 in its TLS code is a backport
// (on or off as its default list says, unknown if that cannot be read), a Java
// 27 without it has none, and a file that tells nothing (no control name
// either) leaves the version to decide. Java 8 keeps its TLS classes in jsse.jar, a zip file.
func TestTLSGroupFromFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample layout is a Linux one")
	}
	// A block of filler bigger than the search's blocks, so the names can
	// lie across a join.
	filler := strings.Repeat("\x00", (1<<20)-5)
	modules := func(list []string) string {
		return string(modulesFile(binary.LittleEndian, tlsPackage, "NamedGroup$SupportedGroups", groupClass(tlsPackage+"/NamedGroup", list)))
	}
	class8 := func(list []string) string {
		return "zip:" + string(groupClass(tlsPackage+"/SupportedGroupsExtension$NamedGroup", list))
	}
	tests := []struct {
		name, version, file, contents, capability, primitives, note string
	}{
		{"backported", "21.0.14", "lib/modules", filler + "x25519 X25519MLKEM768", catalogue.JavaTLSMLKEMBackport, "Java-TLS-ML-KEM-backported", ""},
		{"backported, on", "21.0.14", "lib/modules", modules(hybridList), catalogue.JavaTLSMLKEM, "Java-27-or-later", ""},
		{"backported, off", "21.0.14", "lib/modules", modules(classicList) + "x25519 X25519MLKEM768", "", "Java-TLS-ML-KEM-disabled", limitNotes[catalogue.JavaNotByDefault]},
		{"on in a Java 27", "27.0.1", "lib/modules", modules(hybridList), catalogue.JavaTLSMLKEM, "Java-27-or-later", ""},
		{"off in a Java 27", "27.0.1", "lib/modules", modules(classicList) + "x25519 X25519MLKEM768", "", "Java-27-or-later,Java-TLS-ML-KEM-disabled", limitNotes[catalogue.JavaNotByDefault]},
		{"on in a Java 8", "1.8.0_521", "jre/lib/jsse.jar", class8(hybridList), catalogue.JavaTLSMLKEM, "Java-27-or-later", ""},
		{"not in an older Java", "21.0.13.1", "lib/modules", filler + "x25519", "", "Java-9-to-23", limitNotes[catalogue.JavaWithoutGroup]},
		{"not in a Java 27", "27.0.1", "lib/modules", "x25519 secp256r1", "", "Java-27-or-later,Java-TLS-ML-KEM-disabled", limitNotes[catalogue.JavaWithoutGroup]},
		{"in a Java 27", "27.0.1", "lib/modules", "x25519 X25519MLKEM768", catalogue.JavaTLSMLKEM, "Java-27-or-later", ""},
		{"compressed: the version decides", "27.0.1", "lib/modules", "zzzz", catalogue.JavaTLSMLKEM, "Java-27-or-later", ""},
		{"no modules file: the version decides", "21.0.13.1", "", "", "", "Java-9-to-23", ""},
		{"Java 8 backport", "1.8.0_481", "jre/lib/jsse.jar", "zip:x25519 X25519MLKEM768", catalogue.JavaTLSMLKEMBackport, "Java-TLS-ML-KEM-backported", ""},
		{"Java 8 without", "1.8.0_471", "jre/lib/jsse.jar", "zip:x25519", "", "Java-8", limitNotes[catalogue.JavaWithoutGroup]},
	}
	for _, test := range tests {
		root := t.TempDir()
		home := "/opt/java/openjdk"
		javaProgram(t, root, home)
		write(t, root, home+"/release", "JAVA_VERSION=\""+test.version+"\"\n")
		write(t, root, home+"/conf/security/java.security", "security.provider.1=SUN\njdk.tls.disabledAlgorithms=SSLv3\n")
		write(t, root, home+"/jre/lib/security/java.security", "security.provider.1=SUN\njdk.tls.disabledAlgorithms=SSLv3\n")
		switch {
		case strings.HasPrefix(test.contents, "zip:"):
			contents := []byte(strings.TrimPrefix(test.contents, "zip:"))
			jar := makeZip(t, map[string][]byte{"sun/security/ssl/NamedGroup.class": contents,
				"sun/security/ssl/SupportedGroupsExtension$SupportedGroups.class": contents,
				"javax/net/ssl/SSLContext.class":                                  []byte("X25519MLKEM768 outside the TLS code is not counted")})
			write(t, root, home+"/"+test.file, string(jar))
		case test.file != "":
			write(t, root, home+"/"+test.file, test.contents)
		}
		found, problems := Find(root, false)
		if len(problems) != 0 || len(found) != 1 {
			t.Fatalf("%s: found %+v, problems %v", test.name, found, problems)
		}
		j := worked(found[0])
		has := ""
		for _, c := range j.Capabilities {
			if c == catalogue.JavaTLSMLKEM || c == catalogue.JavaTLSMLKEMBackport {
				has = c
			}
		}
		if has != test.capability || strings.Join(j.Primitives, ",") != test.primitives || j.CapabilitiesNote != test.note {
			t.Errorf("%s: capabilities %v (%q), primitives %v", test.name, j.Capabilities, j.CapabilitiesNote, j.Primitives)
		}
	}
}
