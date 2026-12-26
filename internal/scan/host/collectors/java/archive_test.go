package java

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeZip builds a zip file in memory from name→contents.
func makeZip(t testing.TB, files map[string][]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	for name, contents := range files {
		f, _ := w.Create(name)
		f.Write(contents)
	}
	w.Close()
	return buffer.Bytes()
}

func TestScanArchive(t *testing.T) {
	// Bouncy Castle as Maven Central has it: a manifest, no pom.properties.
	bcprov := makeZip(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\r\nBundle-SymbolicName: bcprov\r\nBundle-Version: 1.87\r\n\r\n"),
		"org/bouncycastle/crypto/generators/MLKEMKeyPairGenerator.class": nil,
		"org/bouncycastle/crypto/generators/MLDSAKeyPairGenerator.class": nil,
	})
	// An application jar with Bouncy Castle copied in (shaded).
	shaded := makeZip(t, map[string][]byte{
		"META-INF/maven/com.example/tool/pom.properties":          []byte("groupId=com.example\nartifactId=tool\nversion=2.0\n"),
		"com/example/shaded/org/bouncycastle/crypto/Digest.class": nil,
	})
	netty := makeZip(t, map[string][]byte{"META-INF/maven/io.netty/netty-handler/pom.properties": []byte("groupId=io.netty\nartifactId=netty-handler\nversion=4.1.0\n")})
	tcnative := makeZip(t, map[string][]byte{"META-INF/maven/io.netty/netty-tcnative-boringssl-static/pom.properties": []byte("groupId=io.netty\nartifactId=netty-tcnative-boringssl-static\nversion=2.0.70.Final\n")})
	// A web application holding them, inside an enterprise application.
	war := makeZip(t, map[string][]byte{
		"WEB-INF/lib/bcprov-jdk18on-1.87.jar":                    bcprov,
		"WEB-INF/lib/tool-2.0.jar":                               shaded,
		"WEB-INF/lib/netty-handler-4.1.0.jar":                    netty,
		"WEB-INF/lib/netty-tcnative-boringssl-static-2.0.70.jar": tcnative,
		"WEB-INF/lib/all-in-one.jar":                             makeZip(t, map[string][]byte{"META-INF/versions/17/org/bouncycastle/Foo.class": nil}),
		"WEB-INF/lib/bctls-jdk18on-1.86.jar":                     makeZip(t, map[string][]byte{"org/bouncycastle/tls/TlsClient.class": nil}),
	})
	ear := makeZip(t, map[string][]byte{"shop.war": war})
	path := filepath.Join(t.TempDir(), "shop.ear")
	os.WriteFile(path, ear, 0o644)

	found, err := ScanArchive("/opt/shop.ear", path)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, l := range found {
		got = append(got, l.Inside+"="+l.Name+" "+l.Version+" ["+l.IdentifiedBy+"] "+strings.Join(l.FoundInFile, ","))
	}
	want := []string{
		"shop.war!WEB-INF/lib/all-in-one.jar=Bouncy Castle  [class files] ",
		"shop.war!WEB-INF/lib/bcprov-jdk18on-1.87.jar=Bouncy Castle 1.87 [manifest] ML-KEM,ML-DSA",
		"shop.war!WEB-INF/lib/bctls-jdk18on-1.86.jar=Bouncy Castle 1.86 [file name] ",
		"shop.war!WEB-INF/lib/netty-tcnative-boringssl-static-2.0.70.jar=Netty tcnative (contains OpenSSL or BoringSSL) 2.0.70.Final [pom.properties] ",
		"shop.war!WEB-INF/lib/tool-2.0.jar=Bouncy Castle  [class files (shaded)] ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, l := range found {
		if l.Archive != "/opt/shop.ear" {
			t.Errorf("archive %s", l.Archive)
		}
	}

	// Not a zip file.
	bad := filepath.Join(t.TempDir(), "bad.jar")
	os.WriteFile(bad, []byte("not a zip"), 0o644)
	if _, err := ScanArchive(bad, bad); err == nil {
		t.Error("a damaged archive gave no error")
	}
}

// TestBouncyCastleTLS checks that Bouncy Castle's TLS part is read for
// the hybrid group and its place in the default list, as the real jars
// hold them (bctls.go): absent (1.80), offered after the classical groups
// (1.81 to 1.86), offered first (1.87), and the FIPS edition, whose
// manifest also says "bctls" and which offers no ML-KEM.
func TestBouncyCastleTLS(t *testing.T) {
	manifest := func(version string) []byte {
		return []byte("Manifest-Version: 1.0\r\nBundle-SymbolicName: bctls\r\nBundle-Version: " + version + "\r\n\r\n")
	}
	// Made-up class files holding only the bytes that matter.
	groupsWithout := []byte("\x00\x0cMLKEM768\x00\x06x25519")
	groupsWith := []byte("\x00\x0eX25519MLKEM768\x00\x06x25519")
	defaultsClassicalFirst := []byte{0x59, 0x03, 0x10, 0x1D, 0x4F}    // dup, iconst_0, bipush 29, iastore
	defaultsHybridFirst := []byte{0x59, 0x03, 0x11, 0x11, 0xEC, 0x4F} // dup, iconst_0, sipush 4588, iastore
	jar := func(version string, groups, defaults []byte, multiRelease bool) []byte {
		files := map[string][]byte{"META-INF/MANIFEST.MF": manifest(version)}
		prefix := ""
		if multiRelease {
			prefix = "META-INF/versions/9/" // only the Java 9 copy is read here
		}
		files[prefix+"org/bouncycastle/tls/NamedGroup.class"] = groups
		files[prefix+"org/bouncycastle/jsse/provider/NamedGroupInfo.class"] = defaults
		return makeZip(t, files)
	}
	tests := []struct {
		name, version string
		jar           []byte
		artifact      string
		want          []string
	}{
		{"1.80", "1.80", jar("1.80", groupsWithout, defaultsClassicalFirst, false), "bctls", []string{"TLS"}},
		{"1.84", "1.84", jar("1.84", groupsWith, defaultsClassicalFirst, false), "bctls", []string{"TLS", "X25519MLKEM768"}},
		{"1.87", "1.87", jar("1.87", groupsWith, defaultsHybridFirst, true), "bctls", []string{"TLS", "X25519MLKEM768", "X25519MLKEM768 first"}},
		{"FIPS", "2.1.25", jar("2.1.25", groupsWith, defaultsClassicalFirst, false), "bctls-fips", []string{"TLS", "X25519MLKEM768"}},
		{"not TLS", "1.87", makeZip(t, map[string][]byte{"META-INF/MANIFEST.MF": manifest("1.87")}), "bctls", []string{}},
	}
	for _, test := range tests {
		path := filepath.Join(t.TempDir(), "bctls.jar")
		os.WriteFile(path, test.jar, 0o644)
		found, err := ScanArchive(path, path)
		if err != nil || len(found) != 1 {
			t.Fatalf("%s: %v %v", test.name, found, err)
		}
		l := found[0]
		if l.Artifact != test.artifact || l.Version != test.version || strings.Join(l.FoundInFile, "|") != strings.Join(test.want, "|") {
			t.Errorf("%s: got %s %s %q, want %s %s %q", test.name, l.Artifact, l.Version, l.FoundInFile, test.artifact, test.version, test.want)
		}
	}
}

// The SSH libraries, as Maven Central has them, and not what only looks like one.
func TestSSHArchives(t *testing.T) {
	pom := func(group, artifact, version string) []byte {
		return []byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n")
	}
	for want, files := range map[string]map[string][]byte{
		"JSch 2.28.10 ML-KEM": {"META-INF/maven/com.github.mwiede/jsch/pom.properties": pom("com.github.mwiede", "jsch", "2.28.10"),
			"com/jcraft/jsch/Session.class": nil, "META-INF/versions/24/com/jcraft/jsch/jce/MLKEM768.class": nil},
		"SSHJ 0.50.0 ": {"META-INF/MANIFEST.MF": []byte("Bundle-SymbolicName: com.hierynomus.sshj\r\nBundle-Version: 0.50.0\r\n\r\n"), "net/schmizz/sshj/SSHClient.class": nil},
		"Apache MINA SSHD 2.21.0 ": {"META-INF/maven/org.apache.sshd/sshd-core/pom.properties": pom("org.apache.sshd", "sshd-core", "2.21.0"),
			"org/apache/sshd/client/SshClient.class": nil},
		"": {"META-INF/maven/com.jcraft/jsch.agentproxy.core/pom.properties": pom("com.jcraft", "jsch.agentproxy.core", "0.0.9"),
			"com/jcraft/jsch/agentproxy/Connector.class": nil, "META-INF/maven/org.apache.sshd/sshd-common/pom.properties": pom("org.apache.sshd", "sshd-common", "2.21.0"), "org/apache/sshd/client/Common.class": nil},
	} {
		path := filepath.Join(t.TempDir(), "x.jar")
		os.WriteFile(path, makeZip(t, files), 0o644)
		found, err := ScanArchive(path, path)
		got := ""
		for _, l := range found {
			got += l.Name + " " + l.Version + " " + strings.Join(l.FoundInFile, ",")
		}
		if err != nil || got != want {
			t.Errorf("got %q, want %q (%v)", got, want, err)
		}
	}
}
