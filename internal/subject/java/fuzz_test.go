package java

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// The text files of a Java installation and its archives: java.security,
// release and the manifests.
func FuzzJavaText(f *testing.F) {
	f.Add("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, \\\n    RC4, keySize < 1024\n# comment\ninclude other.security\n")
	f.Add("JAVA_VERSION=\"21.0.4\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n")
	f.Add("Manifest-Version: 1.0\r\nImplementation-Version: 1.81\r\n continued\r\n")
	f.Add("1.8.0_402")
	f.Fuzz(func(t *testing.T, text string) {
		for _, line := range propertyLines(text) {
			_, value := splitProperty(line)
			parseList(value)
		}
		releaseValues(text)
		manifestValues(strings.NewReader(text))
		propertiesValues(strings.NewReader(text))
		parseVersion(text)
	})
}

// FuzzArchive feeds the reading of Java archives with damaged zip files, to
// find any that make it crash, hang or unpack without limit. The starting
// inputs are an archive inside an archive, and one entry named many times
// (unpack_test.go).
func FuzzArchive(f *testing.F) {
	bcprov := makeZip(f, map[string][]byte{
		"META-INF/MANIFEST.MF":                   []byte("Manifest-Version: 1.0\r\nBundle-SymbolicName: bcprov\r\nBundle-Version: 1.87\r\n\r\n"),
		"META-INF/maven/a/b/pom.properties":      []byte("groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.87\n"),
		"org/bouncycastle/tls/NamedGroup.class":  []byte("X25519MLKEM768"),
		"org/bouncycastle/crypto/MLKEMKey.class": nil,
	})
	f.Add(makeZip(f, map[string][]byte{"WEB-INF/lib/bcprov.jar": bcprov}))
	f.Add(repeatedZip(f, bcprov, 20))
	f.Fuzz(func(t *testing.T, data []byte) {
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return
		}
		budget := newUnpackBudget(int64(len(data)))
		scanZip(archive, budget, "/fuzz.jar", "", "fuzz.jar", 1)
		if budget.left < 0 || budget.left > unpackFloor+unpackRatio*int64(len(data)) {
			t.Fatalf("budget left %d", budget.left)
		}
	})
}
