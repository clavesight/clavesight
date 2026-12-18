package java

import (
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
