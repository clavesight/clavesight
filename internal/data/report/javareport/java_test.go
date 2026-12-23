package javareport

import "testing"

func TestLibraryPart(t *testing.T) {
	for artifact, want := range map[string]string{
		"org.bouncycastle:bcprov-jdk18on": "bcprov", "bcprov-jdk15on": "bcprov", "bctls-fips": "bctls-fips", "": "", "-jdk18on": "-jdk18on",
	} {
		if got := LibraryPart(Library{Artifact: artifact}); got != want {
			t.Errorf("%q: %q, want %q", artifact, got, want)
		}
	}
	for want, l := range map[string]Library{
		"/a.war!lib/b.jar": {Archive: "/a.war", Inside: "lib/b.jar"}, "/b.jar": {Archive: "/b.jar"},
	} {
		if got := LibraryPath(l); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	for name, test := range map[string]struct {
		library Library
		want    bool
	}{
		"its TLS part":      {Library{Name: "Bouncy Castle", FoundInFile: []string{"TLS"}}, true},
		"another part":      {Library{Name: "Bouncy Castle", FoundInFile: []string{"ML-KEM"}}, false},
		"another library's": {Library{Name: "Conscrypt", FoundInFile: []string{"TLS"}}, false},
	} {
		if got := IsBouncyCastleTLS(test.library); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
