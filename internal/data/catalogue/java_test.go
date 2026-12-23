package catalogue

import (
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	for text, want := range map[string]javaVersion{
		"1.8.0_514":       {major: 8, update: 514},
		"1.8.0_514-b01":   {major: 8, update: 514},
		"1.7.0_80":        {major: 7, update: 80},
		"21.0.13.1":       {major: 21, update: 13},
		"25":              {major: 25},
		"17.0.21.1+2-LTS": {major: 17, update: 21},
	} {
		if got, ok := parseJavaVersion(text); !ok || got != want {
			t.Errorf("%s: got %+v", text, got)
		}
	}
	if _, ok := parseJavaVersion("unknown"); ok {
		t.Error("unknown version accepted")
	}

	can := javaVersion{major: 8, update: 514}.abilities()
	if strings.Join(can.Capabilities, ",") != "TLS 1.3" || can.Primitives[0] != java8 {
		t.Errorf("Java 8u514: %v %v", can.Capabilities, can.Primitives)
	}
	can = javaVersion{major: 25}.abilities()
	if strings.Join(can.Capabilities, ",") != "TLS 1.3,EdDSA,ML-KEM,ML-DSA" || can.Primitives[0] != java24 {
		t.Errorf("Java 25: %v %v", can.Capabilities, can.Primitives)
	}
}

func TestVersionDetails(t *testing.T) {
	for text, want := range map[string]string{"23.0.2": "Java-9-to-23", "24": "Java-24-to-26", "26.0.1": "Java-24-to-26", "27.0.1.1": "Java-27-or-later"} {
		if can, _ := Java(JavaEvidence{Version: text}); strings.Join(can.Primitives, ",") != want {
			t.Errorf("%s: %v, want %s", text, can.Primitives, want)
		}
	}
}

// Only Oracle's Java 25 backport is known to be on by default.
func TestBackportOnByDefault(t *testing.T) {
	for _, test := range []struct {
		vendor, release string
		want            bool
	}{
		{"Oracle Corporation", "25.0.5.1", true},
		{"Oracle Corporation", "25.0.4", false},
		{"Oracle America, Inc.", "25.0.5", false},
		{"Oracle Corporation", "21.0.14", false},
		{"Red Hat, Inc.", "25.0.5", false},
		{"", "25.0.5", false},
	} {
		v, ok := parseJavaVersion(test.release)
		if !ok || backportOnByDefault(test.vendor, v) != test.want {
			t.Errorf("%s %s: want %v", test.vendor, test.release, test.want)
		}
	}
}

func TestGoVersion(t *testing.T) {
	for text, want := range map[string]int{"go1.24.4": 24, "go1.22.5 X:boringcrypto": 22, "go1.25rc1": 25, "go1.21": 21} {
		if got, ok := GoVersion(text); !ok || got != want {
			t.Errorf("%s: %d", text, got)
		}
	}
	for _, text := range []string{"devel go1.26-abc", ""} {
		if _, ok := GoVersion(text); ok {
			t.Errorf("%q accepted", text)
		}
	}
}

func TestJavaFollowsIncludes(t *testing.T) {
	for version, want := range map[string]bool{"1.8.0_514": false, "21.0.13.1": false, "23": false, "24": true, "27.0.1": true, "": true} {
		if got := JavaFollowsIncludes(version); got != want {
			t.Errorf("%q: %v", version, got)
		}
	}
}
