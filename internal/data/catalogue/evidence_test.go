package catalogue

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// TestJavaEvidence checks what a Java can do when its files or settings say
// something else than its version.
func TestJavaEvidence(t *testing.T) {
	const (
		yes, no, unknown = scalar.Yes, scalar.No, scalar.Unknown
		plain25          = "TLS 1.3,EdDSA,ML-KEM,ML-DSA"
	)
	for name, test := range map[string]struct {
		seen         JavaEvidence
		capabilities string
		primitives   string
		limit        JavaLimit
	}{
		"27, by its version alone": {JavaEvidence{Version: "27", HybridGroup: unknown, ByDefault: unknown},
			plain25 + "," + JavaTLSMLKEM, java27, JavaNotLimited},
		"27, with the group on": {JavaEvidence{Version: "27", HybridGroup: yes, ByDefault: yes},
			plain25 + "," + JavaTLSMLKEM, java27, JavaNotLimited},
		"27, whose list is not known": {JavaEvidence{Version: "27", HybridGroup: yes, ByDefault: unknown},
			plain25 + "," + JavaTLSMLKEM, java27, JavaNotLimited},
		"27, with the group off": {JavaEvidence{Version: "27", HybridGroup: yes, ByDefault: no},
			plain25, java27 + "," + javaTLSOff, JavaNotByDefault},
		"27, without the group": {JavaEvidence{Version: "27", HybridGroup: no, ByDefault: unknown},
			plain25, java27 + "," + javaTLSOff, JavaWithoutGroup},
		"27, whose settings refuse it": {JavaEvidence{Version: "27", HybridGroup: yes, ByDefault: yes, Refused: true},
			plain25, java27 + "," + javaTLSOff, JavaRefuses},
		"25, without the group": {JavaEvidence{Version: "25", HybridGroup: no, ByDefault: unknown},
			plain25, java24, JavaWithoutGroup},
		"25, with it on": {JavaEvidence{Version: "25.0.5.1", HybridGroup: yes, ByDefault: yes},
			plain25 + "," + JavaTLSMLKEM, java27, JavaNotLimited},
		"25, with it off": {JavaEvidence{Version: "25.0.5.1", HybridGroup: yes, ByDefault: no},
			plain25, javaTLSOff, JavaNotByDefault},
		"21, whose list is not known": {JavaEvidence{Version: "21.0.14", HybridGroup: yes, ByDefault: unknown},
			"TLS 1.3,EdDSA," + JavaTLSMLKEMBackport, javaBackport, JavaNotLimited},
		"21, the same, and refused": {JavaEvidence{Version: "21.0.14", HybridGroup: yes, ByDefault: unknown, Refused: true},
			"TLS 1.3,EdDSA", javaTLSOff, JavaRefuses},
		"Oracle's 25, saved before the list was read": {JavaEvidence{Vendor: "Oracle Corporation", Version: "25.0.5", HybridGroup: yes, ByDefault: unknown},
			plain25 + "," + JavaTLSMLKEM, java27, JavaNotLimited},
		// Refusing what it does not have changes nothing.
		"17, refused": {JavaEvidence{Version: "17.0.1", HybridGroup: unknown, ByDefault: unknown, Refused: true},
			"TLS 1.3,EdDSA", java9, JavaNotLimited},
		"27 in FIPS mode": {JavaEvidence{Version: "27", HybridGroup: yes, ByDefault: yes, NSSFIPS: true},
			"TLS 1.3", java27 + "," + javaFIPS, JavaInFIPSMode},
		"no version, but the list says it": {JavaEvidence{HybridGroup: yes, ByDefault: yes}, JavaTLSMLKEM, java27, JavaNotLimited},
		"no version, and the list unknown": {JavaEvidence{HybridGroup: yes, ByDefault: unknown}, "", "", JavaNotLimited},
	} {
		got, limit := Java(test.seen)
		if strings.Join(got.Capabilities, ",") != test.capabilities || strings.Join(got.Primitives, ",") != test.primitives || limit != test.limit {
			t.Errorf("%s: %q %q %d\nwant %q %q %d", name, got.Capabilities, got.Primitives, limit, test.capabilities, test.primitives, test.limit)
		}
	}
}

// TestJavaVersions checks the versions at which something changes, and texts
// that are no version.
func TestJavaVersions(t *testing.T) {
	for text, want := range map[string]string{
		"1.7.0_80": java7, "1.8.0_252": java8, "1.8.0_261": java8, "9": java9, "11.0.1": java9, "15": java9,
		"23": java9, "24": java24, "26": java24, "27": java27,
	} {
		got, _ := Java(JavaEvidence{Version: text, HybridGroup: scalar.Unknown, ByDefault: scalar.Unknown})
		if strings.Join(got.Primitives, ",") != want {
			t.Errorf("%s: %q, want %s", text, got.Primitives, want)
		}
		if has := got.Can(TLS13); has != !slices.Contains([]string{"1.7.0_80", "1.8.0_252", "9"}, text) {
			t.Errorf("%s: TLS 1.3 %v", text, has)
		}
		if has := got.Can(eddsa); has != slices.Contains([]string{"15", "23", "24", "26", "27"}, text) {
			t.Errorf("%s: EdDSA %v", text, has)
		}
	}
	for _, text := range []string{"", "  ", "-b01", "0", "-3", "x.1"} {
		if v, ok := parseJavaVersion(text); ok {
			t.Errorf("%q read as %+v", text, v)
		}
	}
	for text, want := range map[string]javaVersion{" 25 ": {major: 25}, "1": {major: 1}, "8.0.402": {major: 8}, "9.0.4": {major: 9, update: 4}} {
		if v, ok := parseJavaVersion(text); !ok || v != want {
			t.Errorf("%q: %+v, want %+v", text, v, want)
		}
	}
}

func TestJavaLibrary(t *testing.T) {
	for _, test := range []struct {
		name, part string
		found      []string
		primitives string
	}{
		{BouncyCastle, "bcprov", []string{MLKEM}, bouncyCastleWith},
		{BouncyCastle, "bcprov", nil, bouncyCastleWithout},
		{BouncyCastle, "bc-fips", nil, bouncyCastleWithout},
		{BouncyCastle, "bcpkix", nil, ""},
		{BouncyCastle, "bctls", []string{ArchiveTLS, HybridGroup, ArchiveHybridFirst}, BouncyCastleTLSFirst},
		{BouncyCastle, "bctls", []string{ArchiveTLS, HybridGroup}, BouncyCastleTLSLater},
		{BouncyCastle, "bctls-fips", []string{ArchiveTLS, HybridGroup}, BouncyCastleTLSWithout},
		{"Conscrypt", "bcprov", []string{MLKEM, ArchiveTLS}, ""},
	} {
		if got := JavaLibrary(test.name, test.part, test.found); strings.Join(got.Primitives, ",") != test.primitives {
			t.Errorf("%s %s %q: %q, want %q", test.name, test.part, test.found, got.Primitives, test.primitives)
		}
	}
}

func TestGoTLS(t *testing.T) {
	for _, test := range []struct {
		minor     int
		settings  map[string]string
		primitive string
	}{
		{22, nil, GoWithout},
		{23, nil, GoKyberDraft},
		{23, map[string]string{"tlskyber": "0"}, GoWithout},
		{23, map[string]string{"tlsmlkem": "0"}, GoKyberDraft}, // a setting it does not know
		{24, nil, GoMLKEM},
		{24, map[string]string{"tlsmlkem": "1"}, GoMLKEM},
		{24, map[string]string{"tlsmlkem": "0"}, GoWithout},
		{27, map[string]string{"tlskyber": "0"}, GoMLKEM},
	} {
		capability, primitive := GoTLS(test.minor, test.settings)
		if primitive != test.primitive || (capability == "") != (primitive == GoWithout) {
			t.Errorf("1.%d %v: %q %q, want %q", test.minor, test.settings, capability, primitive, test.primitive)
		}
	}
	if !GoWeaker(GoWithout, GoKyberDraft) || !GoWeaker(GoKyberDraft, GoMLKEM) || GoWeaker(GoMLKEM, GoWithout) || GoWeaker(GoMLKEM, GoMLKEM) {
		t.Error("the order from weak to strong is wrong")
	}
	for _, text := range []string{"24.1", "gone1.24", "go1.", "go1.x"} {
		if minor, known := GoVersion(text); known {
			t.Errorf("%q read as %d", text, minor)
		}
	}
}

func TestBuilt(t *testing.T) {
	with := []string{"ringing 1", "ring 0.17", "aws-lc-rs"}
	for name, want := range map[string]string{"ring": "0.17", "aws-lc-rs": "", "ringing": "1"} {
		if version, found := Built(with, name); !found || version != want {
			t.Errorf("%s: %q %v", name, version, found)
		}
	}
	for _, name := range []string{"rin", "aws-lc", "ring 0.17 and more"} {
		if _, found := Built(with, name); found {
			t.Errorf("%s found", name)
		}
	}
}

// TestLists checks the lists that a policy file is compared with: in order,
// nothing twice, nothing empty.
func TestLists(t *testing.T) {
	all := AllPrimitives()
	if !slices.IsSorted(all) || len(slices.Compact(slices.Clone(all))) != len(all) || slices.Contains(all, "") {
		t.Errorf("the primitives: %q", all)
	}
	for name, want := range map[string]int{"lattice": 2, "ML-KEM": 1, "ML-KEM-768": 0, "nonsense": 0} {
		if got := Breadth(name); got != want {
			t.Errorf("%s covers %d, want %d", name, got, want)
		}
	}
	for name, want := range map[string]bool{"ML-KEM-768": true, "ML-DSA-65": true, "Kyber-draft": true, "X25519": false} {
		if got := IsPostQuantum(name); got != want {
			t.Errorf("%s: post-quantum %v", name, got)
		}
	}
}
