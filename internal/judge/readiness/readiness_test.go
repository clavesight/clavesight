package readiness

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// answers lists each part as "what=answer", for comparing.
func answers(r *hostreport.PQReadiness) string {
	list := []string{}
	for _, part := range r.Parts {
		list = append(list, part.Title()+"="+part.PostQuantum)
	}
	return strings.Join(list, "; ")
}

// What was seen of a library whose file tells whether it has ML-KEM; the
// others go by their version.
var (
	withMLKEM    = softwarereport.LibraryEvidence{LookedFor: []string{"ML-KEM"}, FoundInFile: []string{"ML-KEM"}}
	withoutMLKEM = softwarereport.LibraryEvidence{LookedFor: []string{"ML-KEM"}}
)

// redHat makes a Red Hat-like report: the system OpenSSL using the crypto
// policy, a FIPS provider beside it, packaged GnuTLS and NSS, and a Java.
func redHat(policyGroups []settingreport.Algorithm, sshKex []settingreport.Algorithm, fipsProvider string) *hostreport.Report {
	packaged := &softwarereport.Package{Manager: "rpm", Name: "x", Version: "1"}
	report := &hostreport.Report{
		FIPSMode: scalar.No,
		Libraries: []softwarereport.Library{
			{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib64/libcrypto.so.3.5.9", FoundBy: "library folder", Package: packaged,
				ProviderFolder: "/usr/lib64/ossl-modules", FollowsFIPSMode: true},
			{Name: "OpenSSL FIPS provider", UpstreamVersion: fipsProvider, Path: "/usr/lib64/ossl-modules/fips.so", FoundBy: "library folder", Package: packaged},
			{Name: "GnuTLS", UpstreamVersion: "3.8.10", Path: "/usr/lib64/libgnutls.so.30", FoundBy: "library folder",
				LibraryEvidence: withMLKEM, Package: packaged},
			{Name: "NSS", UpstreamVersion: "3.124.0", Path: "/usr/lib64/libnss3.so", FoundBy: "library folder", Package: packaged},
			{Name: "Libgcrypt", UpstreamVersion: "1.11.0", Path: "/usr/lib64/libgcrypt.so.20", FoundBy: "library folder"},
			{Name: "libssh", UpstreamVersion: "0.12.2", Path: "/usr/lib64/libssh.so.4", FoundBy: "library folder", Package: packaged},
		},
		CryptoPolicy: &cryptopolicyreport.Policy{Name: "DEFAULT", TLSGroups: policyGroups, SSHServerKeyExchange: sshKex},
		OpenSSLConfigs: []opensslreport.Config{{Path: "/etc/pki/tls/openssl.cnf", Libraries: []string{"/usr/lib64/libcrypto.so.3.5.9"},
			UsesCryptoPolicy: true, Providers: []string{}}},
		Java: []javareport.Installation{{Path: "/usr/lib/jvm/java-25-openjdk", Version: "25.0.5.1"}},
	}
	return report
}

var (
	classicalGroups = []settingreport.Algorithm{{Name: "x25519", Primitives: []string{"X25519"}}, {Name: "secp256r1", Primitives: []string{"P-256"}}}
	hybridGroups    = append([]settingreport.Algorithm{{Name: "SecP256r1MLKEM768", Primitives: []string{"P-256", "ML-KEM-768"}}}, classicalGroups...)
	classicalKex    = []settingreport.Algorithm{{Name: "curve25519-sha256", Primitives: []string{"X25519", "SHA-256"}}}
	hybridKex       = append([]settingreport.Algorithm{{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519", "SHA-256"}}}, classicalKex...)
)

// TestReadinessPolicyBlocks: RHEL 9's DEFAULT has no ML-KEM group, which
// stops every library that follows the policy, however new.
func TestReadinessPolicyBlocks(t *testing.T) {
	report := redHat(classicalGroups, classicalKex, "3.0.7")
	report.PQReadiness = Assess(list.All(), report)
	r := report.PQReadiness
	if r.Answer(hostreport.AnswerTLS) != hostreport.ReadyNo || r.Answer(hostreport.AnswerSSH) != hostreport.ReadyNo {
		t.Errorf("TLS %s, SSH %s", r.Answer(hostreport.AnswerTLS), r.Answer(hostreport.AnswerSSH))
	}
	want := "OpenSSL 3.5.9=no; GnuTLS 3.8.10=no; NSS 3.124.0=no; libssh 0.12.2=no; Java 25.0.5.1=no; OpenSSH server (crypto policy DEFAULT)=no"
	if got := answers(r); got != want {
		t.Errorf("parts:\n got %s\nwant %s", got, want)
	}
	if r.Parts[0].Why != "the crypto policy DEFAULT allows no post-quantum TLS group" {
		t.Errorf("why: %q", r.Parts[0].Why)
	}

	// Packages listed, but no openssh-server: the policy's OpenSSH
	// settings are not counted (a container image without sshd).
	report = redHat(classicalGroups, classicalKex, "3.0.7")
	report.PackageManager = "rpm"
	report.PQReadiness = Assess(list.All(), report)
	if got := answers(report.PQReadiness); strings.Contains(got, "OpenSSH") {
		t.Errorf("OpenSSH counted without its package: %s", got)
	}
}

// TestReadinessFIPS: in FIPS mode Red Hat's OpenSSL is judged by its FIPS
// provider; GnuTLS and NSS are not stopped by FIPS mode (checked on
// AlmaLinux 10); an OpenSSL built by hand ignores both the policy and FIPS
// mode.
func TestReadinessFIPS(t *testing.T) {
	for _, test := range []struct {
		provider, openssl, tls string
	}{
		{"3.5.9", "yes", hostreport.ReadyPartly}, // Java 25 is still no
		{"3.0.7", "no", hostreport.ReadyPartly},
	} {
		report := redHat(hybridGroups, hybridKex, test.provider)
		report.FIPSMode = scalar.Yes
		report.Libraries = append(report.Libraries, softwarereport.Library{Name: "OpenSSL", UpstreamVersion: "4.1.1", Path: "/usr/local/lib64/libcrypto.so.4",
			FoundBy: "library folder", ProviderFolder: "/usr/local/lib64/ossl-modules"})
		report.PQReadiness = Assess(list.All(), report)
		r := report.PQReadiness
		want := "OpenSSL 3.5.9=" + test.openssl + "; GnuTLS 3.8.10=yes; NSS 3.124.0=yes; OpenSSL 4.1.1=yes; libssh 0.12.2=yes; Java 25.0.5.1=no; " +
			"OpenSSH server (crypto policy DEFAULT)=yes"
		if got := answers(r); got != want || r.Answer(hostreport.AnswerTLS) != test.tls || r.Answer(hostreport.AnswerSSH) != hostreport.ReadyYes {
			t.Errorf("provider %s:\n got %s (TLS %s, SSH %s)\nwant %s", test.provider, got, r.Answer(hostreport.AnswerTLS), r.Answer(hostreport.AnswerSSH), want)
		}
		if !strings.Contains(r.Parts[0].Why, "FIPS provider "+test.provider) {
			t.Errorf("why: %q", r.Parts[0].Why)
		}
	}
}

// TestReadinessDebian: no crypto policy; OpenSSH judged by its package's
// version; GnuTLS built without ML-KEM; a bundled copy found by the disk
// search; Go programs.
func TestReadinessDebian(t *testing.T) {
	report := &hostreport.Report{
		Libraries: []softwarereport.Library{
			{Name: "GnuTLS", UpstreamVersion: "3.8.9", FoundBy: "library folder", LibraryEvidence: withoutMLKEM},
			{Name: "OpenSSL", UpstreamVersion: "1.1.1n", Path: "/opt/app/libcrypto.so.1.1", FoundBy: "disk search"},
			{Name: "OpenSSL", UpstreamVersion: "3.0.16", FoundBy: "disk search", Description: libfiles.InsideNode, Path: "/usr/bin/node"},
			{Name: "OpenSSL", UpstreamVersion: "1.1.1w", FoundBy: "disk search", Description: libfiles.InsideCryptography},
			{Name: "LibreSSL", UpstreamVersion: "3.9.2", FoundBy: "library folder"},
		},
		Packages: []softwarereport.Package{{Manager: "dpkg", Name: "openssh-server", Version: "1:10.0p1-7"}},
		GoPrograms: []goreport.Program{
			{Path: "/usr/bin/new", GoVersion: "go1.25.3", UsesTLS: true},
			{Path: "/usr/bin/old", GoVersion: "go1.23.1", UsesTLS: true},
			{Path: "/usr/bin/notls", GoVersion: "go1.25.3"},
		},
	}
	report.PQReadiness = Assess(list.All(), report)
	r := report.PQReadiness
	want := "GnuTLS 3.8.9=no; OpenSSL 1.1.1n (bundled copy)=no; OpenSSL 3.0.16 in node=no; LibreSSL 3.9.2=no; Go program new (go1.25.3)=yes; Go program old (go1.23.1)=no; " +
		"OpenSSH server 10.0 (package openssh-server)=yes"
	if got := answers(r); got != want || r.Answer(hostreport.AnswerTLS) != hostreport.ReadyPartly || r.Answer(hostreport.AnswerSSH) != hostreport.ReadyYes {
		t.Errorf("\n got %s (TLS %s, SSH %s)\nwant %s", got, r.Answer(hostreport.AnswerTLS), r.Answer(hostreport.AnswerSSH), want)
	}
	if r.Parts[0].Why != "built without ML-KEM (no leancrypto or liboqs)" {
		t.Errorf("why: %q", r.Parts[0].Why)
	}
}

// TestReadinessWindows: SChannel by its ML-KEM groups' status.
func TestReadinessWindows(t *testing.T) {
	group := func(status string) *windowsreport.SChannel {
		return &windowsreport.SChannel{WindowsBuild: 26100, Groups: []windowsreport.SChannelEntry{
			{Name: "x25519", Status: windowsreport.StatusEnabled, Primitives: []string{"X25519"}},
			{Name: "X25519MLKEM768", Status: status, Primitives: []string{"X25519", "ML-KEM-768"}}}}
	}
	for status, want := range map[string]string{windowsreport.StatusEnabled: hostreport.ReadyYes, windowsreport.StatusDisabled: hostreport.ReadyNo} {
		report := &hostreport.Report{SChannel: group(status)}
		report.PQReadiness = Assess(list.All(), report)
		if r := report.PQReadiness; r.Answer(hostreport.AnswerTLS) != want || r.Answer(hostreport.AnswerSSH) != hostreport.ReadyNone {
			t.Errorf("%s: TLS %s, SSH %s (%s)", status, r.Answer(hostreport.AnswerTLS), r.Answer(hostreport.AnswerSSH), answers(r))
		}
	}
}

func TestOverallAndUpstream(t *testing.T) {
	parts := []hostreport.PQPart{{Protocol: "TLS", PostQuantum: hostreport.ReadyUnknown}}
	if Overall(parts, "TLS", false) != hostreport.ReadyUnknown || Overall(parts, "SSH", false) != hostreport.ReadyNone {
		t.Error("overall")
	}
	parts = append(parts, hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyNo})
	if Overall(parts, "TLS", false) != hostreport.ReadyNo {
		t.Error("none ready and one certainly not should be no")
	}
	parts = append(parts, hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyYes})
	if Overall(parts, "TLS", false) != hostreport.ReadyPartly {
		t.Error("one ready should be partly")
	}
}

// A library whose file was not read is not known, where only the file tells.
func TestReadinessFileNotRead(t *testing.T) {
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "GnuTLS", UpstreamVersion: "3.8.10", FoundBy: "library folder"}, {Name: "GnuTLS", UpstreamVersion: "3.7.1", FoundBy: "library folder"},
		{Name: "Botan", UpstreamVersion: "3.7.1", FoundBy: "library folder"}}}
	report.PQReadiness = Assess(list.All(), report)
	if got := answers(report.PQReadiness); got != "GnuTLS 3.8.10=unknown; GnuTLS 3.7.1=no; Botan 3.7.1=unknown" {
		t.Error(got)
	}
}

// A library of unknown version is "unknown".
func TestPackageVersionIsLibrarys(t *testing.T) {
	report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "NSS", FoundBy: "disk search"}}}
	report.PQReadiness = Assess(list.All(), report)
	if got := answers(report.PQReadiness); got != "NSS (bundled copy)=unknown" || report.PQReadiness.Answer(hostreport.AnswerTLS) != hostreport.ReadyUnknown {
		t.Errorf("%s %s", got, report.PQReadiness.Answer(hostreport.AnswerTLS))
	}
}

// TestReadinessOtherBackEnds: GnuTLS, NSS and libssh are judged by their own
// lists in the crypto policy, which may differ from OpenSSL's and the
// OpenSSH server's (on AlmaLinux 10 FIPS libssh has an ML-KEM exchange that
// the OpenSSH server lacks).
func TestReadinessOtherBackEnds(t *testing.T) {
	mlkemGroup := []settingreport.Algorithm{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}}
	report := redHat(classicalGroups, classicalKex, "3.0.7")
	report.CryptoPolicy.GnuTLSSet, report.CryptoPolicy.GnuTLSGroups = true, classicalGroups // GnuTLS: none
	report.CryptoPolicy.NSSSet, report.CryptoPolicy.NSSGroups = true, mlkemGroup            // NSS: yes
	report.CryptoPolicy.LibsshSet, report.CryptoPolicy.LibsshKeyExchange = true, hybridKex  // libssh: yes
	report.PQReadiness = Assess(list.All(), report)
	want := "OpenSSL 3.5.9=no; GnuTLS 3.8.10=no; NSS 3.124.0=yes; libssh 0.12.2=yes; Java 25.0.5.1=no; OpenSSH server (crypto policy DEFAULT)=no"
	if got := answers(report.PQReadiness); got != want {
		t.Errorf("parts:\n got %s\nwant %s", got, want)
	}
	if why := report.PQReadiness.Parts[1].Why; why != "the crypto policy DEFAULT allows GnuTLS no post-quantum TLS group" {
		t.Errorf("GnuTLS why: %q", why)
	}
}

// TestBuiltInNames: a library built into a program is named by its file,
// with what the program was built from only when that adds something, and
// the reason says only why (for rustls, which provider decided it).
func TestBuiltInNames(t *testing.T) {
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "BoringSSL", Path: "/opt/google/chrome/chrome", Description: libfiles.InsideChromium,
			LibraryEvidence: withMLKEM},
		{Name: "BoringSSL", Path: "/usr/lib/claude-desktop/claude-desktop", Description: libfiles.InsideElectron + " 45.6.1",
			LibraryEvidence: withMLKEM},
		{Name: "rustls", UpstreamVersion: "0.23.42", Path: "/opt/app/runtime.node",
			Description: libfiles.InsideRust + ", with ring 0.17.14", LibraryEvidence: softwarereport.LibraryEvidence{BuiltWith: []string{"ring 0.17.14"}}},
		{Name: "OpenSSL", UpstreamVersion: "3.0.16", Path: "/opt/app/server", FoundBy: "disk search", Description: libfiles.InsideNode},
		{Name: "OpenSSL", UpstreamVersion: "3.1.4", Path: "/usr/share/code/bin/code-tunnel", FoundBy: "disk search", Description: libfiles.InsideProgram},
	}}
	report.PQReadiness = Assess(list.All(), report)
	got := []string{}
	for _, part := range report.PQReadiness.Parts {
		got = append(got, part.Title()+" | "+part.Why)
	}
	want := []string{
		"OpenSSL 3.0.16 in server (Node.js) | no ML-KEM before OpenSSL 3.5",
		"OpenSSL 3.1.4 in code-tunnel | no ML-KEM before OpenSSL 3.5",
		"BoringSSL in chrome | supports ML-KEM",
		"BoringSSL in claude-desktop (Electron 45.6.1) | supports ML-KEM",
		"rustls 0.23.42 in runtime.node | no ML-KEM: built with the ring cryptography library (0.17.14), which has none",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestReadinessGnuTLSWithoutPolicy: GnuTLS offers ML-KEM only when a
// setting asks, so without a crypto policy the system's copy is not ready,
// and a copy whose settings cannot be read is not known.
func TestReadinessGnuTLSWithoutPolicy(t *testing.T) {
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "GnuTLS", UpstreamVersion: "3.8.14", Path: "/usr/lib/libgnutls.so.30", FoundBy: "library folder", LibraryEvidence: withMLKEM},
		{Name: "GnuTLS", UpstreamVersion: "3.8.14", Path: "/opt/app/libgnutls.so.30", FoundBy: "disk search", LibraryEvidence: withMLKEM},
	}}
	report.PQReadiness = Assess(list.All(), report)
	r := report.PQReadiness
	want := "GnuTLS 3.8.14=no; GnuTLS 3.8.14 (bundled copy)=unknown"
	if got := answers(r); got != want || !r.Parts[0].BySettings {
		t.Errorf("got %s (by settings %v), want %s", got, r.Parts[0].BySettings, want)
	}
}

// TestReadinessBotanNotByDefault: Botan 3.6 has ML-KEM but its default
// policy does not offer it; 3.7.0 lists it but sends a classical key share
// first, as wolfSSL built with ML-KEM does, so neither is "yes" (real
// handshakes, see the reasons in libraries/readiness.go).
func TestReadinessBotanNotByDefault(t *testing.T) {
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "Botan", UpstreamVersion: "3.6.1", Path: "/usr/lib/libbotan-3.so.6", FoundBy: "library folder", LibraryEvidence: withMLKEM},
		{Name: "Botan", UpstreamVersion: "3.7.0", Path: "/usr/lib/libbotan-3.so.7", FoundBy: "library folder", LibraryEvidence: withMLKEM},
		{Name: "wolfSSL", UpstreamVersion: "5.8.4", Path: "/usr/lib/libwolfssl.so.44", FoundBy: "library folder", LibraryEvidence: withMLKEM},
		{Name: "wolfSSL", UpstreamVersion: "5.7.6", Path: "/opt/old/libwolfssl.so.42", FoundBy: "library folder", LibraryEvidence: withoutMLKEM},
	}}
	report.PQReadiness = Assess(list.All(), report)
	want := "Botan 3.6.1=unknown; Botan 3.7.0=unknown; wolfSSL 5.8.4=unknown; wolfSSL 5.7.6=no"
	if got := answers(report.PQReadiness); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// A container's row counts what it set up differently from its image, which is known
// by the container's name, and nothing of another container or twice.
func TestContainerAnswers(t *testing.T) {
	images := []hostreport.ContainerImage{
		{Name: "Docker container web (its own files)", Layers: []string{"/l/web"}, Container: true},
		{Name: "Docker container web2 (its own files)", Layers: []string{"/l/web2"}, Container: true},
		{Name: "image", Layers: []string{"/l/base"}},
	}
	parts := []hostreport.PQPart{
		{Protocol: hostreport.AnswerSSH, Item: "Docker container web", Path: "/usr/sbin/sshd", PostQuantum: hostreport.ReadyNo},
		{Protocol: hostreport.AnswerTLS, Item: "Docker container web", Path: "/l/web/etc/policy", PostQuantum: hostreport.ReadyNo},
		{Protocol: hostreport.AnswerTLS, Path: "/l/base/lib", PostQuantum: hostreport.ReadyYes},
	}
	got := ImageAnswers(parts, images)
	if len(got) != 2 || got[0].Name != images[0].Name || len(got[0].Parts) != 2 || got[1].Name != "image" || len(got[1].Parts) != 1 {
		t.Errorf("got %+v", got)
	}
}
