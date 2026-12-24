package hostscan

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/libraries"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// scanAndJudge scans and then judges, as "clavesight host" does.
func scanAndJudge(options Options, pol *policy.Policy) *hostreport.Report {
	report := Scan(options)
	judge.Host(list.All(), pol, report)
	return report
}

func TestParseOSRelease(t *testing.T) {
	// The start of the os-release file in Red Hat's UBI 9 image.
	rhel := `NAME="Red Hat Enterprise Linux"
VERSION="9.9 (Plow)"
ID="rhel"
ID_LIKE="fedora"
VERSION_ID="9.9"
PLATFORM_ID="platform:el9"
PRETTY_NAME="Red Hat Enterprise Linux 9.9 (Plow)"
# a comment
`
	if got := parseOSRelease(rhel); got != (osInfo{name: "Red Hat Enterprise Linux 9.9 (Plow)", id: "rhel", version: "9.9"}) {
		t.Errorf("RHEL: %+v", got)
	}

	// FreeBSD's has no PRETTY_NAME in some versions, and single quotes are allowed.
	freebsd := "NAME=FreeBSD\nVERSION='14.2-RELEASE'\nVERSION_ID=14.2\nID=freebsd\n"
	if got := parseOSRelease(freebsd); got != (osInfo{name: "FreeBSD 14.2-RELEASE", id: "freebsd", version: "14.2"}) {
		t.Errorf("FreeBSD: %+v", got)
	}
}

// TestScanThisMachine scans the machine the tests run on, so it only
// checks what is true anywhere.
func TestScanThisMachine(t *testing.T) {
	// An empty folder for the disk search, so the test does not walk the
	// whole machine it runs on.
	report := scanAndJudge(Options{MachineName: "test-box", MachineID: "0123456789abcdef", MachineIDSource: "option",
		SearchPaths: []string{t.TempDir()}}, policy.Default(list.All()))

	m := report.Machine
	if report.Mode != "host" || m.HostName != "test-box" || m.MachineID != "0123456789abcdef" ||
		m.OS != runtime.GOOS || m.Architecture != runtime.GOARCH || m.OSName == "" {
		t.Errorf("machine: %+v", m)
	}
	if m.Administrator != scalar.Yes && m.Administrator != scalar.No && m.Administrator != scalar.Unknown {
		t.Errorf("administrator: %q", m.Administrator.YesNo())
	}
	for _, address := range m.Addresses {
		if strings.HasPrefix(address, "127.") || address == "::1" || strings.HasPrefix(address, "fe80:") {
			t.Errorf("loopback or link-local address listed: %s", address)
		}
	}
	// Each step of a scan of a real machine left its result.
	if report.Coverage == nil || report.ReadinessFacts == nil || report.ScanDurationSeconds <= 0 || report.DiskSearch == nil || report.DiskSearch.WholeDisk {
		t.Errorf("coverage %+v, facts %+v, %v seconds, disk search %+v", report.Coverage, report.ReadinessFacts, report.ScanDurationSeconds, report.DiskSearch)
	}
	if report.Running == nil && !strings.Contains(strings.Join(report.Notes, " "), "Running programs were not checked") {
		t.Error("the running programs were neither read nor said to be missing")
	}
	if own := slices.ContainsFunc(report.Notes, func(note string) bool { return strings.HasPrefix(note, "Not run as administrator") }); own != m.Administrator.IsNo() {
		t.Errorf("administrator %v, notes %q", m.Administrator, report.Notes)
	}
	if report.Verdicts.Policy == nil || report.Verdicts.Policy.Name == "" {
		t.Error("no policy recorded")
	}

	// Lists show as [] in the JSON, never null.
	data, _ := json.Marshal(results.NewHostRecord(report, results.Origin{}, ""))
	for _, field := range []string{"libraries", "packages", "openssl_configs", "trust_stores", "refused_cas", "java", "non_compliant", "not_covered_by_policy", "notes", "problems"} {
		if strings.Contains(string(data), `"`+field+`":null`) {
			t.Errorf("JSON has %s: null", field)
		}
	}
}

// fakeLibrary writes a small file that starts like an ELF library and
// contains the given text.
func fakeLibrary(t *testing.T, path, text string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte("\x7fELF padding "+text+" padding"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// write writes a sample text file.
func write(t *testing.T, path, text string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestScanSampleRHEL8 scans a folder laid out like RHEL 8: OpenSSL 1.1.1,
// and a DEFAULT crypto policy that still allows SHA-1 signatures and sets
// no groups. (Packages are not read: the sample has no rpm database.)
func TestScanSampleRHEL8(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample is a Linux machine; a Windows build also reads this machine's registry and certificate stores")
	}
	if !libraries.ReadsFolders() {
		t.Skip("library folders are not searched on " + runtime.GOOS)
	}
	root := t.TempDir()
	fakeLibrary(t, filepath.Join(root, "usr/lib64/libcrypto.so.1.1.1k"), `OpenSSL 1.1.1k  FIPS 25 Mar 2021 OPENSSLDIR: "/etc/pki/tls"`)
	fakeLibrary(t, filepath.Join(root, "usr/lib64/libgnutls.so.30.28.2"), "GnuTLS 3.6.16")
	write(t, filepath.Join(root, "etc/pki/tls/openssl.cnf"), "[ crypto_policy ]\n.include /etc/crypto-policies/back-ends/opensslcnf.config\n")
	write(t, filepath.Join(root, "etc/crypto-policies/state/current"), "DEFAULT\n")
	write(t, filepath.Join(root, "etc/crypto-policies/back-ends/opensslcnf.config"),
		"TLS.MinProtocol = TLSv1.2\nTLS.MaxProtocol = TLSv1.3\nSignatureAlgorithms = ECDSA+SHA256:ed25519:RSA+SHA1\n")
	write(t, filepath.Join(root, "etc/crypto-policies/back-ends/opensshserver.config"),
		"KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1,made-up-kex\nHostKeyAlgorithms ssh-ed25519,ssh-rsa\n")

	// Red Hat's Java 17, which loads the crypto policy's java.config.
	jvm := "usr/lib/jvm/java-17-openjdk-17.0.21.1.2-2.1.el8.x86_64"
	write(t, filepath.Join(root, jvm, "bin/java"), "")
	write(t, filepath.Join(root, jvm, "release"), "IMPLEMENTOR=\"Red Hat, Inc.\"\nJAVA_VERSION=\"17.0.21.1\"\n")
	write(t, filepath.Join(root, jvm, "conf/security/java.security"),
		"security.provider.1=SUN\nsecurity.useSystemPropertiesFile=true\njdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, TLS_RSA_*\n")
	write(t, filepath.Join(root, "etc/crypto-policies/back-ends/java.config"),
		"jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, anon, ECDH, DH keySize < 2048, SHA1\njdk.certpath.disabledAlgorithms=SHA1, MD5, RSA keySize < 2048, EC keySize < 256\n")

	report := scanAndJudge(Options{root: root}, policy.BuiltIn(policy.Strict, list.All()))

	libraries := []string{}
	for _, l := range report.Libraries {
		libraries = append(libraries, l.Name+" "+l.UpstreamVersion+" "+class(report, softwarereport.PartLibrary, l.Path)+" "+l.Description)
	}
	if got := strings.Join(libraries, "; "); got != "GnuTLS 3.6.16 non-compliant ; OpenSSL 1.1.1k non-compliant FIPS build" {
		t.Errorf("libraries: %s", got)
	}

	c := report.CryptoPolicy
	if c == nil {
		t.Fatal("no crypto policy")
	}
	names := func(part string, list []settingreport.Algorithm) string {
		parts := []string{}
		for _, a := range list {
			parts = append(parts, a.Name+"="+class(report, part, a.Name))
		}
		return strings.Join(parts, ", ")
	}
	if got := names(cryptopolicyreport.PartPolicyTLSVersion, c.TLSVersions); got != "TLS 1.2=non-compliant, TLS 1.3=compliant" {
		t.Errorf("versions: %s", got)
	}
	if len(c.TLSGroups) != 0 || !strings.Contains(c.TLSGroupsNote, "OpenSSL's own default") {
		t.Errorf("groups: %v %q", c.TLSGroups, c.TLSGroupsNote)
	}
	if got := names(cryptopolicyreport.PartPolicyTLSScheme, c.TLSSignatureSchemes); got != "ecdsa_secp256r1_sha256=non-compliant, ed25519=non-compliant, rsa_pkcs1_sha1 (legacy)=non-compliant" {
		t.Errorf("signatures: %s", got)
	}
	if got := names(cryptopolicyreport.PartPolicySSHKex, c.SSHServerKeyExchange); got != "curve25519-sha256=non-compliant, diffie-hellman-group14-sha1=non-compliant, made-up-kex=not-covered" {
		t.Errorf("SSH key exchange: %s", got)
	}

	all := strings.Join(report.Verdicts.NonCompliant, "\n")
	// Everything about the crypto policy is one line; what fails only as
	// classical public-key cryptography is named together at its end.
	for _, want := range []string{"Library: OpenSSL 1.1.1k", "Crypto policy DEFAULT: allows ",
		"TLS signature scheme rsa_pkcs1_sha1 (legacy) (RSA: quantum-vulnerable; SHA-1:",
		"SSH server key exchange diffie-hellman-group14-sha1 (FFDH-2048: quantum-vulnerable; SHA-1:",
		"SSH server host key algorithm ssh-rsa (RSA: quantum-vulnerable; SHA-1:",
		"TLS signature scheme ecdsa_secp256r1_sha256, TLS signature scheme ed25519, SSH server key exchange curve25519-sha256, SSH server host key algorithm ssh-ed25519 (quantum-vulnerable)"} {
		if !strings.Contains(all, want) {
			t.Errorf("non-compliant list lacks %q:\n%s", want, all)
		}
	}
	if len(report.Verdicts.NotCovered) != 1 || !strings.Contains(report.Verdicts.NotCovered[0], "made-up-kex") {
		t.Errorf("not covered: %v", report.Verdicts.NotCovered)
	}

	if len(report.Java) != 1 {
		t.Fatalf("Java: %+v", report.Java)
	}
	j := report.Java[0]
	if j.Version != "17.0.21.1" || class(report, javareport.PartJava, j.Path) != "non-compliant" || j.FollowsCryptoPolicy != scalar.Yes {
		t.Errorf("Java: %+v", j)
	}
	// java.config replaces the TLS list, which no longer refuses TLS_RSA_*.
	if !strings.Contains(all, "Java 17.0.21.1 (/"+jvm+") (Java-9-to-23: no post-quantum key exchange): allows RSA key exchange (TLS_RSA_* cipher suites)") {
		t.Errorf("no TLS_RSA finding:\n%s", all)
	}
	for _, check := range j.Checks {
		if check.Status == "disabled" && class(report, javareport.PartJavaCheck, settingreport.CheckItem(j.Path, check.Name)) != "" {
			t.Errorf("a disabled check was classified: %+v", check)
		}
	}

	if len(report.OpenSSLConfigs) != 1 || !report.OpenSSLConfigs[0].UsesCryptoPolicy ||
		report.OpenSSLConfigs[0].Path != "/etc/pki/tls/openssl.cnf" || len(report.OpenSSLConfigs[0].Libraries) != 1 {
		t.Errorf("openssl.cnf: %+v", report.OpenSSLConfigs)
	}
}

// TestScanSampleRHELFIPS: Red Hat's OpenSSL 3 in FIPS mode loads the fips
// and base providers itself, though openssl.cnf switches on only default
// (as on AlmaLinux 10). Another OpenSSL, without Red Hat's patch, does not.
func TestScanSampleRHELFIPS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("FIPS mode is read from /proc on Linux")
	}
	root := t.TempDir()
	fakeLibrary(t, filepath.Join(root, "usr/lib64/libcrypto.so.3.5.9"),
		`OpenSSL 3.5.9 1 Jul 2026 OPENSSLDIR: "/etc/pki/tls" MODULESDIR: "/usr/lib64/ossl-modules" /proc/sys/crypto/fips_enabled`)
	fakeLibrary(t, filepath.Join(root, "usr/local/lib64/libcrypto.so.3"),
		`OpenSSL 3.6.0 1 Oct 2026 OPENSSLDIR: "/usr/local/ssl" MODULESDIR: "/usr/local/lib64/ossl-modules"`)
	cnf := "openssl_conf = openssl_init\n[openssl_init]\nproviders = provider_sect\n[provider_sect]\ndefault = default_sect\n[default_sect]\nactivate = 1\n"
	write(t, filepath.Join(root, "etc/pki/tls/openssl.cnf"), cnf)
	write(t, filepath.Join(root, "usr/local/ssl/openssl.cnf"), cnf)
	write(t, filepath.Join(root, "proc/sys/crypto/fips_enabled"), "1\n")

	report := scanAndJudge(Options{root: root}, policy.Default(list.All()))
	if !report.FIPSMode.IsYes() || len(report.OpenSSLConfigs) != 2 {
		t.Fatalf("FIPS %s, configs %+v", report.FIPSMode.OnOff(), report.OpenSSLConfigs)
	}
	for _, config := range report.OpenSSLConfigs {
		got := strings.Join(config.Providers, ",") + " + " + strings.Join(config.AutomaticProviders, ",")
		want := "default + base,fips"
		if config.Path == "/usr/local/ssl/openssl.cnf" {
			want = "default + "
		}
		if got != want {
			t.Errorf("%s: providers %q, want %q", config.Path, got, want)
		}
	}
	// The OpenSSL without Red Hat's patch gets a note: it ignores FIPS mode.
	notes := strings.Join(report.Notes, "\n")
	if !strings.Contains(notes, "/usr/local/lib64/libcrypto.so.3 does not follow the system's FIPS mode") ||
		strings.Contains(notes, "/usr/lib64/libcrypto.so.3.5.9 does not follow") {
		t.Errorf("notes:\n%s", notes)
	}

	// Out of FIPS mode, nothing is loaded automatically.
	write(t, filepath.Join(root, "proc/sys/crypto/fips_enabled"), "0\n")
	report = scanAndJudge(Options{root: root}, policy.Default(list.All()))
	for _, config := range report.OpenSSLConfigs {
		if len(config.AutomaticProviders) != 0 {
			t.Errorf("not in FIPS mode: %+v", config)
		}
	}
}

// TestScanSampleDiskSearch runs the disk search over a sample folder holding
// copies bundled with an application in /opt.
func TestScanSampleDiskSearch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample is a Linux machine; on Windows the disk search looks at whole drives")
	}
	if !libraries.ReadsFolders() {
		t.Skip("the sample layout is a Linux one")
	}
	root := t.TempDir()
	fakeLibrary(t, filepath.Join(root, "usr/lib64/libcrypto.so.3.5.9"), "OpenSSL 3.5.9 1 Jul 2026")
	fakeLibrary(t, filepath.Join(root, "opt/vendor/lib/libcrypto.so.1.1"), "OpenSSL 1.1.1w  11 Sep 2023")
	write(t, filepath.Join(root, "opt/vendor/app/runtime/jre/bin/java"), "")
	write(t, filepath.Join(root, "opt/vendor/app/runtime/jre/release"), "JAVA_VERSION=\"17.0.2\"\n")
	write(t, filepath.Join(root, "opt/vendor/app/runtime/jre/conf/security/java.security"), "jdk.tls.disabledAlgorithms=SSLv3\n")

	var jar bytes.Buffer
	w := zip.NewWriter(&jar)
	f, _ := w.Create("META-INF/MANIFEST.MF")
	f.Write([]byte("Bundle-SymbolicName: bcprov\nBundle-Version: 1.78.1\n\n"))
	w.Close()
	write(t, filepath.Join(root, "opt/vendor/lib/bcprov-jdk18on-1.78.1.jar"), jar.String())

	// The test program is a Go program that uses crypto/tls.
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	program, _ := os.ReadFile(self)
	os.WriteFile(filepath.Join(root, "opt/vendor/bin-tool"), program, 0o755)

	report := scanAndJudge(Options{root: root}, policy.Default(list.All()))

	if report.DiskSearch == nil || report.DiskSearch.Files < 6 {
		t.Fatalf("disk search: %+v", report.DiskSearch)
	}
	libraries := []string{}
	for _, l := range report.Libraries {
		// This test program is part of clavesight and holds the texts
		// libraries are recognised by (and other tests' made-up OpenSSL
		// texts), but a copy of clavesight is never said to have them.
		if l.Path == "/opt/vendor/bin-tool" {
			t.Errorf("a copy of clavesight is said to have %s built in", l.Name)
			continue
		}
		libraries = append(libraries, l.UpstreamVersion+" "+l.FoundBy)
	}
	// The system's OpenSSL once (from the library folders), the bundled one from the disk search.
	if got := strings.Join(libraries, "; "); got != "3.5.9 library folder; 1.1.1w disk search" {
		t.Errorf("libraries: %s", got)
	}
	if len(report.Java) != 1 || report.Java[0].FoundBy != "disk search" || report.Java[0].Version != "17.0.2" {
		t.Errorf("Java: %+v", report.Java)
	}
	if len(report.JavaLibraries) != 1 || report.JavaLibraries[0].Version != "1.78.1" || report.JavaLibraries[0].Archive != "/opt/vendor/lib/bcprov-jdk18on-1.78.1.jar" {
		t.Errorf("Java libraries: %+v", report.JavaLibraries)
	}
	if len(report.GoPrograms) != 1 {
		t.Fatalf("Go programs: %+v", report.GoPrograms)
	}
	g := report.GoPrograms[0]
	if g.Path != "/opt/vendor/bin-tool" || !g.UsesTLS || class(report, goreport.PartGoProgram, g.Path) == "" || len(g.Checks) == 0 {
		t.Errorf("Go program: %+v", g)
	}
	if !strings.Contains(strings.Join(report.Verdicts.NonCompliant, "\n"), "Library: OpenSSL 1.1.1w") {
		t.Errorf("bundled OpenSSL 1.1 not flagged:\n%s", strings.Join(report.Verdicts.NonCompliant, "\n"))
	}
}
