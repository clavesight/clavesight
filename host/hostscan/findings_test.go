package hostscan

import (
	"reflect"
	"slices"
	"testing"

	"github.com/clavesight/clavesight/policy"
)

// TestFindingsOneLinePerItem checks that everything about one item becomes
// one line: its own reason first, then its problems, "allows" written once,
// and the quantum-only problems named together at the end.
func TestFindingsOneLinePerItem(t *testing.T) {
	bad := func(reason string) policy.Verdict {
		return policy.Verdict{Classification: policy.NonCompliant, Reason: reason}
	}
	f := &findings{}
	f.note("Java 17 (/jvm)", bad("Java-9-to-23: no ML-KEM"))
	f.noteAbout("Java 17 (/jvm)", "allows SHA-1 handshake signatures", bad("SHA-1: deprecated"))
	f.noteAbout("Crypto policy DEFAULT", "allows TLS group x25519", bad("X25519: quantum-vulnerable"))
	f.note("Library: OpenSSL 1.1.1k (/lib)", bad("OpenSSL-1.1: end of life"))
	f.noteAbout("Java 17 (/jvm)", "allows RSA keys under 2048 bits", bad("RSA-1024: too small"))
	f.noteAbout("Crypto policy DEFAULT", "allows TLS group secp256r1", bad("P-256: quantum-vulnerable"))
	f.noteAbout("Crypto policy DEFAULT", "allows TLS version TLS 1.2", bad("TLS-1.2: no post-quantum key exchange"))
	f.noteAbout("Crypto policy DEFAULT", "allows TLS group X25519MLKEM768", policy.Verdict{Classification: policy.Recommended})

	want := []string{
		"Java 17 (/jvm) (Java-9-to-23: no ML-KEM): allows SHA-1 handshake signatures (SHA-1: deprecated); RSA keys under 2048 bits (RSA-1024: too small)",
		"Crypto policy DEFAULT: allows TLS version TLS 1.2 (TLS-1.2: no post-quantum key exchange); TLS group x25519, TLS group secp256r1 (quantum-vulnerable)",
		"Library: OpenSSL 1.1.1k (/lib) (OpenSSL-1.1: end of life)",
	}
	if got := f.nonCompliant.lines(); !reflect.DeepEqual(got, want) {
		t.Errorf("got:\n%q\nwant:\n%q", got, want)
	}
}

// TestClassifyOpenSSH checks that the OpenSSH server and client are judged
// on the key exchanges they really use (their readiness answers), so an
// sshd_config that sets nothing still gets a verdict, and that one whose
// answer is not known is left unjudged.
func TestClassifyOpenSSH(t *testing.T) {
	report := &Report{
		SSHServers: []SSHServer{
			{Path: "/etc/ssh/sshd_config", Version: "10.0"},
			{Path: "/usr/local/etc/sshd_config", Version: "8.4"},
		},
		SSHClients: []SSHClient{{Path: "/etc/ssh/ssh_config", Version: "8.4"}},
		PQReadiness: &PQReadiness{Parts: []PQPart{
			{Protocol: "SSH", Path: "/etc/ssh/sshd_config", PostQuantum: ReadyYes},
			{Protocol: "SSH", Path: "/usr/local/etc/sshd_config", PostQuantum: ReadyUnknown},
			{Protocol: "SSH", Path: "/etc/ssh/ssh_config", PostQuantum: ReadyNo},
		}},
	}
	classify(report, policy.Default())

	if got := report.SSHServers[0].Classification; got != policy.Recommended {
		t.Errorf("OpenSSH server 10.0: got %q, want %q", got, policy.Recommended)
	}
	if got := report.SSHServers[1].Classification; got != "" {
		t.Errorf("OpenSSH server with no answer: got %q, want nothing", got)
	}
	client := report.SSHClients[0]
	if client.Classification != policy.NonCompliant || client.Reason == "" {
		t.Errorf("OpenSSH client 8.4: got %q (%q), want %q with a reason", client.Classification, client.Reason, policy.NonCompliant)
	}
	want := OpenSSHClientItem(client) + " (" + client.Reason + ")"
	if !slices.Contains(report.NonCompliant, want) {
		t.Errorf("findings %q lack %q", report.NonCompliant, want)
	}
}

// TestClassifyBouncyCastle checks that Bouncy Castle's algorithms part is
// judged on having ML-KEM's classes, whatever its archive is called, and
// that its other parts, which hold no algorithms, are left unjudged.
func TestClassifyBouncyCastle(t *testing.T) {
	report := &Report{JavaLibraries: []JavaLibrary{
		{Name: "Bouncy Castle", Artifact: "org.bouncycastle:bcprov-jdk18on", Version: "1.80", Archive: "/a.jar", Capabilities: []string{"ML-KEM", "ML-DSA"}},
		{Name: "Bouncy Castle", Artifact: "bcprov", Version: "1.64", Archive: "/soapui/lib/bcprov-jdk15on-1.64.jar", Capabilities: []string{}},
		{Name: "Bouncy Castle", Artifact: "bcpkix", Version: "1.80", Archive: "/c.jar"},
	}}
	classify(report, policy.Default())

	want := []string{policy.Recommended, policy.NonCompliant, ""}
	for i, l := range report.JavaLibraries {
		if l.Classification != want[i] {
			t.Errorf("%s %s (%s): got %q, want %q", l.Name, l.Version, l.Artifact, l.Classification, want[i])
		}
	}
	old := report.JavaLibraries[1]
	if item := JavaLibraryItem(old) + " (" + old.Reason + ")"; !slices.Contains(report.NonCompliant, item) {
		t.Errorf("findings %q lack %q", report.NonCompliant, item)
	}
}
