package policy

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
)

// TestFindingsOneLinePerItem checks that everything about one item becomes
// one line: its own reason first, then its problems, "allows" written once,
// and the quantum-only problems named together at the end.
func TestFindingsOneLinePerItem(t *testing.T) {
	bad := func(primitive, reason string) Verdict {
		return Verdict{Classification: NonCompliant, Reasons: []judgement.Reason{{Primitives: []string{primitive}, Text: reason}}}
	}
	f := &hostFindings{}
	f.note("Java 17 (/jvm)", bad("Java-9-to-23", "no ML-KEM"))
	f.noteAbout("Java 17 (/jvm)", "allows SHA-1 handshake signatures", bad("SHA-1", "deprecated"))
	f.noteAbout("Crypto policy DEFAULT", "allows TLS group x25519", bad("X25519", "quantum-vulnerable"))
	f.note("Library: OpenSSL 1.1.1k (/lib)", bad("OpenSSL-1.1", "end of life"))
	f.noteAbout("Java 17 (/jvm)", "allows RSA keys under 2048 bits", bad("RSA-1024", "too small"))
	f.noteAbout("Crypto policy DEFAULT", "allows TLS group secp256r1", bad("P-256", "quantum-vulnerable"))
	f.noteAbout("Crypto policy DEFAULT", "allows TLS version TLS 1.2", bad("TLS-1.2", "no post-quantum key exchange"))
	f.noteAbout("Crypto policy DEFAULT", "allows TLS group X25519MLKEM768", Verdict{Classification: Compliant})

	want := []string{
		"Java 17 (/jvm) (Java-9-to-23: no ML-KEM): allows SHA-1 handshake signatures (SHA-1: deprecated); RSA keys under 2048 bits (RSA-1024: too small)",
		"Library: OpenSSL 1.1.1k (/lib) (OpenSSL-1.1: end of life)",
		// Last, as it is sound until there is a quantum computer.
		"Crypto policy DEFAULT: allows TLS version TLS 1.2 (TLS-1.2: no post-quantum key exchange); TLS group x25519, TLS group secp256r1 (quantum-vulnerable)",
	}
	if got := f.nonCompliant.lines(); !reflect.DeepEqual(got, want) {
		t.Errorf("got:\n%q\nwant:\n%q", got, want)
	}
}
