package judgement

// The words of the summary lines. They are fixed: programs that read the
// JSON report compare them, and so does the code that sorts, counts and
// colours reports. "PQ" is post-quantum, and "classical" everything older.
const (
	// Key exchange, of one server or client. The question is whether a client
	// that prefers post-quantum gets it. If it does not, traffic recorded
	// today can be decrypted once there is a quantum computer ("harvest now,
	// decrypt later").
	NoPQ               = "No PQ"
	EncryptionOptional = "Encryption optional" // PQ is there, but so is a way in with no encryption
	ClassicalPreferred = "Classical preferred" // PQ is there, but classical is chosen first
	PQWithFallback     = "PQ with fallback"    // all that is accepted besides PQ is classical encryption, for those without PQ
	PQOnly             = "PQ only"

	// Key exchange, of a machine or a container image, which holds many
	// programs. It is not "PQ only" when all of them can do post-quantum:
	// that does not say that they refuse the rest.
	PQInSome = "PQ in some software"
	PQInAll  = "PQ in all software"

	// Certificates and host keys: what an end proves who it is with.
	ProofPostQuantum = "PQ"
	ProofBoth        = "PQ with fallback" // one end that has both kinds
	ProofSome        = "PQ in some"       // a machine: some of its certificates
	ProofClassical   = "Classical"
	ProofNotChecked  = "Not checked"
	ProofNoneFound   = "None found"

	// PQ readiness: the two together, under the policy.
	KeyExchangeNotReady = "Key exchange not ready"
	CertificateNotReady = "Certificate not ready"
	Ready               = "Ready"

	// Unknown can be the state of any of the three.
	Unknown = "Unknown"
)

// StatusLabel names the last summary line, Summary.Status, in every report.
const StatusLabel = "PQ readiness"

// Line is one summary line: a state, which is one of the fixed words above,
// and the reason for it, for people to read ("" if there is none to give).
type Line struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// String is the line as a report shows it: "No PQ (no post-quantum key
// exchange)".
func (l Line) String() string {
	if l.Reason == "" {
		return l.State
	}
	return l.State + " (" + l.Reason + ")"
}

// Summary is the lines at the top of a report: the key exchange, what the far
// end proves itself with, and the two together.
type Summary struct {
	// KeyExchange is one of the key exchange words, or Unknown.
	KeyExchange Line `json:"key_exchange"`

	// Certificate is one of the Proof words or Unknown. Its State is "" for
	// a protocol that has no certificates or keys, and the line is left out
	// of the readable reports.
	Certificate Line `json:"certificate"`

	// CertificateLabel names that line: "Certificate", "Host key" or, for a
	// client, what it accepts.
	CertificateLabel string `json:"certificate_label"`

	// Status is KeyExchangeNotReady, CertificateNotReady, Ready or Unknown.
	// The two lines above give the reason. Reports call it StatusLabel; the
	// code also calls it the overall answer.
	Status Line `json:"pq_readiness"`
}

// UnknownSummary is the summary of a report that nothing can be said about.
func UnknownSummary(reason string) Summary {
	return Summary{KeyExchange: Line{Unknown, reason}, Status: Line{State: Unknown}}
}

// Proof is the word for the certificate line in a list of many reports, which all have the
// column: "Not used" for a protocol with no certificates or keys, and Unknown for a report
// that could not be read. It is "" for a summary with no answers at all.
func (s Summary) Proof() string {
	switch {
	case s.Certificate.State != "" || s.Status.State == "":
		return s.Certificate.State
	case s.KeyExchange.State == Unknown:
		return Unknown
	}
	return "Not used"
}

// Summarise makes a summary from its first two lines. The third follows from
// them and from whether the policy allows a classical certificate
// (Trust.AllowsClassicalCertificates), so it is worked out here and nowhere
// else.
//
// The key exchange comes first: it is what protects traffic recorded today,
// so it has to be put right first.
func (t Trust) Summarise(keyExchange Line, label string, certificate Line) Summary {
	return Summary{KeyExchange: keyExchange, CertificateLabel: label, Certificate: certificate, Status: t.overall(keyExchange.State, certificate.State)}
}

func (t Trust) overall(keyExchange, certificate string) Line {
	switch keyExchange {
	case NoPQ, EncryptionOptional, ClassicalPreferred, PQInSome:
		return Line{State: KeyExchangeNotReady}
	case Unknown:
		return Line{State: Unknown}
	}
	switch certificate {
	case ProofClassical, ProofSome:
		if !t.AllowsClassicalCertificates() {
			return Line{State: CertificateNotReady}
		}
	case ProofNotChecked, Unknown:
		// Whatever the certificate is, it cannot hold back an answer that
		// allows either kind.
		if !t.AllowsClassicalCertificates() {
			return Line{State: Unknown, Reason: "certificate not checked"}
		}
		return Line{State: Ready, Reason: "certificate not checked"}
	}
	return Line{State: Ready}
}
