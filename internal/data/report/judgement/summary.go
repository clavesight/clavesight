package judgement

// The words of the summary lines. They are fixed: programs that read the
// JSON report compare them, and so does the code that sorts, counts and
// colours reports.
const (
	// Harvest now, decrypt later: what a recorded session is worth to
	// someone who can break the key exchange later.
	Protected       = "protected"
	PartlyProtected = "partly protected"
	Exposed         = "exposed"

	// Certificates and host keys: what an end proves who it is with.
	ProofPostQuantum = "post-quantum"
	ProofBoth        = "post-quantum and older"
	ProofClassical   = "not post-quantum"
	ProofNotChecked  = "not checked"
	ProofNoneFound   = "none found"

	// Overall: the two together.
	PQCSafe     = "PQC safe"
	PQCCapable  = "PQC capable"
	NotYet      = "not yet"
	NotAssessed = "not assessed"

	// Unknown can be the state of any of the three.
	Unknown = "unknown"
)

// Line is one summary line: a state, which is one of the fixed words above,
// and the reason for it, for people to read ("" if there is none to give).
type Line struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// String is the line as a report shows it: "exposed (no post-quantum key
// exchange)".
func (l Line) String() string {
	if l.Reason == "" {
		return l.State
	}
	return l.State + " (" + l.Reason + ")"
}

// Summary is the lines at the top of a report: what recorded traffic is
// worth, what the far end proves itself with, and the two together.
type Summary struct {
	// Harvest is Protected, PartlyProtected, Exposed or Unknown.
	Harvest Line `json:"harvest_now"`

	// Certificate is one of the Proof words or Unknown. Its State is "" for
	// a protocol that has no certificates or keys, and the line is left out
	// of the readable reports.
	Certificate Line `json:"certificate"`

	// CertificateLabel names that line: "Certificate", "Host key" or, for a
	// client, what it accepts.
	CertificateLabel string `json:"certificate_label"`

	// Status is PQCSafe, PQCCapable, NotYet, NotAssessed or Unknown. The two
	// lines above give the reason.
	Status Line `json:"overall"`
}

// UnknownSummary is the summary of a report that nothing can be said about.
func UnknownSummary(reason string) Summary {
	return Summary{Harvest: Line{Unknown, reason}, Status: Line{State: Unknown}}
}
