package hostreport

import (
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// Ability is what one piece of software on a machine can do. It is worked out
// from what the record says of the software, by this version's rules (package
// catalogue), so it is in the JSON report's "judged" block and never in a
// record. The software's own entry in the report has the same values.
type Ability struct {
	// Part and Item say which entry it is about, with the same words as the
	// policy's verdicts (judgement.Item): "library" and its path.
	Part string `json:"part"`
	Item string `json:"item"`

	Name    string `json:"name"`
	Version string `json:"version,omitempty"`

	// Capabilities are for people to read ("TLS 1.3", "ML-KEM"), and Note
	// says why something expected is missing. Primitives are what the policy
	// classifies.
	Capabilities []string `json:"capabilities"`
	Note         string   `json:"note,omitempty"`
	Primitives   []string `json:"primitives"`

	// Checks are the known weaknesses looked for in its settings.
	Checks []settingreport.Check `json:"checks"`
}
