package judgement

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
)

// Classifications: what a verdict says, as policy files, the JSON report and
// the CBOM write it. A verdict says whether the policy is followed, and its
// reason says why it is not, or what would be better. The readable reports
// write Compliant and NotPreferred both as "compliant", told apart by their
// colour and the reason (package output, classText).
const (
	// Compliant follows the policy.
	Compliant = "compliant"
	// NotPreferred follows the policy too, but the policy would rather see
	// something else, and its reason says what.
	NotPreferred = "compliant-not-preferred"
	// NonCompliant does not follow the policy.
	NonCompliant = "non-compliant"
	// NotCovered has no rule in the policy.
	NotCovered = "not-covered"
	// NotJudged could not be judged: the verdict turns on something that the
	// scan could not find out, which the reason names.
	NotJudged = "not-judged"
)

// RootKeyReason is how the strict policy ends the reason for the key of a
// root CA that is quantum-vulnerable and nothing else. It is its own reason,
// so that a report can count these keys apart from the ones you can replace
// yourself.
const RootKeyReason = "quantum-vulnerable, and only the CA can replace the key"

// ClassicalCertificateReason is the reason the standard policy gives for a
// sound classical certificate, host key or signature: compliant, but not
// preferred. It reads on from the verdict ("compliant (as PQ certs ...)") and is
// true of every classical algorithm alike, so it is written without their names
// (Reason.String).
const ClassicalCertificateReason = "as PQ certs and keys are not yet widely available"

// PublisherKeyReason is RootKeyReason for a key that signs software (a
// package, Secure Boot or the kernel): only its publisher can replace it.
const PublisherKeyReason = "quantum-vulnerable, and only the publisher can replace the key"

// Verdict is the policy's opinion of one item: its classification
// (Compliant, NotPreferred, NonCompliant ...) and why. An empty Verdict
// means the item was not judged.
type Verdict struct {
	Classification string
	Reasons        []Reason
}

// Reason is one reason for a verdict, with the primitives it is given for:
// {["ECDSA", "P-256"], "quantum-vulnerable"}. Primitives is empty for a
// reason that is about the whole item.
type Reason struct {
	Primitives []string `json:"primitives"`
	Text       string   `json:"text"`
}

// String is the reason as people read it: "ECDSA, P-256: quantum-vulnerable".
func (r Reason) String() string {
	if len(r.Primitives) == 0 || r.Text == ClassicalCertificateReason {
		return r.Text
	}
	return strings.Join(r.Primitives, ", ") + ": " + r.Text
}

// Because gives a verdict on a whole item, with its reason ("" for none).
func Because(classification, reason string) Verdict {
	if reason == "" {
		return Verdict{Classification: classification}
	}
	return Verdict{Classification: classification, Reasons: []Reason{{Primitives: []string{}, Text: reason}}}
}

// Reason is all the verdict's reasons as people read them, separated by
// semicolons. Code looks at Reasons instead.
func (v Verdict) Reason() string {
	texts := []string{}
	for _, reason := range v.Reasons {
		texts = append(texts, reason.String())
	}
	return strings.Join(texts, "; ")
}

// FailsOnlyFor says whether the verdict is non-compliant for this reason and
// no other, whichever primitives it is given for. A report uses it to count
// the findings that no one can act on, rather than list each.
func (v Verdict) FailsOnlyFor(reason string) bool {
	return v.Classification == NonCompliant && len(v.Reasons) == 1 && v.Reasons[0].Text == reason
}

// Item is one verdict, with the part and item it is about, as the JSON
// report lists them.
type Item struct {
	Part           string   `json:"part"`
	Item           string   `json:"item"`
	Classification string   `json:"classification"`
	Reasons        []Reason `json:"reasons"`
}

// Report is the policy's judgement of one report (a TLS server's, an SSH
// client's, a machine's): a verdict on each item, in the order judged, and
// the summary lists. Items is the data: the lists are sentences for people.
type Report struct {
	Items []Item `json:"items"`

	// Compliant and NonCompliant sum up the verdicts, one line per kind of
	// item, best first; NotCovered lists what the policy has no rule for,
	// and NotJudged what could not be judged (see NotJudged above).
	Compliant    []string `json:"compliant"`
	NonCompliant []string `json:"non_compliant"`
	NotCovered   []string `json:"not_covered"`
	NotJudged    []string `json:"not_judged"`

	// Notes are the policy's own notes (what "quantum-vulnerable" means),
	// shown after the notes the scanner made.
	Notes []string `json:"notes"`

	// Policy and Subjects are set on a machine's judgement only, which has
	// the verdicts of every subject together, as its readable report shows
	// them. Subjects has the same verdicts subject by subject. A server or
	// client has a judgement for each of its protocols instead (Verdicts).
	Policy   *policyinfo.Info   `json:"-"`
	Subjects map[string]*Report `json:"-"`

	// index finds an item's place in Items by its part and item. It is
	// built as items are added, and again on first use for a Report read
	// from JSON.
	index map[key]int
}

// key is a part and an item: what a verdict is about.
type key struct{ part, item string }

// Add records the verdict on an item. If the item was judged already, the
// first verdict stays: the same part and item always get the same verdict,
// so a second one says nothing new.
func (r *Report) Add(part, item string, verdict Verdict) {
	r.buildIndex()
	k := key{part, item}
	if _, seen := r.index[k]; seen {
		return
	}
	r.index[k] = len(r.Items)
	r.Items = append(r.Items, Item{Part: part, Item: item, Classification: verdict.Classification, Reasons: verdict.Reasons})
}

// Of gives the verdict on an item, or an empty Verdict if it was not
// judged. A nil Report (a report not judged at all) judges nothing.
func (r *Report) Of(part, item string) Verdict {
	if r == nil {
		return Verdict{}
	}
	r.buildIndex()
	i, found := r.index[key{part, item}]
	if !found {
		return Verdict{}
	}
	return Verdict{Classification: r.Items[i].Classification, Reasons: r.Items[i].Reasons}
}

// buildIndex makes the index if it is missing.
func (r *Report) buildIndex() {
	if r.index != nil {
		return
	}
	r.index = make(map[key]int, len(r.Items))
	for i, item := range r.Items {
		if _, seen := r.index[key{item.Part, item.Item}]; !seen {
			r.index[key{item.Part, item.Item}] = i
		}
	}
}
