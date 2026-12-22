package hostreport

// The answers of a machine's post-quantum readiness, one for each topic. They
// are one list, so that a topic added later is in the same place as the
// first ones, in the program and in the JSON report.

import (
	"encoding/json"
	"slices"
)

// The ids of the answers there are now. A readiness part carries the id of
// the answer it counts towards (PQPart.Protocol). They are in the JSON
// report, so they never change.
const (
	AnswerTLS = "TLS"
	AnswerSSH = "SSH"

	// AnswerVPN: "yes" means every IPsec connection requires ML-KEM and every
	// WireGuard tunnel has a pre-shared key on every peer.
	AnswerVPN = "VPN"

	// AnswerDisk is about encrypted volumes: "yes" means that none can be
	// unlocked using public-key cryptography.
	AnswerDisk = "Disk"

	// AnswerCertificate is about the machine's own certificates: "yes" means
	// every certificate's key, signature and chain is post-quantum.
	AnswerCertificate = "Certificate"
)

// TopicAnswer is the answer for one topic.
type TopicAnswer struct {
	ID    string `json:"id"`    // AnswerTLS and the others
	Label string `json:"label"` // what the readable reports call it: "Data at rest"

	// Answer is ReadyYes, ReadyPartly, ReadyNo, ReadyUnknown or ReadyNone.
	Answer string `json:"answer"`

	// HarvestNow is true if the answer is about traffic that can be recorded
	// today and read later, and so counts in "harvest now, decrypt later".
	HarvestNow bool `json:"harvest_now"`
}

// Answers are the answers of one machine or container image. A topic that was
// not looked for, or does not apply, has none.
type Answers []TopicAnswer

// Of gives the answer with an id, "" if there is none.
func (a Answers) Of(id string) string {
	for _, answer := range a {
		if answer.ID == id {
			return answer.Answer
		}
	}
	return ""
}

// Set adds an answer, or replaces the one with its id.
func (a *Answers) Set(answer TopicAnswer) {
	if i := slices.IndexFunc(*a, func(other TopicAnswer) bool { return other.ID == answer.ID }); i >= 0 {
		(*a)[i] = answer
		return
	}
	*a = append(*a, answer)
}

// firstTopics describes the topics that had a field of their own in the
// readiness that v0.4.0 and earlier saved, by the name of that field.
var firstTopics = []struct {
	field string
	topic TopicAnswer
}{
	{"tls", TopicAnswer{ID: AnswerTLS, Label: "TLS", HarvestNow: true}},
	{"ssh", TopicAnswer{ID: AnswerSSH, Label: "SSH", HarvestNow: true}},
	{"vpn", TopicAnswer{ID: AnswerVPN, Label: "VPN", HarvestNow: true}},
	{"data_at_rest", TopicAnswer{ID: AnswerDisk, Label: "Data at rest"}},
	{"certificates", TopicAnswer{ID: AnswerCertificate, Label: "Certificates"}},
}

// NewAnswers makes answers from ids of the topics above, each followed by its
// answer.
func NewAnswers(pairs ...string) Answers {
	answers := Answers{}
	for i := 0; i+1 < len(pairs); i += 2 {
		answer := TopicAnswer{ID: pairs[i], Label: pairs[i]}
		for _, first := range firstTopics {
			if first.topic.ID == answer.ID {
				answer = first.topic
			}
		}
		answer.Answer = pairs[i+1]
		answers.Set(answer)
	}
	return answers
}

// earlierAnswers reads the answers of a readiness saved by v0.4.0 or earlier,
// which had a field for each.
func earlierAnswers(data []byte) (Answers, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	answers := Answers{}
	for _, first := range firstTopics {
		raw, found := fields[first.field]
		if !found {
			continue
		}
		answer := first.topic
		if err := json.Unmarshal(raw, &answer.Answer); err != nil {
			return nil, err
		}
		if answer.Answer != "" {
			answers = append(answers, answer)
		}
	}
	return answers, nil
}

// UnmarshalJSON also reads the readiness that v0.4.0 and earlier saved.
func (r *PQReadiness) UnmarshalJSON(data []byte) error {
	type plain PQReadiness // without this method
	if err := json.Unmarshal(data, (*plain)(r)); err != nil {
		return err
	}
	if r.Answers != nil {
		return nil
	}
	answers, err := earlierAnswers(data)
	r.Answers = answers
	return err
}

// UnmarshalJSON is PQReadiness.UnmarshalJSON for a container image's.
func (r *ImageReadiness) UnmarshalJSON(data []byte) error {
	type plain ImageReadiness
	if err := json.Unmarshal(data, (*plain)(r)); err != nil {
		return err
	}
	if r.Answers != nil {
		return nil
	}
	answers, err := earlierAnswers(data)
	r.Answers = answers
	return err
}
