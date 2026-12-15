package netreport

import (
	"encoding/json"
	"sort"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
)

// ServerVerdicts is the policy's judgement of a server's report: which
// policy judged it, and one judgement for each protocol report it holds,
// under the same name (TLS judges Server.TLS). The policy makes it and
// never changes the report itself; the writers read both.
type ServerVerdicts struct {
	Policy    *policyinfo.Info  `json:"policy"`
	TLS       *judgement.Report `json:"tls,omitempty"`
	TLSStrict *judgement.Report `json:"tls_strict,omitempty"`
	VNC       *judgement.Report `json:"vnc,omitempty"`
	SSH       *judgement.Report `json:"ssh,omitempty"`
	IKE       *judgement.Report `json:"ike,omitempty"`
	Oracle    *judgement.Report `json:"oracle,omitempty"`

	// Subjects holds the judgement of each protocol that is a subject
	// (package subject), under the subject's name. In the JSON they are
	// keys of their own beside the fields above ("pptp"), as if they were
	// fields, so the report's shape does not depend on how the code is
	// organised. A protocol moves from a field above to here when it
	// becomes a subject.
	Subjects map[string]*judgement.Report `json:"-"`
}

// Of gives a subject's judgement of its part of the report, or an empty
// one if it was not judged (a report from an older results file, say), so
// the caller need not check for nil.
func (v *ServerVerdicts) Of(subject string) *judgement.Report {
	if v != nil {
		if found := v.Subjects[subject]; found != nil {
			return found
		}
	}
	return &judgement.Report{}
}

// serverVerdictsPlain is ServerVerdicts without its methods, so that
// MarshalJSON and UnmarshalJSON can use the ordinary conversion for the
// fields it has and add the subjects' own.
type serverVerdictsPlain ServerVerdicts

// MarshalJSON writes the fields, then each subject's judgement in the
// order of its name, as one JSON object.
func (v ServerVerdicts) MarshalJSON() ([]byte, error) {
	out, err := json.Marshal(serverVerdictsPlain(v))
	if err != nil || len(v.Subjects) == 0 {
		return out, err
	}
	names := make([]string, 0, len(v.Subjects))
	for name := range v.Subjects {
		names = append(names, name)
	}
	sort.Strings(names)
	out = out[:len(out)-1] // the closing brace: more keys follow
	for _, name := range names {
		key, _ := json.Marshal(name)
		value, err := json.Marshal(v.Subjects[name])
		if err != nil {
			return nil, err
		}
		out = append(append(append(append(out, ','), key...), ':'), value...)
	}
	return append(out, '}'), nil
}

// serverVerdictKeys are the keys of ServerVerdicts's own fields. Any other
// key is a subject's.
var serverVerdictKeys = map[string]bool{
	"policy": true, "tls": true, "tls_strict": true, "vnc": true, "ssh": true, "ike": true, "oracle": true,
}

// UnmarshalJSON reads the fields, and puts every other key in Subjects.
func (v *ServerVerdicts) UnmarshalJSON(data []byte) error {
	var plain serverVerdictsPlain
	if err := json.Unmarshal(data, &plain); err != nil {
		return err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	for name, raw := range all {
		if serverVerdictKeys[name] {
			continue
		}
		judged := &judgement.Report{}
		if err := json.Unmarshal(raw, judged); err != nil {
			return err
		}
		if plain.Subjects == nil {
			plain.Subjects = map[string]*judgement.Report{}
		}
		plain.Subjects[name] = judged
	}
	*v = ServerVerdicts(plain)
	return nil
}

// ClientVerdicts is the policy's judgement of a client's report, as
// ServerVerdicts is of a server's.
type ClientVerdicts struct {
	Policy *policyinfo.Info  `json:"policy"`
	TLS    *judgement.Report `json:"tls,omitempty"`
	SSH    *judgement.Report `json:"ssh,omitempty"`
	IKE    *judgement.Report `json:"ike,omitempty"`
}

// Facts gives the report without the policy's verdicts, as a results file
// saves it: a copy, with the scans inside it (after a redirect, or over
// QUIC) copied the same way. The report itself is not changed.
func (s *Server) Facts() *Server {
	if s == nil {
		return nil
	}
	facts := *s
	facts.Verdicts = nil
	facts.RedirectScan = s.RedirectScan.Facts()
	facts.QUICScan = s.QUICScan.Facts()
	return &facts
}

// Facts is Server.Facts for a client report.
func (c *Client) Facts() *Client {
	facts := *c
	facts.Verdicts = nil
	return &facts
}
