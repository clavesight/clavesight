package judgement

import "github.com/clavesight/clavesight/internal/data/report/policyinfo"

// Verdicts is a policy's judgement of a server's or a client's report: which
// policy judged it, and one judgement for each protocol the report holds,
// under the name of its subject (the "tls" subject judges Server.TLS). The
// policy makes it and never changes the report itself; the writers read both.
type Verdicts struct {
	Policy   *policyinfo.Info
	Subjects map[string]*Report
}

// Of gives a subject's judgement of its part of the report, or an empty one
// if it was not judged, so the caller need not check for nil.
func (v *Verdicts) Of(subject string) *Report {
	if v != nil {
		if found := v.Subjects[subject]; found != nil {
			return found
		}
	}
	return &Report{}
}
