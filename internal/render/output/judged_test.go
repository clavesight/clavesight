package output

import (
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"strings"
)

// judged makes a judgement for a test, from verdicts given in turn as part,
// item, classification and reason ("RSA: too small", with the primitive it
// is given for, or "too small").
func judged(verdicts ...[4]string) *judgement.Report {
	report := &judgement.Report{}
	for _, v := range verdicts {
		verdict := judgement.Because(v[2], v[3])
		if primitive, text, found := strings.Cut(v[3], ": "); found {
			verdict.Reasons = []judgement.Reason{{Primitives: []string{primitive}, Text: text}}
		}
		report.Add(v[0], v[1], verdict)
	}
	return report
}

// judgedWith is judged with the non-compliant findings too.
func judgedWith(nonCompliant []string, verdicts ...[4]string) *judgement.Report {
	report := judged(verdicts...)
	report.NonCompliant = nonCompliant
	return report
}

// withTLSVerdicts sets the verdicts of a server report's TLS part, which
// are kept under the "tls" subject.
func withTLSVerdicts(v *netreport.ServerVerdicts, verdicts *judgement.Report) {
	if v.Subjects == nil {
		v.Subjects = map[string]*judgement.Report{}
	}
	v.Subjects["tls"] = verdicts
}
