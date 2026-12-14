package output

import "github.com/clavesight/clavesight/report/judgement"

// judged makes a judgement for a test, from verdicts given in turn as part,
// item, classification and reason.
func judged(verdicts ...[4]string) *judgement.Report {
	report := &judgement.Report{}
	for _, v := range verdicts {
		report.Add(v[0], v[1], judgement.Verdict{Classification: v[2], Reason: v[3]})
	}
	return report
}
