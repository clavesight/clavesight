package output

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/estate"
)

// filesReport is a readiness report whose names are hostile, as names from
// the machines scanned may be, with a machine that has a certificate.
func filesReport() *estate.Report {
	return &estate.Report{
		Servers: []estate.Item{{Name: "=old.example:443", Answer: estate.No,
			Reasons: []string{"offers <script>alert(1)</script>\x1b[2J"}}},
		Machines: []estate.Item{{Name: "box", Answer: estate.Yes, Answers: hostreport.NewAnswers(hostreport.AnswerCertificate, estate.No),
			CertificateLines: []string{"web.example: RSA 2048"}}},
	}
}

// The CSV and the web page are not drawn with the helpers the other reports
// use, so each needs its own care with hostile text.
func TestReadinessFilesAreSafe(t *testing.T) {
	var csv, html strings.Builder
	for _, err := range []error{WriteReadinessCSV(&csv, filesReport()), WriteReadinessHTML(&html, filesReport())} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(csv.String(), "'=old.example") {
		t.Error("the CSV allows a formula")
	}
	if strings.Contains(html.String(), "<script>alert") {
		t.Error("the page does not escape names")
	}
	for name, written := range map[string]string{"csv": csv.String(), "html": html.String()} {
		if !strings.Contains(written, "web.example") {
			t.Errorf("%s lacks the certificate", name)
		}
	}
}
