package output

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestAddedAnswerIsShownEverywhere: an answer that no code here names is
// shown in every format of the readiness report.
func TestAddedAnswerIsShownEverywhere(t *testing.T) {
	report := &estate.Report{
		Answers: []subject.MachineAnswer{{Protocol: "Tinc", Label: "Mesh network"}},
		Machines: []estate.Item{{Name: "box", Answer: estate.No,
			Answers: hostreport.NewAnswers(hostreport.AnswerTLS, estate.No, hostreport.AnswerSSH, estate.No, "Tinc", estate.Partly)}},
	}
	for name, test := range map[string]struct {
		write func(*strings.Builder) error
		want  string
	}{
		"text":     {func(w *strings.Builder) error { return WriteReadinessText(list.All(), w, report) }, "Mesh network:                partly"},
		"markdown": {func(w *strings.Builder) error { return WriteReadinessMarkdown(list.All(), w, report) }, "Mesh network"},
		"html":     {func(w *strings.Builder) error { return WriteReadinessHTML(w, report) }, `mesh network: <span class="partly">partly</span>`},
		"csv":      {func(w *strings.Builder) error { return WriteReadinessCSV(w, report) }, ",mesh_network\n"},
	} {
		var out strings.Builder
		if err := test.write(&out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), test.want) {
			t.Errorf("%s lacks %q:\n%s", name, test.want, out.String())
		}
	}
}
