package truststore

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// drawn is a Drawing that keeps what the section writes. Whatever it does not
// use is left to the embedded nil interface.
type drawn struct {
	subject.Drawing
	text *strings.Builder
}

func (d drawn) put(text string)                        { d.text.WriteString(text + "\n") }
func (d drawn) Heading(title string)                   { d.put(title) }
func (d drawn) Explain(string)                         {}
func (d drawn) Gap()                                   {}
func (d drawn) Label(_ int, text string)               { d.put(text) }
func (d drawn) Note(text string)                       { d.put(text) }
func (d drawn) NoteAt(_ int, text string)              { d.put(text) }
func (d drawn) VerdictColumn() string                  { return "VERDICT" }
func (d drawn) RootVerdict(v judgement.Verdict) string { return "<" + v.Classification + ">" }
func (d drawn) HeadedTable(_ int, rows [][]string) {
	for _, row := range rows {
		d.put(strings.Join(row, "|"))
	}
}
func (d drawn) Table(indent int, rows [][]string) { d.HeadedTable(indent, rows) }

// TestDraw checks what the section says of machines with little in it.
func TestDraw(t *testing.T) {
	draw := func(report *hostreport.Report, v *judgement.Report) string {
		d := drawn{text: &strings.Builder{}}
		Subject{}.Draw(report, v, nil, d)
		return d.text.String()
	}
	if got := draw(&hostreport.Report{RefusedCAs: []trustreport.RefusedCAs{{Path: "/r", Count: 2, Note: "n"}}}, nil); !strings.Contains(got, "(none found)") ||
		!strings.Contains(got, "/r:|2 (n)") || strings.Contains(got, "STORE|KIND") {
		t.Errorf("no stores:\n%s", got)
	}

	// Roots that fail only for being quantum-vulnerable are counted; one that
	// no rule covers is listed.
	v := &judgement.Report{}
	roots := []trustreport.Root{}
	for _, name := range []string{"a", "b", "c"} {
		roots = append(roots, trustreport.Root{Subject: "CN=" + name, SHA256Fingerprint: name, Source: trustreport.SourceDistribution})
	}
	v.Add(trustreport.PartTrustedRoot, "a", judgement.Because(judgement.NonCompliant, judgement.RootKeyReason))
	v.Add(trustreport.PartTrustedRoot, "b", judgement.Because(judgement.NonCompliant, judgement.RootKeyReason))
	store := trustreport.Store{Kind: trustreport.StoreSystem, Path: "/s", Roots: roots}
	const count = "2 root certificates from the distribution have quantum-vulnerable keys"
	got := draw(&hostreport.Report{TrustStores: []trustreport.Store{store}}, v)
	if !strings.Contains(got, count) || strings.Contains(got, "Non-compliant root certificates") {
		t.Errorf("counted only:\n%s", got)
	}
	v.Add(trustreport.PartTrustedRoot, "c", judgement.Verdict{Classification: judgement.NotCovered})
	got = draw(&hostreport.Report{TrustStores: []trustreport.Store{store}}, v)
	if !strings.Contains(got, "Non-compliant root certificates") || !strings.Contains(got, "\nCN=c|") || strings.Contains(got, "\nCN=a|") || strings.Count(got, count) != 1 {
		t.Errorf("one not covered:\n%s", got)
	}
	if got := systemStoreName([]trustreport.Store{store, store}); got != "the system store" {
		t.Errorf("two system stores: %q", got)
	}
	if got := upperFirst(""); got != "" {
		t.Errorf("nothing: %q", got)
	}
}
