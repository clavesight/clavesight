package wincrypto

import (
	"errors"
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// What was read goes into the report, with what could not be read as
// problems.
func TestRecordFindings(t *testing.T) {
	report := &hostreport.Report{}
	record(report, []SystemFile{{Name: "bcrypt.dll", Path: `C:\Windows\System32\bcrypt.dll`, Version: "10.0.1", Role: "CNG"}},
		[]string{"one file could not be read"},
		[]Algorithm{{Name: "RSA", Kind: "signature"}, {Name: "ML-KEM", Kind: "key encapsulation"}},
		errors.New("no access"))
	w := report.WindowsCrypto
	if w == nil || len(w.SystemFiles) != 1 || w.SystemFiles[0].Version != "10.0.1" || len(w.CNGAlgorithms) != 2 {
		t.Fatalf("recorded: %+v", w)
	}
	if !slices.Equal(Capabilities(w.CNGAlgorithms), []string{"ML-KEM"}) {
		t.Errorf("capabilities: %q", Capabilities(w.CNGAlgorithms))
	}
	if len(report.Problems) != 2 || report.Problems[1] != "could not list CNG's algorithms: no access" {
		t.Errorf("problems: %q", report.Problems)
	}
}
