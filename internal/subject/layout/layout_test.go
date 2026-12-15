package layout

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// fakeDrawing is a Drawing that implements only what AlgorithmRows uses: a
// verdict cell shown as "<classification>". The embedded interface is nil,
// so a call to any other method would panic: the test shows layout needs
// nothing else.
type fakeDrawing struct{ subject.Drawing }

func (fakeDrawing) VerdictCell(v judgement.Verdict) string { return "<" + v.Classification + ">" }

func TestAlgorithmRows(t *testing.T) {
	v := &judgement.Report{}
	v.Add("kex", "X25519", judgement.Verdict{Classification: "non-compliant"})

	got := AlgorithmRows(fakeDrawing{}, []string{"X25519", "ML-KEM-768"}, "(key exchange)", v, "kex")
	want := [][]string{{"X25519 (key exchange)", "<non-compliant>"}, {"ML-KEM-768 (key exchange)", "<>"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
	if rows := AlgorithmRows(fakeDrawing{}, nil, "(key exchange)", v, "kex"); len(rows) != 0 {
		t.Errorf("no algorithms gave rows: %v", rows)
	}
}
