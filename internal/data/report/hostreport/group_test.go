package hostreport

import (
	"testing"
)

func TestGroupParts(t *testing.T) {
	part := func(path, answer string) PQPart {
		return PQPart{Protocol: "TLS", What: "BoringSSL in msedge.dll", PostQuantum: answer, Why: "x", Path: path}
	}
	groups := GroupParts([]PQPart{part(`C:\a\msedge.dll`, "yes"), part(`C:\b\MSEDGE.DLL`, "yes"),
		part(`C:\c\msedge.dll`, "no"), part(`C:\d\other.dll`, "yes")})
	if len(groups) != 3 || groups[0].Copies() != " (and 1 more copy)" || groups[1].Copies() != "" {
		t.Errorf("%+v", groups)
	}
}

// TestCopiesText checks the words for what else a part stands for.
func TestCopiesText(t *testing.T) {
	for _, test := range []struct {
		copies, names int
		want          string
	}{
		{0, 0, ""},
		{1, 0, " (and 1 more copy)"},
		{0, 148, " (and 148 more names)"},
		{2, 1, " (and 2 more copies and 1 more name)"},
	} {
		group := PartGroup{PQPart: PQPart{OtherNames: test.names}, Others: make([]string, test.copies)}
		if got := group.Copies(); got != test.want {
			t.Errorf("%d copies and %d names = %q, want %q", test.copies, test.names, got, test.want)
		}
	}
}
