package output

import "testing"

// TestShortRowsKeepTheColumns: a row with fewer cells (a key that could not be
// read, and why) does not put the columns below it out of line, and no line
// ends in spaces.
func TestShortRowsKeepTheColumns(t *testing.T) {
	var out document
	namedTable(&out, 2, []string{"FOR", "KEY", "COMPLIANCE"}, [][]string{{"/lost", "not found"}, {"everyone", "Ed25519, SHA256:a", "compliant"}, {"b", "c", ""}})
	want := "  FOR       KEY                COMPLIANCE\n  /lost     not found\n  everyone  Ed25519, SHA256:a  compliant\n  b         c\n"
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
}
