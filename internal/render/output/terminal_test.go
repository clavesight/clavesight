package output

import (
	"bytes"
	"fmt"
	"testing"
)

// A message quoting a scanned machine cannot send control codes to the
// terminal, whether they are written as characters or as single bytes.
func TestTerminalRemovesControlCodes(t *testing.T) {
	var b bytes.Buffer
	sent := "error: \x1b]0;title\x07 \x1b[2J \r \u009b1m \x9b1m end\nnext"
	n, err := fmt.Fprint(Terminal(&b), sent)
	if err != nil || n != len(sent) {
		t.Fatalf("wrote %d of %d bytes: %v", n, len(sent), err)
	}
	if want := "error:  ]0;title   [2J    1m \ufffd1m end\nnext"; b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
}
