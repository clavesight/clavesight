package keyfiles

import (
	"bytes"
	"testing"
)

// TestHugeStringLength: a string claiming nearly 4 GB is refused before any
// room is made for it. As a signed 32-bit number that length is negative (run
// this with GOARCH=386 to see that it is still refused).
func TestHugeStringLength(t *testing.T) {
	for _, first := range []byte{0x7F, 0x80, 0xFF} {
		file := &fileBytes{file: bytes.NewReader([]byte{first, 0xFF, 0xFF, 0xF0, 'x'})}
		if _, err := sshString(file, 100); err != ErrNotKey {
			t.Errorf("length starting %#x: %v", first, err)
		}
	}
}
