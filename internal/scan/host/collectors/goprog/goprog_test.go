package goprog

import (
	"os"
	"strings"
	"testing"
)

func TestReadThisProgram(t *testing.T) {
	// The test program is itself a Go program.
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	program, isGo := Read(self)
	if !isGo || !strings.HasPrefix(program.GoVersion, "go1.") {
		t.Errorf("test program: %+v %v", program, isGo)
	}
	// A text file is not a Go program.
	if _, isGo := Read("goprog.go"); isGo {
		t.Error("source file taken as a Go program")
	}
}

func TestContainsText(t *testing.T) {
	// Text is found wherever it is, also across the end of the first block
	// (a megabyte and the text's length) or the second.
	const text = "crypto/tls.(*Conn)"
	path := t.TempDir() + "/file"
	const block = 1<<20 + len(text)
	for _, at := range []int{0, block - len(text), block - 5, block, block + 1<<20 - 5, 3<<20 - len(text)} {
		data := make([]byte, 3<<20)
		copy(data[at:], text)
		os.WriteFile(path, data, 0o644)
		if !containsText(path, []byte(text)) {
			t.Errorf("text at %d not found", at)
		}
	}
	if containsText(path, []byte("not there")) {
		t.Error("missing text found")
	}
}
