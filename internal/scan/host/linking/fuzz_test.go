package linking

import (
	"os"
	"path/filepath"
	"testing"
)

// Any program file on the disk is read for the libraries it needs.
func FuzzProgramFile(f *testing.F) {
	f.Add([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00\x01\x00\x00\x00"))
	f.Add([]byte("MZ\x90\x00"))
	if program, err := os.Executable(); err == nil { // a real program's headers, cut short
		if data, err := os.ReadFile(program); err == nil && len(data) > 4096 {
			f.Add(data[:4096])
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(file, data, 0o755); err != nil {
			t.Fatal(err)
		}
		readELF(file)
		readPE(file)
		importedSymbols(file)
	})
}
