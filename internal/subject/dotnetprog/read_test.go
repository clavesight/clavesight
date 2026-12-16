package dotnetprog

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// program builds the smallest Windows program the reader looks at: headers
// with no sections, followed by the text the version is found in.
func program(t *testing.T, managed, library bool, text string) string {
	t.Helper()
	var file bytes.Buffer
	dos := make([]byte, 0x40)
	copy(dos, "MZ")
	binary.LittleEndian.PutUint32(dos[0x3c:], 0x40) // where the PE header is
	file.Write(dos)
	file.WriteString("PE\x00\x00")

	optional := pe.OptionalHeader64{Magic: 0x20b, NumberOfRvaAndSizes: 16}
	if managed {
		optional.DataDirectory[14] = pe.DataDirectory{VirtualAddress: 0x2000, Size: 72} // the CLR header
	}
	header := pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64,
		SizeOfOptionalHeader: uint16(binary.Size(optional)), Characteristics: pe.IMAGE_FILE_EXECUTABLE_IMAGE}
	if library {
		header.Characteristics |= pe.IMAGE_FILE_DLL
	}
	for _, part := range []any{header, optional} {
		if err := binary.Write(&file, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	file.WriteString(text)

	path := filepath.Join(t.TempDir(), "app.exe")
	if err := os.WriteFile(path, file.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadProgram(t *testing.T) {
	const built = "\x00.NETFramework,Version=v4.6.1\x00"
	path := program(t, true, false, built)
	got, found := Read(path)
	if !found || got.Target != "4.6.1" || got.Config != "" {
		t.Errorf("without a config file: %+v %v", got, found)
	}

	// The config file beside it can ask for a later runtime.
	config := `<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8"/></startup></configuration>`
	if err := os.WriteFile(path+".config", []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	got, found = Read(path)
	if !found || got.Target != "4.8" || got.Config != path+".config" {
		t.Errorf("with a config file: %+v %v", got, found)
	}

	for name, path := range map[string]string{
		"a program not of .NET":  program(t, false, false, built),
		"a library":              program(t, true, true, built),
		"a program of .NET 8":    program(t, true, false, ".NETCoreApp,Version=v8.0"),
		"a file that is missing": filepath.Join(t.TempDir(), "none.exe"),
	} {
		if got, found := Read(path); found {
			t.Errorf("%s: taken as a .NET Framework program: %+v", name, got)
		}
	}
}
