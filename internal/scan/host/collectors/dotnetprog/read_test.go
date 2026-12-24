package dotnetprog

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/subject/dotnetprog"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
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

	// The config file beside it can ask for a later version to be installed,
	// which does not change what the program does.
	config := `<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8"/></startup>
		<runtime><AppContextSwitchOverrides value="Switch.System.Net.DontEnableSystemDefaultTlsVersions=false;Switch.System.Net.DontEnableSchUseStrongCrypto=true"/></runtime></configuration>`
	if err := os.WriteFile(path+".config", []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	got, found = Read(path)
	if !found || got.Target != "4.6.1" || got.Config != path+".config" || got.SystemDefault != "1" || got.StrongCrypto != "0" {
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

// told collects verdicts and components.
type told struct {
	subject.Classifier
	subject.HostFindings
	subject.CBOM
	lines []string
}

func (s *told) Classify(protocol, name string, primitives []string) judgement.Verdict {
	return judgement.Verdict{Classification: name + " " + primitives[0]}
}
func (s *told) Judge(part, item string, v judgement.Verdict) {
	s.lines = append(s.lines, part+"|"+item+"|"+v.Classification)
}
func (s *told) NoteItem(item string, v judgement.Verdict) { s.lines = append(s.lines, item) }
func (s *told) AddApplication(a subject.ApplicationComponent) string {
	s.lines = append(s.lines, a.Ref+"|"+a.Name+"|"+a.Properties[1].Value)
	return a.Ref
}

// An old program is listed, unless Windows itself brought it; one that can use
// TLS 1.3 is not. Either is taken from the other finders.
func TestRecognise(t *testing.T) {
	old, current := program(t, true, false, "\x00.NETFramework,Version=v4.5\x00"), program(t, true, false, "\x00.NETFramework,Version=v4.8\x00")
	t.Setenv("SystemRoot", "")
	report := &hostreport.Report{DotNet: &dotnetreport.Framework{Version: "4.8", Settings: []dotnetreport.Setting{{Runtime: "v4.0.30319"}}}}
	if (dotnetprog.Finder{}).Present(report) {
		t.Error("an empty report has programs")
	}
	if !(Collector{}).Recognise(report, `C:\app\old.exe`, old, nil) || !(Collector{}).Recognise(report, `C:\app\new.exe`, current, nil) || (Collector{}).Recognise(report, "x", "read_test.go", nil) {
		t.Error("which files are taken")
	}
	t.Setenv("SystemRoot", strings.ToUpper(filepath.Dir(old)))
	if !(Collector{}).Recognise(report, `C:\Windows\old.exe`, old, nil) {
		t.Error("Windows' own program was not taken")
	}
	if len(report.DotNetPrograms) != 1 || !(dotnetprog.Finder{}).Present(report) || !slices.Equal(Collector{}.Files(report), []string{`C:\app\old.exe`}) {
		t.Fatalf("%+v", report.DotNetPrograms)
	}
	s := &told{}
	dotnetprog.Finder{}.Judge(report, s, s)
	dotnetprog.Finder{}.AddToCBOM(report, s)
	want := []string{dotnetreport.PartDotNetProgram + `|C:\app\old.exe|.NET ` + dotnetprog.PrimitiveBelowTLS13, dotnetreport.ProgramItem(report.DotNetPrograms[0]), `dotnet:C:\app\old.exe|old.exe|.NET Framework 4.5`}
	if !slices.Equal(s.lines, want) {
		t.Errorf("got %q\nwant %q", s.lines, want)
	}
}

// The runtime's name in a program's metadata, whole or damaged.
func TestMetadataVersion(t *testing.T) {
	header := func(length uint32, text string) string {
		return "BSJB\x01\x00\x01\x00\x00\x00\x00\x00" + string(binary.LittleEndian.AppendUint32(nil, length)) + text
	}
	for contents, want := range map[string]string{
		header(12, "v4.0.30319\x00\x00"): "v4.0.30319", header(4, "v4.0"): "v4.0", "BSJB": "", "": "", header(0, "v4"): "",
		header(65, strings.Repeat("v", 65)): "", header(64, strings.Repeat("v", 64)): strings.Repeat("v", 64), header(9, "short"): "",
	} {
		if got := metadataVersion([]byte(contents)); got != want {
			t.Errorf("%q: %q, want %q", contents, got, want)
		}
	}
	if target, _ := framework([]byte(".NETStandard,Version=v2.0" + header(12, "v4.0.30319\x00\x00"))); target != "" {
		t.Errorf("a library for either: %q", target)
	}
	if target, _ := framework([]byte("x.NETFramework,Version=v4.7.2")); target != "4.7.2" {
		t.Errorf("at the end of the file: %q", target)
	}
	if target, _ := framework([]byte(header(12, "v4.0.30319\x00\x00"))); target != "4.0" {
		t.Errorf("no attribute: %q", target)
	}
}
