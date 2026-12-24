package libfiles

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

func TestIdentifyBuiltIn(t *testing.T) {
	// A program file with the given texts, one of them across a block join.
	write := func(folder string, texts ...string) string {
		data := []byte("\x7fELF" + strings.Repeat(" ", blockSize-14))
		data = append(data, strings.Join(texts, "\x00")...)
		path := filepath.Join(folder, "program")
		if err := os.WriteFile(path, data, 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, test := range []struct {
		texts []string
		with  string // what it was built with
	}{
		{[]string{"/r/rustls-0.23.42/src/a.rs", "/r/aws-lc-rs-1.17.1/src/b.rs"}, "aws-lc-rs 1.17.1"},
		{[]string{`\r\rustls-0.23.42\src\a.rs`, `\r\ring-0.17.14\src\b.rs`, "X25519MLKEM768"}, "ring 0.17.14"},
		{[]string{"/r/rustls-0.21.0/src/a.rs", "/r/aws-lc-rs-1.0.0/src/b.rs"}, "aws-lc-rs 1.0.0"},
		{[]string{"/r/rustls-0.23.42/src/a.rs", "/r/aws-lc-rs-1.17.1/s", "/r/ring-0.17.14/s"}, "aws-lc-rs 1.17.1,ring 0.17.14"},
		{[]string{"/r/rustls-0.23.42/src/a.rs", "/r/string-0.3.0/s"}, ""},
	} {
		found, err := IdentifyBuiltIn(write(t.TempDir(), test.texts...), true)
		if err != nil || len(found) != 1 {
			t.Fatalf("%v: %v %+v", test.texts, err, found)
		}
		if got := strings.Join(found[0].BuiltWith, ","); got != test.with {
			t.Errorf("%v: built with %q", test.texts, got)
		}
	}

	// Without Chromium's resource files it is a program's own copy.
	folder := t.TempDir()
	path := write(folder, "../../third_party/boringssl/x.cc", "X25519MLKEM768", "Electron/43.8.13", "ECDHE-RSA-AES128-GCM-SHA256")
	if found, _ := IdentifyBuiltIn(path, true); len(found) != 1 || found[0].Description != softwarereport.InsideProgram {
		t.Errorf("without resources: %+v", found)
	}
	os.WriteFile(filepath.Join(folder, "resources.pak"), nil, 0o644)
	found, _ := IdentifyBuiltIn(path, true)
	if len(found) != 1 || found[0].Description != "built into Electron 43.8.13" || !slices.Contains(found[0].FoundInFile, "ML-KEM") {
		t.Errorf("%+v", found)
	}
}

func TestBuiltInOpenSSL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent")
	data := "\x7fELF OPENSSLDIR: \"/etc/ssl\"\x00OpenSSL 1.0.2k-fips  26 Jan 2017\x00"
	os.WriteFile(path, []byte(data), 0o755)
	found, err := IdentifyBuiltIn(path, true)
	if err != nil || len(found) != 1 || found[0].Version != "1.0.2k" || found[0].Description != softwarereport.InsideNoTLS || !found[0].NoTLS {
		t.Errorf("%v %+v", err, found)
	}
	// A version without the build text is only a mention.
	os.WriteFile(path, []byte("\x7fELF OpenSSL 3.5.0 8 Apr 2025\x00"), 0o755)
	if found, _ := IdentifyBuiltIn(path, true); len(found) != 0 {
		t.Errorf("%+v", found)
	}
}

func TestSSHClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "PLINK.EXE")
	os.WriteFile(path, []byte("MZ curve25519-sha256@libssh.org\x00sntrup761x25519-sha512\x00Release 0.78\x00"), 0o644)
	found, ok, err := IdentifySSHClient(path)
	if !MayBeSSHClient(path) || err != nil || !ok || found.Version != "0.78" || !slices.Equal(found.FoundInFile, []string{"sntrup761"}) {
		t.Errorf("%v %v %+v", ok, err, found)
	}
}

// VS Code on Windows keeps Chromium's resource files in a folder named after
// the version, one level below Code.exe.
func TestChromiumResourcesInSubfolder(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "Code.exe")
	os.WriteFile(path, []byte("MZ"+strings.Repeat(" ", 1<<20)+"X25519MLKEM768\x00Electron/43.8.13\x00ECDHE-RSA-AES128-GCM-SHA256\x00../../third_party/boringssl/x.cc\x00"), 0o644)
	if found, _ := IdentifyBuiltIn(path, true); len(found) != 1 || found[0].Description != softwarereport.InsideProgram {
		t.Errorf("without resources: %+v", found)
	}
	os.MkdirAll(filepath.Join(folder, "b26542a094"), 0o755)
	os.WriteFile(filepath.Join(folder, "b26542a094", "resources.pak"), nil, 0o644)
	found, _ := IdentifyBuiltIn(path, true)
	if len(found) != 1 || !strings.Contains(found[0].Description, "Electron") {
		t.Errorf("with resources in a subfolder: %+v", found)
	}
}

// Windows' own and Git for Windows' ssh.exe are OpenSSH clients with their
// own cryptography; the version comes from the program.
func TestOpenSSHClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh.exe")
	os.WriteFile(path, []byte("MZ curve25519-sha256@libssh.org\x00mlkem768x25519-sha256\x00OpenSSH_2.*,OpenSSH_3.0*\x00OpenSSH_10.6p2\x00"), 0o644)
	found, ok, err := IdentifySSHClient(path)
	if !MayBeSSHClient(path) || err != nil || !ok || found.Name != "OpenSSH" || found.Version != "10.6" || len(found.BuiltWith) != 0 {
		t.Errorf("%v %v %+v", ok, err, found)
	}
	// Microsoft's 9.5 holds the name of a post-quantum key exchange but
	// offers none; the version rule decides.
	windows := filepath.Join(t.TempDir(), "ssh.exe")
	os.WriteFile(windows, []byte("MZ curve25519-sha256@libssh.org\x00sntrup761x25519-sha512@openssh.com\x00OpenSSH_for_Windows_9.5p2\x00"), 0o644)
	found, ok, err = IdentifySSHClient(windows)
	if err != nil || !ok || found.Version != "9.5" || !slices.Equal(found.BuiltWith, []string{"OpenSSH for Windows"}) {
		t.Errorf("Windows 9.5: %v %v %+v", ok, err, found)
	}
	if MayBeSSHClient(filepath.Join(t.TempDir(), "ssh")) {
		t.Error("a Linux ssh binary was taken for a Windows OpenSSH client")
	}
}

// KiTTY, FileZilla's fzsftp and MobaXterm are found by name and by the key
// exchange names inside, as PuTTY is; a packed program (no text to read) is
// not reported.
func TestOtherSSHClients(t *testing.T) {
	text := "MZ curve25519-sha256@libssh.org\x00"
	tests := []struct {
		file, contents, name, version string
		capabilities                  []string
		found                         bool
	}{
		{"klink.exe", text, "KiTTY", "", nil, true},
		{"kitty_portable.exe", text + "mlkem768x25519-sha256\x00", "KiTTY", "", []string{"ML-KEM"}, true},
		{"kitty.exe", "MZ UPX! packed, no text", "", "", nil, false},
		{"fzsftp.exe", text + "Release 0.83\x00", "FileZilla", "0.83", nil, true},
		{"fzsftp", text, "FileZilla", "", nil, true}, // the Linux and macOS name
		{"libfzssh-16.1.0.dll", text + "mlkem768x25519-sha256\x00", "FileZilla's libfzssh", "16.1.0", []string{"ML-KEM"}, true},
		{"MobaXterm_Personal_26.6.exe", text, "MobaXterm", "26.6", nil, true},
		{"MobaXterm.exe", text, "MobaXterm", "", nil, true},
		{"mobaxterm.txt", text, "", "", nil, false}, // not a program
	}
	for _, test := range tests {
		path := filepath.Join(t.TempDir(), test.file)
		os.WriteFile(path, []byte(test.contents), 0o644)
		if !MayBeSSHClient(path) {
			if test.name != "" {
				t.Errorf("%s: not taken for a client", test.file)
			}
			continue // not a client by its name, so it is never read
		}
		found, ok, err := IdentifySSHClient(path)
		if err != nil || ok != test.found || found.Name != test.name || found.Version != test.version ||
			!slices.Equal(found.FoundInFile, test.capabilities) {
			t.Errorf("%s: %v %v %+v", test.file, ok, err, found)
		}
	}
}

// TestStaticWolfSSLAndMbedTLS checks the text a stripped program linked with
// wolfSSL or Mbed TLS holds (seen in real builds).
func TestStaticWolfSSLAndMbedTLS(t *testing.T) {
	marks := builtInMarks{crates: map[string]map[string]bool{}, openSSL: map[string]bool{}}
	marks.look([]byte("x TLS13-AES128-GCM-SHA256 y SecP256r1MLKEM768 z"))
	found := marks.found("/usr/bin/tool", false)
	if len(found) != 1 || found[0].Name != "wolfSSL" || len(found[0].FoundInFile) != 1 {
		t.Fatalf("wolfSSL with ML-KEM: %+v", found)
	}
	// 5.8.0's name for the group counts; the draft's, and 5.7.6's, do not.
	for text, want := range map[string]int{"P256_ML_KEM_768": 1,
		"P256_KYBER_LEVEL3": 0, "P384_ML_KEM_768 P256_ML_KEM_512": 0} {
		marks = builtInMarks{crates: map[string]map[string]bool{}, openSSL: map[string]bool{}}
		marks.look([]byte("x TLS13-AES128-GCM-SHA256 y " + text + " z"))
		if found = marks.found("/usr/bin/tool", false); len(found) != 1 || len(found[0].FoundInFile) != want {
			t.Errorf("wolfSSL with %s: %+v, want %d", text, found, want)
		}
	}
	marks = builtInMarks{crates: map[string]map[string]bool{}, openSSL: map[string]bool{}}
	marks.look([]byte("TLS13-AES128-GCM-SHA256 TLS1-3-AES-128-GCM-SHA256"))
	found = marks.found("/usr/bin/tool", false)
	if len(found) != 2 || len(found[0].FoundInFile) != 0 || len(found[0].LookedFor) != 1 || found[1].Name != "Mbed TLS" || len(found[1].FoundInFile) != 0 {
		t.Fatalf("without ML-KEM: %+v", found)
	}
}

// TestMarks: the texts looked for in a library's file. wolfSSL before 5.8.0 has
// only the draft Kyber groups, which do not count; and every library that
// package catalogue wants asked has its texts, here or in builtin.go.
func TestMarks(t *testing.T) {
	for _, test := range []struct{ name, contents, want string }{
		{"Mbed TLS", "plain mbed tls", ""}, {"Mbed TLS", "x ML-KEM y", "ML-KEM"}, {"Mbed TLS", "MLDSA", "ML-DSA"},
		{"Botan", "x25519/ML-KEM-768", "ML-KEM"}, {"Botan", "nothing", ""},
		{"wolfSSL", "wolfSSL 5.7.2", ""}, {"wolfSSL", "x wc_MlKemKey_Init y", "ML-KEM"}, {"wolfSSL", "wolfSSL 5.7.6 wc_KyberKey_Init", ""},
		{"GnuTLS", "...X25519-MLKEM768\x00", "ML-KEM"}, {"GnuTLS", "ML-DSA-65", ""},
	} {
		found := Found{Name: test.name}
		found.lookFor([]byte(test.contents))
		if strings.Join(found.FoundInFile, ",") != test.want || len(found.LookedFor) == 0 {
			t.Errorf("%s with %q: looked for %v, found %v", test.name, test.contents, found.LookedFor, found.FoundInFile)
		}
	}
	for _, library := range libraries {
		for _, algorithm := range catalogue.InFile(library.Name) {
			if len(marks[library.Name][algorithm]) == 0 {
				t.Errorf("no text shows %s in %s", algorithm, library.Name)
			}
		}
	}
}
