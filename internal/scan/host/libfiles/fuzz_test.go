package libfiles

// Fuzz tests: they feed the reading of version texts in library and
// program files with random changes of real ones, to find input that makes
// it crash (a "panic"), hang or use too much memory. The host scan reads
// such files from anywhere on the machine, and anyone who can write a file
// there decides what is in it.
//
// "go test" runs each fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./host/libfiles -run '^$' -fuzz '^FuzzLibraryFile$' -fuzztime 5m

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLibraryFile checks the reading of a library file as each library in
// the table, and of an OpenSSL provider module. The fuzzed bytes follow the
// first bytes of an ELF file (Linux's program format), as only such files
// are read.
func FuzzLibraryFile(f *testing.F) {
	f.Add([]byte(`OpenSSL 3.5.9 29 Sep 2026 OPENSSLDIR: "/etc/pki/tls" MODULESDIR: "/usr/lib64/ossl-modules"`))
	f.Add([]byte("GnuTLS 3.8.10 X25519-MLKEM768"))
	f.Add([]byte("OpenSSL 1.1.1k  FIPS 25 Mar 2021 libssh-0.9.6"))
	f.Add([]byte("\x00Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider\x003.0.7-eb57e3ee\x003.0.7\x00"))
	path := filepath.Join(f.TempDir(), "libfuzz.so")
	f.Fuzz(func(t *testing.T, text []byte) {
		if err := os.WriteFile(path, append([]byte("\x7fELF"), text...), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, library := range libraries {
			readLibraryFrom(path, path, library)
		}
		providerVersion(text)
	})
}

// FuzzWindowsFileVersion checks the reading of the version a Windows
// program file holds (as ssh.exe does).
func FuzzWindowsFileVersion(f *testing.F) {
	version := []byte{}
	for _, r := range "FileVersion\x00\x00\x009.5.0.0\x00" {
		version = append(version, byte(r), 0) // UTF-16, as Windows keeps it
	}
	f.Add(version)
	f.Fuzz(func(t *testing.T, contents []byte) {
		windowsFileVersion(contents)
	})
}
