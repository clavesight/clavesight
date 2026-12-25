package libfiles

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// Libraries that share OpenSSL's file name are told apart by their own text.
// The texts are those of the real files: Alpine's AWS-LC 5.14.0 and LibreSSL
// 4.4.1, Debian's and Red Hat's OpenSSL. (BoringSSL's is from its source.)
func TestLibcryptoOfOthers(t *testing.T) {
	const kernel = "\x00/proc/sys/crypto/fips_enabled\x00"
	for _, test := range []struct{ text, name, version, description, inFile string }{
		{"\x00AWS-LC 5.14.0\x00MLKEM768 \x00", "AWS-LC", "5.14.0", "", "ML-KEM"},
		{"\x00AWS-LC 1.20.0\x00X25519Kyber768Draft00\x00", "AWS-LC", "1.20.0", "", ""},
		{"\x00BoringSSL\x00X25519MLKEM768\x00", "BoringSSL", "", "", "ML-KEM"},
		{"\x00LibreSSL 4.4.1\x00OpenSSL 2.0.0\x00", "LibreSSL", "4.4.1", "", ""},
		{"\x00OpenSSL 3.5.10 1 Dec 2026\x00", "OpenSSL", "3.5.10", "", ""},
		{"\x00OpenSSL 1.1.1k  FIPS 25 Mar 2021\x00", "OpenSSL", "1.1.1k", "FIPS build", ""},
		{"\x00OpenSSL 1.0.2zk  3 Sep 2024\x00", "OpenSSL", "1.0.2zk", "", ""},
		{"\x00made from BoringSSL and AWS-LC\x00OpenSSL 3.6.5 29 Sep 2026\x00", "OpenSSL", "3.6.5", "", ""},
		{"no version at all", "OpenSSL", "", "", ""},
	} {
		path := filepath.Join(t.TempDir(), "libcrypto.so.3")
		fakeLibrary(t, path, test.text+kernel)
		f, found, err := Identify(path)
		if err != nil || !found || f.Name != test.name || f.Version != test.version || f.Description != test.description ||
			strings.Join(f.FoundInFile, ",") != test.inFile || f.Path != path || f.FollowsFIPSMode {
			t.Errorf("%q: %v %v %+v", test.text, found, err, f)
		}
	}
	// Only an OpenSSL with providers can follow the kernel's FIPS switch.
	path := filepath.Join(t.TempDir(), "libcrypto.so.3")
	for text, want := range map[string]bool{`MODULESDIR: "/m"` + kernel: true, `MODULESDIR: "/m"`: false} {
		fakeLibrary(t, path, "OpenSSL 3.5.5 27 Jan 2026 "+text)
		if f, _, _ := Identify(path); f.FollowsFIPSMode != want || f.ModulesDir != "/m" {
			t.Errorf("%q: %+v", text, f)
		}
	}
}

// The names libraries go by on each system, and in the folders Python packages
// make for the copies they ship.
func TestLibraryFileNames(t *testing.T) {
	for file, want := range map[string]string{
		"libcrypto.so.3": "OpenSSL", "libcrypto-fb8d5b21.so.3": "OpenSSL", "libcrypto-3-x64.dll": "OpenSSL", "libeay32.dll": "OpenSSL", "libcrypto.3.dylib": "OpenSSL",
		"libgnutls.so.30": "GnuTLS", "libgnutls-1a2b.so.30.40.3": "GnuTLS", "libgnutls-30.dll": "GnuTLS", "libgnutls.30.dylib": "GnuTLS",
		"libnss3.so": "NSS", "libnss3.so.134": "NSS", "nss3.dll": "NSS", "libnss3.dylib": "NSS",
		"libgcrypt.so.20": "Libgcrypt", "libgcrypt-1a2b.so.20": "Libgcrypt", "libgcrypt-20.dll": "Libgcrypt", "libgcrypt.20.dylib": "Libgcrypt",
		"libnettle.so.9.0": "Nettle", "libnettle-8.dll": "Nettle", "libnettle.8.dylib": "Nettle",
		"libssh.so.4": "libssh", "libssh-1a2b.so.4.9.0": "libssh", "libssh.dll": "libssh", "libssh.4.dylib": "libssh",
		"libwolfssl.so.42": "wolfSSL", "libtfpsacrypto.so.1.1.2": "Mbed TLS", "libbotan-3.so.12": "Botan", "liboqs.so.9": "liboqs",
		"libssl.so.3": "", "libssh2.so.1": "", "libgcrypt.so.20.hmac.txt": "Libgcrypt", // matched, and then left out as no program file
		"libnssutil3.so": "", "libcrypto.a": "", "libcryptopp.so.8": "", "libcrypto.pc": "",
		"libgnutls-dane.so.0.4.1": "", "libgnutls-openssl.so.27.0.2": "", "libgnutls-dane-0.dll": "",
	} {
		if got := MatchesName(file); got != (want != "") {
			t.Errorf("%s: matched %v", file, got)
		}
		path := filepath.Join(t.TempDir(), file)
		fakeLibrary(t, path, "text")
		if f, found, err := Identify(path); err != nil || found != (want != "") || f.Name != want {
			t.Errorf("%s: %v %v %+v, want %s", file, found, err, f, want)
		}
	}
}

// Files that are not libraries, or cannot be read, stop nothing.
func TestNotLibraries(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "libcrypto.so.3")
	for _, contents := range []string{"", "\x7fE", "/* GNU ld script */ INPUT(x)", "\x7fELG OpenSSL 3.5.0"} {
		os.WriteFile(path, []byte(contents), 0o644)
		if f, found, err := Identify(path); found || err != nil {
			t.Errorf("%q: %+v %v", contents, f, err)
		}
	}
	os.Remove(path)
	if _, found, err := Identify(path); found || err == nil {
		t.Error("a file that is gone is an error")
	}
	os.Mkdir(path, 0o755)
	if _, found, err := Identify(path); found || err != nil {
		t.Errorf("a folder: %v %v", found, err)
	}
	for start, want := range map[string]bool{"\x7fELF": true, "MZ\x90\x00": true, "\xcf\xfa\xed\xfe": true, "\xce\xfa\xed\xfe": true, "\xca\xfe\xba\xbe": true, "#!/b": false} {
		file := filepath.Join(folder, "f")
		os.WriteFile(file, []byte(start+"rest"), 0o644)
		if data, err := readBinary(file); err != nil || (string(data) == start+"rest") != want {
			t.Errorf("%q: %q %v", start, data, err)
		}
	}
}

func TestProviders(t *testing.T) {
	folder := t.TempDir()
	version := "\x003.5.5\x00"
	for file, text := range map[string]string{
		"fips.dll": version + "\x00Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider\x00", "legacy.dylib": version, "default.so": version + version,
		"oqsprovider.so": version, "pkcs11.so": version, "readme.txt": version, "seen.so": version,
	} {
		fakeLibrary(t, filepath.Join(folder, file), text)
	}
	os.WriteFile(filepath.Join(folder, "script.so"), []byte("not a module"), 0o644)
	folder, _ = filepath.EvalSymlinks(folder)
	seen := map[string]bool{filepath.Join(folder, "seen.so"): true}
	found, problems := IdentifyProviders(folder, seen)
	got := []string{}
	for _, f := range found {
		got = append(got, f.Name+"|"+f.Version+"|"+f.Description+"|"+filepath.Base(f.Path))
	}
	want := []string{
		"OpenSSL default provider|3.5.5||default.so", "OpenSSL FIPS provider|3.5.5|Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider|fips.dll",
		"OpenSSL legacy provider|3.5.5||legacy.dylib", catalogue.OQSProvider + "|||oqsprovider.so", "OpenSSL provider (pkcs11.so)|||pkcs11.so",
	}
	if !slices.Equal(got, want) || len(problems) != 0 {
		t.Errorf("got\n%s\n%v", strings.Join(got, "\n"), problems)
	}
	if again, _ := IdentifyProviders(folder, seen); len(again) != 0 {
		t.Errorf("listed twice: %+v", again)
	}
	if none, problems := IdentifyProviders(filepath.Join(folder, "gone"), seen); len(none) != 0 || len(problems) != 0 {
		t.Error("no such folder is not a problem")
	}
}

func TestFindProblemsAndOrder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows build searches Windows' folders")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fakeLibrary(t, filepath.Join(root, "usr/lib/libcrypto.so.3"), "OpenSSL 3.5.0 8 Apr 2025")
	fakeLibrary(t, filepath.Join(root, "usr/lib/libcrypto.so.1.1"), "OpenSSL 1.1.1w  11 Sep 2023")
	fakeLibrary(t, filepath.Join(root, "usr/lib/x86_64-linux-gnu/libgnutls.so.30"), "GnuTLS 3.8.9")
	os.Symlink("gone", filepath.Join(root, "usr/lib/libssh.so.4"))
	os.Symlink("usr/lib", filepath.Join(root, "lib")) // merged /usr: the same files again
	secret := filepath.Join(root, "usr/lib/libgcrypt.so.20")
	fakeLibrary(t, secret, "Libgcrypt 1.10.3")
	os.Chmod(secret, 0)
	found, problems := Find(root)
	names := []string{}
	for _, f := range found {
		if f.Name != "Libgcrypt" { // root can read it all the same
			names = append(names, f.Name+" "+f.Version)
		}
	}
	if !slices.Equal(names, []string{"GnuTLS 3.8.9", "OpenSSL 1.1.1w", "OpenSSL 3.5.0"}) {
		t.Errorf("found %v", names)
	}
	if os.Getuid() != 0 && (len(problems) != 1 || !strings.Contains(problems[0], "libgcrypt.so.20")) {
		t.Errorf("problems: %v", problems)
	}
}

func TestLdSoConf(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux's settings")
	}
	root := t.TempDir()
	write := func(path, text string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755)
		os.WriteFile(filepath.Join(root, path), []byte(text), 0o644)
	}
	write("etc/ld.so.conf", "/first # why\n\n  /second  \n# /commented\ninclude\tconf.d/*.conf /etc/other.conf\nhwcap 1 nosegneg\n/last\n/includes\n")
	write("etc/conf.d/a.conf", "/a\ninclude /etc/ld.so.conf.none\n")
	write("etc/conf.d/b.conf", "/b\r\n")
	write("etc/other.conf", "/other\n")
	if got := readLdSoConf(root, "/etc/ld.so.conf", 0); !slices.Equal(got, []string{"/first", "/second", "/a", "/b", "/other", "/last", "/includes"}) {
		t.Errorf("got %v", got)
	}
	write("etc/loop.conf", "/loop\ninclude loop.conf\n")
	if got := readLdSoConf(root, "/etc/loop.conf", 0); len(got) != 6 {
		t.Errorf("a file that includes itself: %v", got)
	}
}

// The lowest version counts, also where only OpenSSL's letters differ.
func TestOldest(t *testing.T) {
	for want, others := range map[string][]string{
		"1.0.2k": {"1.0.2u", "1.0.2za", "1.1.0"}, "1.0.2z": {"1.0.2za", "1.0.2zk"}, "0.9.8": {"0.9.8a", "1.0.0"},
		"0.23.9": {"0.23.10", "0.24.0", "1.0.0"}, "3.5.0": {"3.5.0"},
	} {
		versions := map[string]bool{want: true}
		for _, other := range others {
			versions[other] = true
		}
		for range 20 { // a map has no order
			if got := oldest(versions); got != want {
				t.Fatalf("of %v: %s", versions, got)
			}
		}
	}
}

func TestMoreBuiltIn(t *testing.T) {
	const tls, dir = "\x00ECDHE-RSA-AES128-GCM-SHA256\x00", "\x00OPENSSLDIR: \"/etc/ssl\"\x00"
	for _, test := range []struct{ file, text, want string }{
		{"libressl", "LibreSSL 4.4.1\x00" + dir + tls, "LibreSSL 4.4.1 built into this program "},
		{"ftp", "LibreSSL 4.4.1\x00" + dir, "LibreSSL 4.4.1 built into this program, without TLS "},
		{"mention", "LibreSSL 4.4.1\x00" + tls, ""},
		{"mention2", "LibreSSL 4.4.1 or later\x00" + dir + tls, ""},
		{"haproxy", "AWS-LC 5.14.0\x00X25519MLKEM768" + tls, "AWS-LC 5.14.0 built into this program ML-KEM"},
		{"haproxy-old", "AWS-LC 1.20.0\x00" + tls, "AWS-LC 1.20.0 built into this program "},
		{"hashing", "AWS-LC 5.14.0\x00", ""},
		{"rust", "AWS-LC 5.14.0\x00/r/rustls-0.23.42/src/a.rs\x00/r/aws-lc-rs-1.17.1/src" + tls, "rustls 0.23.42 built into a Rust program, with aws-lc-rs 1.17.1 "},
		{"libmbedtls.so.4.1.2", "TLS1-3-AES-128-GCM-SHA256", ""},
		{"agent", "TLS1-3-AES-128-GCM-SHA256", "Mbed TLS  built into this program "},
		{"WinSCP.exe", "OpenSSL 3.5.5 27 Jan 2026\x00" + tls, "OpenSSL 3.5.5 built into this program "},
		{"script", "", ""},
	} {
		path := filepath.Join(t.TempDir(), test.file)
		fakeLibrary(t, path, "\x00"+test.text)
		if test.file == "script" {
			os.WriteFile(path, []byte("#!/bin/sh OPENSSLDIR"), 0o755)
		}
		found, err := IdentifyBuiltIn(path, true)
		got := []string{}
		for _, f := range found {
			got = append(got, f.Name+" "+f.Version+" "+f.Description+" "+strings.Join(f.FoundInFile, ","))
		}
		if err != nil || strings.Join(got, ";") != test.want {
			t.Errorf("%s: %q %v, want %q", test.file, got, err, test.want)
		}
		// A library already listed by its name is not listed again; rustls is
		// never what a library file is listed as.
		if again, _ := IdentifyBuiltIn(path, false); len(again) != 0 && test.file != "rust" {
			t.Errorf("%s, already listed: %+v", test.file, again)
		}
	}
}

func TestMayHaveBuiltIn(t *testing.T) {
	for _, test := range []struct {
		path       string
		size       int64
		executable bool
		want       bool
	}{
		{"/usr/bin/x", smallestProgram, true, true}, {"/usr/bin/x", smallestProgram - 1, true, false}, {"/usr/share/x", smallestProgram, false, false},
		{"/x/a.so", 1 << 20, false, true}, {"/x/a.so.3.1", 1 << 20, false, true}, {"C:/x/A.EXE", 1 << 20, false, true}, {"/x/a.node", 1 << 20, false, true},
		{"/x/a.pyd", 1 << 20, false, true}, {"/x/a.dylib", 1 << 20, false, true}, {"/x/a.dll", 1 << 20, false, true}, {"/x/a.txt", 1 << 20, false, false},
	} {
		if got := MayHaveBuiltIn(test.path, test.size, test.executable); got != test.want {
			t.Errorf("%+v: %v", test, got)
		}
	}
}

func TestWindowsFileVersion(t *testing.T) {
	block := "\xbd\x04\xef\xfe\x00\x00\x01\x00\x03\x00\x06\x00\x64\x00\x07\x00" // 6.3.7.100
	for contents, want := range map[string]string{
		"MZ" + block: "6.3.7", "MZ" + block + "text" + strings.Replace(block, "\x07", "\x08", 1): "6.3.8", "MZ": "", "MZ" + block[:15]: "",
	} {
		if got := windowsFileVersion([]byte(contents)); got != want {
			t.Errorf("%q: %q, want %q", contents, got, want)
		}
	}
	path := filepath.Join(t.TempDir(), "WinSCP.exe")
	os.WriteFile(path, []byte("MZ curve25519-sha256@libssh.org\x00Release 0.83\x00"+block), 0o644)
	if f, found, err := IdentifySSHClient(path); err != nil || !found || f.Version != "6.3.7" {
		t.Errorf("WinSCP: %v %v %+v", found, err, f)
	}
}

// A big program is read in blocks. Each text is found wherever it lies: early
// in the file with more blocks after it, or cut in two where blocks join.
func TestTextsAcrossBlocks(t *testing.T) {
	texts := []string{
		"/r/rustls-0.23.42/src", "/r/ring-0.17.14/src", "../third_party/boringssl/x.cc", "ECDHE-RSA-AES128-GCM-SHA256", "X25519MLKEM768",
		"TLS13-AES128-GCM-SHA256", "SecP256r1MLKEM768", "TLS1-3-AES-128-GCM-SHA256", "ML-KEM", "OPENSSLDIR: \"/etc/ssl\"", "OpenSSL 3.5.9 29 Sep 2026",
	}
	const want = "BoringSSL  ML-KEM;Mbed TLS  ML-KEM;OpenSSL 3.5.9 ;rustls 0.23.42 ;wolfSSL  ML-KEM"
	summary := func(contents []byte) string {
		path := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(path, contents, 0o755); err != nil {
			t.Fatal(err)
		}
		found, err := IdentifyBuiltIn(path, true)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, f := range found {
			algorithms := f.FoundInFile
			if f.Name == catalogue.Rustls || f.Name == "OpenSSL" {
				algorithms = nil // rustls is judged by what it was built with
			}
			got = append(got, f.Name+" "+f.Version+" "+strings.Join(algorithms, ","))
		}
		slices.Sort(got)
		return strings.Join(got, ";")
	}
	program := func(size int) []byte {
		contents := make([]byte, size)
		copy(contents, "\x7fELF")
		return contents
	}
	early := program(2*blockSize + 100)
	copy(early[100:], strings.Join(texts, "\x00"))
	if got := summary(early); got != want {
		t.Errorf("in the first block: %s", got)
	}
	// Each text in turn lies across the first join; the others come early.
	join := 4 + overlap + blockSize
	for i, text := range texts {
		contents := program(2*blockSize + 100)
		others := slices.Delete(slices.Clone(texts), i, i+1)
		copy(contents[100:], strings.Join(others, "\x00"))
		copy(contents[join-len(text)/2:], text)
		if got := summary(contents); got != want {
			t.Errorf("%s across a join: %s", text, got)
		}
	}
	// A file that ends exactly where a block does.
	exact := program(join)
	copy(exact[join-len(texts[9])-1-len(texts[10]):], texts[9]+"\x00"+texts[10])
	if got := summary(exact); got != "OpenSSL 3.5.9 " {
		t.Errorf("at the very end: %s", got)
	}
}

// What a Rust program's TLS was built with, in words.
func TestRustDescription(t *testing.T) {
	for crates, want := range map[string]string{
		"/ring-0.17.14/ ":                    ", with ring 0.17.14",
		"/aws-lc-rs-1.17.1/ ":                ", with aws-lc-rs 1.17.1",
		"/aws-lc-rs-1.17.1/ /ring-0.17.14/ ": ", with both ring and aws-lc-rs",
		"/ring-0.17.14/ /ring-0.16.20/ ":     ", with ring 0.16.20",
		"":                                   ", with a provider that was not recognised",
		"/string-0.3.0/ ring-0.17.14/ -ring-0.1.2/": ", with a provider that was not recognised",
	} {
		path := filepath.Join(t.TempDir(), "program")
		fakeLibrary(t, path, "/rustls-0.23.42/ "+crates)
		if found, err := IdentifyBuiltIn(path, true); err != nil || len(found) != 1 || found[0].Description != softwarereport.InsideRust+want {
			t.Errorf("%q: %v %+v", crates, err, found)
		}
	}
}

// Chromium's own library, as distinct from a program with Electron or with a
// copy of BoringSSL.
func TestChromiumItself(t *testing.T) {
	const boring = "third_party/boringssl/x.cc\x00"
	folder := t.TempDir()
	path := filepath.Join(folder, "chrome")
	os.Mkdir(filepath.Join(folder, "locales"), 0o755) // a folder without resources
	os.WriteFile(filepath.Join(folder, "chrome_100_percent.pak"), nil, 0o644)
	for text, want := range map[string]string{
		boring + "ECDHE-RSA-AES128-GCM-SHA256":                   softwarereport.InsideChromium,
		`third_party\boringssl\x.cc ECDHE-RSA-AES128-GCM-SHA256`: softwarereport.InsideChromium,
		boring + "ECDHE-RSA-AES128-GCM-SHA256 Electron/43.8.13":  softwarereport.InsideElectron + " 43.8.13",
		boring:                        "", // only its hashing code
		"ECDHE-RSA-AES128-GCM-SHA256": "",
	} {
		fakeLibrary(t, path, text)
		found, err := IdentifyBuiltIn(path, true)
		got := ""
		if len(found) == 1 {
			got = found[0].Description
		}
		if err != nil || got != want {
			t.Errorf("%q: %q %v", text, got, err)
		}
	}
}

// A name alone does not make a file one that has OpenSSL inside.
func TestMayEmbedNames(t *testing.T) {
	for path, want := range map[string]bool{
		"/s/cryptography/hazmat/bindings/_openssl.abi3.so": true, `/s/cryptography/hazmat/bindings/_rust.pyd`: true,
		"/s/cryptography/hazmat/bindings/_rust.pyi": false, "/s/cryptography/hazmat/bindings/_padding.so": false, "/s/cryptography/hazmat/bindings/_openssl.txt": false,
	} {
		if _, got := MayEmbed(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
	folder := t.TempDir()
	for text, fine := range map[string]bool{"OPENSSLDIR: \"/x\"": true, "": true} {
		path := filepath.Join(folder, "node")
		os.WriteFile(path, []byte("\x7fELF"+text), 0o755)
		if f, found, err := IdentifyEmbedded(path, softwarereport.InsideNode); found || (err == nil) != fine {
			t.Errorf("%q: %+v %v", text, f, err)
		}
	}
	os.WriteFile(filepath.Join(folder, "node"), []byte("a script"), 0o755)
	if _, found, err := IdentifyEmbedded(filepath.Join(folder, "node"), softwarereport.InsideNode); found || err != nil {
		t.Error("a script called node")
	}
	if _, found, err := IdentifyEmbedded(filepath.Join(folder, "gone"), softwarereport.InsideNode); found || err == nil {
		t.Error("a file that is gone")
	}
	if _, found, err := IdentifySSHClient(filepath.Join(folder, "gone.exe")); found || err == nil {
		t.Error("a client that is gone")
	}
	if _, err := IdentifyBuiltIn(filepath.Join(folder, "gone"), true); err == nil {
		t.Error("a program that is gone")
	}
}

// A library replaced on disk is read through its running copy, whose name
// says nothing.
func TestIdentifyRunningCopy(t *testing.T) {
	copyOf := filepath.Join(t.TempDir(), "7f00-7f10")
	fakeLibrary(t, copyOf, "\x00AWS-LC 5.14.0\x00")
	if f, found, err := IdentifyRunning("/usr/lib/libcrypto.so", copyOf); err != nil || !found || f.Name != "AWS-LC" || f.Path != "/usr/lib/libcrypto.so" {
		t.Errorf("%+v %v %v", f, found, err)
	}
	if _, found, err := IdentifyRunning("/usr/lib/libother.so", copyOf); found || err != nil {
		t.Errorf("another library's name: %v %v", found, err)
	}
	if _, found, err := IdentifyRunning("/usr/lib/libcrypto.so", copyOf+"-gone"); found || err == nil {
		t.Error("a program that has ended")
	}
}
