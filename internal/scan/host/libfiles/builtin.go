package libfiles

// This file finds TLS libraries that are compiled into programs and so
// have no library file of their own (the disk search uses it):
//
//   - OpenSSL, in any program or library. Its build text `OPENSSLDIR: "..."`
//     and dated version line belong to the library itself (embedded.go). It
//     counts as TLS only if a TLS cipher suite's name is there too; many
//     programs use only its other half, libcrypto.
//     LibreSSL is found the same way (Alpine's libressl program), and
//     AWS-LC by its version text and a TLS cipher suite's name.
//   - rustls, used by programs written in Rust. A Rust program carries the
//     paths of the source files it was built from, such as
//     ".../rustls-0.23.42/src/...", which give the versions. rustls does
//     its cryptography with a "provider": aws-lc-rs has ML-KEM (offered
//     in TLS from rustls 0.23.22), ring has none. The text
//     "X25519MLKEM768" proves nothing here: rustls knows the name even
//     when its provider cannot do it.
//   - BoringSSL in Chromium and everything built from it (Chrome, Edge,
//     Electron applications, CEF). Files beside Chromium's resource
//     files are taken as these. Elsewhere, any file with BoringSSL's source
//     paths ("third_party/boringssl") is a program or library with its own
//     copy (Python's grpcio, checked). Only files with TLS in them count
//     (helper programs use only BoringSSL's hashing). BoringSSL has no
//     version; it has ML-KEM if the group's name is in the file.
//
//   - wolfSSL and Mbed TLS linked in statically. Neither leaves a version
//     in a stripped program, but each leaves its own cipher suite names:
//     wolfSSL "TLS13-AES128-GCM-SHA256", Mbed TLS "TLS1-3-AES-128-GCM-SHA256".
//     wolfSSL has ML-KEM only if built with it, and then a group name such
//     as "SecP256r1MLKEM768" is in the program (wolfSSLGroupTexts; a build
//     without it has none). Mbed TLS has no ML-KEM or ML-DSA in any release. Checked
//     with wolfSSL 5.9.4 and Mbed TLS 3.6.6 linked into small stripped
//     programs (December 2026).
//
// Checked on Chromium, Chrome, VS Code and two Rust modules on Linux
// (December 2026). A stripped-down Rust build without source paths is not
// found.

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Descriptions of what was found.
const (
	InsideProgram  = "built into this program"
	InsideNoTLS    = "built into this program, without TLS"
	WithoutLibssl  = "without TLS: no libssl.dll beside it"
	InsideRust     = "built into a Rust program"
	InsideChromium = "built into Chromium"
	InsideElectron = "built into Electron"
)

const (
	smallestProgram = 256 << 10 // smaller files are not read (a static wolfSSL tool is under 1 MB)
	blockSize       = 4 << 20
	overlap         = 256 // more than the longest text looked for
)

// builtInMarks is what has been seen in one file.
type builtInMarks struct {
	crates    map[string]map[string]bool // crate name -> versions
	boringSSL bool
	tls       bool // has a TLS cipher suite's name: not only hashing code
	mlkem     bool
	electron  string

	wolfSSLTLS bool // wolfSSL's own cipher suite names
	wolfSSLPQ  bool // its ML-KEM group names
	mbedTLS    bool // Mbed TLS's own cipher suite names
	mbedPQ     bool

	openSSLDir bool            // OpenSSL's build text
	openSSL    map[string]bool // versions in OpenSSL's dated version line
	libreSSL   map[string]bool // versions in LibreSSL's, which has no date
	awsLC      map[string]bool // versions in AWS-LC's
}

// crateText matches a source path of a crate, from the crate's name on.
var crateText = regexp.MustCompile(`^(rustls|rustls-post-quantum|ring|aws-lc-rs)-(\d+\.\d+\.\d+)[/\\]`)

var electronText = regexp.MustCompile(`^Electron/(\d+\.\d+\.\d+)`)

// libreSSLText is LibreSSL's version text, which ends there.
var libreSSLText = regexp.MustCompile(`^LibreSSL (\d+\.\d+\.\d+)\x00`)

// awsLCText is AWS-LC's version text, which ends there.
var awsLCText = regexp.MustCompile(`^AWS-LC (\d+\.\d+\.\d+)\x00`)

// look searches one block of a file.
func (m *builtInMarks) look(block []byte) {
	// Searching for the fixed start of each text first is much faster than
	// matching the patterns against the whole block.
	for _, start := range []string{"rustls-", "ring-0.", "aws-lc-rs-"} {
		each(block, start, func(at int) {
			// Only as a whole folder name (not "string-0.1").
			if at == 0 || (block[at-1] != '/' && block[at-1] != '\\') {
				return
			}
			if found := crateText.FindSubmatch(block[at:min(at+64, len(block))]); found != nil {
				name := string(found[1])
				if m.crates[name] == nil {
					m.crates[name] = map[string]bool{}
				}
				m.crates[name][string(found[2])] = true
			}
		})
	}
	m.boringSSL = m.boringSSL || bytes.Contains(block, []byte("third_party/boringssl")) ||
		bytes.Contains(block, []byte(`third_party\boringssl`))
	m.tls = m.tls || bytes.Contains(block, []byte("ECDHE-RSA-AES128-GCM-SHA256"))
	m.wolfSSLTLS = m.wolfSSLTLS || bytes.Contains(block, []byte("TLS13-AES128-GCM-SHA256"))
	m.wolfSSLPQ = m.wolfSSLPQ || containsAny(block, wolfSSLGroupTexts)
	m.mbedTLS = m.mbedTLS || bytes.Contains(block, []byte("TLS1-3-AES-128-GCM-SHA256"))
	m.mbedPQ = m.mbedPQ || containsAny(block, marks["Mbed TLS"][catalogue.MLKEM])
	m.mlkem = m.mlkem || bytes.Contains(block, []byte(catalogue.HybridGroup))
	m.openSSLDir = m.openSSLDir || openSSLDirText.Match(block)
	each(block, "OpenSSL ", func(at int) {
		window := block[at:min(at+64, len(block))]
		if found := embeddedVersionText.FindSubmatchIndex(window); found != nil && found[0] == 0 {
			m.openSSL[string(window[found[2]:found[3]])] = true
		}
	})
	each(block, "LibreSSL ", func(at int) {
		if found := libreSSLText.FindSubmatch(block[at:min(at+32, len(block))]); found != nil {
			m.libreSSL[string(found[1])] = true
		}
	})
	each(block, "AWS-LC ", func(at int) {
		if found := awsLCText.FindSubmatch(block[at:min(at+32, len(block))]); found != nil {
			m.awsLC[string(found[1])] = true
		}
	})
	each(block, "Electron/", func(at int) {
		if found := electronText.FindSubmatch(block[at:min(at+32, len(block))]); found != nil {
			m.electron = string(found[1])
		}
	})
}

// each calls found for every place text appears in block.
func each(block []byte, text string, found func(at int)) {
	for from := 0; ; {
		i := bytes.Index(block[from:], []byte(text))
		if i < 0 {
			return
		}
		found(from + i)
		from += i + 1
	}
}

// MayHaveBuiltIn says whether a file is worth reading: a large program or
// library.
func MayHaveBuiltIn(path string, size int64, executable bool) bool {
	if size < smallestProgram {
		return false
	}
	name := strings.ToLower(filepath.Base(path))
	switch filepath.Ext(name) {
	case ".exe", ".dll", ".so", ".node", ".pyd", ".dylib":
		return true
	}
	return executable || strings.Contains(name, ".so.")
}

// besideChromium says whether a file's folder holds Chromium's resources.
// Some programs keep them in a folder of their own one level down: VS Code
// on Windows has Code.exe in its main folder and the resource files in a
// folder named after the version (such as "b26542a094").
func besideChromium(path string) bool {
	folder := filepath.Dir(path)
	hasResources := func(where string) bool {
		for _, name := range []string{"resources.pak", "chrome_100_percent.pak"} {
			if _, err := os.Stat(filepath.Join(where, name)); err == nil {
				return true
			}
		}
		return false
	}
	if hasResources(folder) {
		return true
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() && hasResources(filepath.Join(folder, entry.Name())) {
			return true
		}
	}
	return false
}

// IdentifyBuiltIn reads a file that MayHaveBuiltIn picked.
// openSSL is false for a file that is already reported as OpenSSL: the
// library itself, a provider, or Node.js.
func IdentifyBuiltIn(path string, openSSL bool) ([]Found, error) {
	file, err := regularfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	start := make([]byte, 4)
	if _, err := io.ReadFull(file, start); err != nil || !isProgram(start) {
		return nil, nil
	}
	marks := builtInMarks{crates: map[string]map[string]bool{}, openSSL: map[string]bool{}, libreSSL: map[string]bool{}, awsLC: map[string]bool{}}
	// Each block starts with the end of the one before, so a text lying
	// across the join is still seen.
	buffer := make([]byte, overlap+blockSize)
	kept := 0
	for {
		n, err := io.ReadFull(file, buffer[kept:])
		total := kept + n
		marks.look(buffer[:total])
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		kept = copy(buffer, buffer[total-overlap:total])
	}
	// WinSCP builds OpenSSL in without the build text.
	if strings.EqualFold(filepath.Base(path), "winscp.exe") {
		marks.openSSLDir = true
	}
	// Mbed TLS keeps its TLS in a file of its own. It is part of the library,
	// which is listed by its cryptography, and not a program with it inside.
	if name := strings.ToLower(filepath.Base(path)); strings.HasPrefix(name, "libmbedtls.") || name == "mbedtls.dll" {
		marks.mbedTLS = false
	}
	if !openSSL {
		// The file is a library that is already reported by its name.
		marks.openSSLDir, marks.wolfSSLTLS, marks.mbedTLS, marks.awsLC = false, false, false, nil
	}
	return marks.found(path, marks.boringSSL && marks.tls && besideChromium(path)), nil
}

// isProgram recognises Linux, Windows and macOS program files.
func isProgram(start []byte) bool {
	switch string(start) {
	case "\x7fELF", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe":
		return true
	}
	return start[0] == 'M' && start[1] == 'Z'
}

// found turns what was seen into libraries.
func (m *builtInMarks) found(path string, chromium bool) []Found {
	result := []Found{}
	// LibreSSL has OpenSSL's build text too, so its own version goes first.
	name, versions := "OpenSSL", m.openSSL
	if len(m.libreSSL) > 0 {
		name, versions = "LibreSSL", m.libreSSL
	}
	if m.openSSLDir && len(versions) > 0 {
		library := Found{Name: name, Version: oldest(versions), Path: path, Description: InsideProgram}
		if !m.tls {
			library.Description, library.NoTLS = InsideNoTLS, true
		}
		result = append(result, library)
	}
	// AWS-LC has a TLS of its own only if a cipher suite's name is there. In a
	// Rust program it does rustls's cryptography, and rustls is what is listed.
	if len(m.awsLC) > 0 && m.tls && len(m.crates[catalogue.Rustls]) == 0 {
		library := Found{Name: "AWS-LC", Version: oldest(m.awsLC), Path: path, Description: InsideProgram}
		library.saw(catalogue.MLKEM, m.mlkem)
		result = append(result, library)
	}
	if m.wolfSSLTLS {
		library := Found{Name: "wolfSSL", Path: path, Description: InsideProgram}
		library.saw(catalogue.MLKEM, m.wolfSSLPQ)
		result = append(result, library)
	}
	if m.mbedTLS {
		library := Found{Name: "Mbed TLS", Path: path, Description: InsideProgram}
		library.saw(catalogue.MLKEM, m.mbedPQ) // ML-DSA's name is not looked for
		result = append(result, library)
	}
	if versions := m.crates[catalogue.Rustls]; len(versions) > 0 {
		result = append(result, m.rustls(path, oldest(versions)))
	}
	if m.boringSSL && m.tls {
		// Beside Chromium's resource files it is Chromium's; elsewhere it is
		// a program or library that carries its own copy, such as Python's
		// grpcio (source paths "third_party/boringssl-with-bazel/...").
		library := Found{Name: "BoringSSL", Path: path, Description: InsideProgram}
		if chromium {
			library.Description = InsideChromium
		}
		if chromium && m.electron != "" {
			library.Description = InsideElectron + " " + m.electron
		}
		library.saw(catalogue.MLKEM, m.mlkem)
		result = append(result, library)
	}
	return result
}

// rustls describes a copy of rustls: whether it has ML-KEM depends on its
// provider, so what it was built with is recorded.
func (m *builtInMarks) rustls(path, version string) Found {
	library := Found{Name: catalogue.Rustls, Version: version, Path: path, Description: InsideRust}
	for _, crate := range []string{catalogue.AWSLC, catalogue.Ring, catalogue.RustlsPostQuantum} {
		if versions := m.crates[crate]; len(versions) > 0 {
			library.BuiltWith = append(library.BuiltWith, crate+" "+oldest(versions))
		}
	}
	aws, ring := m.crates[catalogue.AWSLC], m.crates[catalogue.Ring]
	switch {
	case aws != nil && ring == nil:
		library.Description += ", with aws-lc-rs " + oldest(aws)
	case ring != nil && aws == nil:
		library.Description += ", with ring " + oldest(ring)
	case ring != nil:
		library.Description += ", with both ring and aws-lc-rs"
	default:
		library.Description += ", with a provider that was not recognised"
	}
	return library
}

// oldest picks the lowest version, the cautious choice when a program
// holds more than one.
func oldest(versions map[string]bool) string {
	all := []string{}
	for version := range versions {
		all = append(all, version)
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := numbers(all[i]), numbers(all[j])
		if a != b {
			return slices.Compare(a[:], b[:]) < 0
		}
		// The same numbers: OpenSSL's letters decide (1.0.2k, 1.0.2u, and
		// 1.0.2za after 1.0.2z).
		if len(all[i]) != len(all[j]) {
			return len(all[i]) < len(all[j])
		}
		return all[i] < all[j]
	})
	return all[0]
}

func numbers(version string) (result [3]int) {
	for i, part := range strings.SplitN(version, ".", 3) {
		result[i], _ = strconv.Atoi(strings.TrimRight(part, "abcdefghijklmnopqrstuvwxyz"))
	}
	return result
}
