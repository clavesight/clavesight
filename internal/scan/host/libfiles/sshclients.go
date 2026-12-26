package libfiles

// This file finds SSH programs that bring their own cryptography: PuTTY and
// its tools, WinSCP, KiTTY and FileZilla's fzsftp (all built on PuTTY's
// code), MobaXterm, and Dropbear, a small SSH server and client. A program contains
// the names of the key exchanges it can do, so they are looked for rather
// than worked out from the version. Checked with PuTTY 0.76, 0.78, 0.83
// and 0.85 and WinSCP 6.3.7 (December 2026): 0.76 has no post-quantum key
// exchange, 0.78 has sntrup761, 0.83 adds ML-KEM. Dropbear 2020.81, 2022.83 and
// 2026.95 were asked over the network too: each offered what its file names.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// sshClients maps a file name (without ".exe", in small letters) to the
// program.
var sshClients = map[string]string{
	"putty": "PuTTY", "plink": "PuTTY", "pscp": "PuTTY", "psftp": "PuTTY",
	"tortoiseplink": "TortoisePlink", "winscp": "WinSCP",
	// KiTTY, a PuTTY fork, and its tools. Its main program is usually
	// packed (UPX), which hides the text we look for: such a file is not
	// reported, since nothing can be said about what is inside it.
	"kitty": "KiTTY", "kitty_portable": "KiTTY", "kitty_nocompress": "KiTTY", "kitty-beta": "KiTTY",
	"klink": "KiTTY", "kscp": "KiTTY", "ksftp": "KiTTY",
	// FileZilla's SFTP helper in older versions, PuTTY's psftp changed for
	// FileZilla. Newer ones (3.72, 2026) use libfzssh instead (below).
	"fzsftp": "FileZilla",
	// Dropbear. Small systems build its programs into one, "dropbearmulti",
	// which is counted as the server.
	"dropbear": catalogue.Dropbear, "dropbearmulti": catalogue.Dropbear, "dbclient": catalogue.DropbearClient,
}

// dropbearRelease is the greeting that Dropbear sends, with its version.
var dropbearRelease = regexp.MustCompile(`SSH-2\.0-dropbear_(\d+\.\d+)`)

// fzsshLibrary is FileZilla's own SSH library, a DLL built from PuTTY's
// code: "libfzssh-16.1.0.dll". Its number is the library's, not
// FileZilla's. (libfzssh-client and libfzssh-crypt are parts of it that
// hold none of the key exchange names, so they are not reported.)
var fzsshLibrary = regexp.MustCompile(`(?i)^libfzssh-(\d+\.\d+(?:\.\d+)?)\.dll$`)

// mobaXtermFile starts the name of MobaXterm's program, which carries its
// edition and version ("MobaXterm_Personal_26.6.exe", or MobaXterm.exe once
// installed).
const mobaXtermFile = "mobaxterm"

var mobaXtermVersionInName = regexp.MustCompile(`(?i)^mobaxterm_[a-z]+_(\d+\.\d+)`)

var puttyRelease = regexp.MustCompile(`Release (0\.\d+)`)

// openSSHClientFile is the OpenSSH client's file name on Windows: Windows'
// own copy (System32\OpenSSH) and the one in Git for Windows. They carry
// their own cryptography, so the client can be older or newer than the
// server. (On Linux, macOS and the BSDs the client comes from a package
// and the system's libraries, so only the Windows name is looked for.)
const openSSHClientFile = "ssh.exe"

// openSSHRelease is the program's own version text, "OpenSSH_10.6p2" or
// "OpenSSH_for_Windows_9.5p2", ending the string. Without that, the old
// version names OpenSSH carries to recognise other programs
// ("OpenSSH_3.0*") would be taken for the version.
var openSSHRelease = regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+\.\d+)(?:p\d+)?\x00`)

// clientName gives the program for a file name, or "" if it is not one.
func clientName(path string) string {
	base := strings.ToLower(filepath.Base(path))
	if base == openSSHClientFile {
		return catalogue.OpenSSH
	}
	if strings.HasPrefix(base, mobaXtermFile) && strings.HasSuffix(base, ".exe") {
		return "MobaXterm"
	}
	if fzsshLibrary.MatchString(base) {
		return "FileZilla's libfzssh"
	}
	return sshClients[strings.TrimSuffix(base, ".exe")]
}

// MayBeSSHClient says whether a file's name is one of the clients'.
func MayBeSSHClient(path string) bool {
	return clientName(path) != ""
}

// IdentifySSHClient reads a file MayBeSSHClient picked. found is false if
// it is not an SSH program (another program of the same name).
func IdentifySSHClient(path string) (result Found, found bool, err error) {
	name := clientName(path)
	contents, err := readBinary(path)
	if err != nil || contents == nil {
		return Found{}, false, err
	}
	if name == catalogue.Dropbear || name == catalogue.DropbearClient {
		result, found = identifyDropbear(name, path, contents)
		return result, found, nil
	}
	if !bytes.Contains(contents, []byte("curve25519-sha256@libssh.org")) {
		return Found{}, false, nil
	}
	result = Found{Name: name, Path: path, Description: softwarereport.InsideSSHClient}
	if match := fzsshLibrary.FindStringSubmatch(filepath.Base(path)); match != nil {
		result.Version = match[1]
	} else if name == "WinSCP" || name == "MobaXterm" || name == "KiTTY" {
		result.Version = windowsFileVersion(contents)
		if match := mobaXtermVersionInName.FindStringSubmatch(filepath.Base(path)); result.Version == "" && match != nil {
			result.Version = match[1]
		}
	} else if match := openSSHRelease.FindSubmatch(contents); name == catalogue.OpenSSH && match != nil {
		result.Version = string(match[1])
	} else if match := puttyRelease.FindSubmatch(contents); match != nil {
		result.Version = string(match[1])
	}
	if name == catalogue.OpenSSH {
		// The version decides, and whose build it is; the names in the file
		// prove nothing (catalogue).
		if result.Version == "" {
			return Found{}, false, nil
		}
		if bytes.Contains(contents, []byte("OpenSSH_for_Windows_")) {
			result.BuiltWith = []string{catalogue.OpenSSHForWindows}
		}
		return result, true, nil
	}
	result.sawKeyExchanges(contents)
	return result, true, nil
}

// sawKeyExchanges notes the post-quantum key exchanges that a program names.
func (f *Found) sawKeyExchanges(contents []byte) {
	f.saw(catalogue.MLKEM, bytes.Contains(contents, []byte("mlkem768x25519-sha256")))
	f.saw(catalogue.SNTRUP761, bytes.Contains(contents, []byte("sntrup761x25519-sha512")))
}

// identifyDropbear describes one of Dropbear's programs, known by its greeting.
// Which key exchanges it has is settled when it is built: no setting changes them.
func identifyDropbear(name, path string, contents []byte) (Found, bool) {
	match := dropbearRelease.FindSubmatch(contents)
	if match == nil {
		return Found{}, false
	}
	result := Found{Name: name, Path: path, Version: string(match[1]), Description: softwarereport.InsideSSHClient}
	if name == catalogue.Dropbear {
		result.Description = softwarereport.InsideSSHServer
	}
	result.sawKeyExchanges(contents)
	return result, true
}

// windowsFileVersion reads the version number stored in a Windows
// program: a fixed signature, a structure version, then four 16-bit
// numbers in two 32-bit words. "" if there is none.
func windowsFileVersion(contents []byte) string {
	i := bytes.LastIndex(contents, []byte{0xbd, 0x04, 0xef, 0xfe, 0x00, 0x00, 0x01, 0x00})
	if i < 0 || i+16 > len(contents) {
		return ""
	}
	high := binary.LittleEndian.Uint32(contents[i+8:])
	low := binary.LittleEndian.Uint32(contents[i+12:])
	return fmt.Sprintf("%d.%d.%d", high>>16, high&0xffff, low>>16)
}
