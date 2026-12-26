package libfiles

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// defaultFolders are where Linux and FreeBSD keep libraries even when
// /etc/ld.so.conf does not mention them: the program loader always looks
// there.
var defaultFolders = []string{
	"/lib64", "/usr/lib64", "/lib", "/usr/lib",
	"/usr/local/lib64", "/usr/local/lib",
}

// multiarchFolders are Debian and Ubuntu's per-processor folders, such as
// /usr/lib/x86_64-linux-gnu.
var multiarchFolders = []string{"/lib/*-linux-gnu*", "/usr/lib/*-linux-gnu*"}

// tunedFolders are the folders inside a library folder with copies built for newer processors
// ("glibc-hwcaps/x86-64-v3"). The loader takes a library from there first if the processor can
// run it, so on openSUSE Leap 16 it is this OpenSSL that every program uses. They come last in
// the list, as the copy that any processor can run is the one a program is said to need.
const tunedFolders = "glibc-hwcaps/*"

// Folders lists the folders the system's program loader takes libraries
// from, under root ("/" for this machine): the defaults, plus everything
// /etc/ld.so.conf names (following its "include" lines). Folders that do
// not exist are left out, and so are folders that are the same as one
// already listed (on RHEL, /lib64 is a link to /usr/lib64).
//
// On Windows the folders are System32, SysWOW64 and those on the PATH
// (folders_windows.go), and root is not used.
func Folders(root string) []string {
	if runtime.GOOS == "windows" {
		return windowsFolders()
	}
	candidates := append([]string{}, defaultFolders...)
	for _, pattern := range multiarchFolders {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		for _, match := range matches {
			candidates = append(candidates, strings.TrimPrefix(match, filepath.Clean(root)))
		}
	}
	candidates = append(candidates, readLdSoConf(root, "/etc/ld.so.conf", 0)...)
	for _, folder := range slices.Clone(candidates) {
		matches, _ := filepath.Glob(filepath.Join(root, folder, tunedFolders))
		for _, match := range matches {
			candidates = append(candidates, strings.TrimPrefix(match, filepath.Clean(root)))
		}
	}

	folders := []string{}
	seen := map[string]bool{}
	for _, candidate := range candidates {
		path := filepath.Join(root, candidate)
		real, err := filepath.EvalSymlinks(path)
		if err != nil || seen[real] {
			continue
		}
		if info, err := os.Stat(real); err != nil || !info.IsDir() {
			continue
		}
		seen[real] = true
		folders = append(folders, real)
	}
	return folders
}

// readLdSoConf reads an ld.so.conf file: one folder per line, "include"
// lines naming more files (patterns allowed, relative to /etc), and "#"
// comments. depth stops a file that includes itself from going round for
// ever.
func readLdSoConf(root, file string, depth int) []string {
	if depth > 5 {
		return nil
	}
	data, err := regularfile.Read(filepath.Join(root, file))
	if err != nil {
		return nil
	}
	folders := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		words := strings.Fields(line)
		switch {
		case line == "":
		case words[0] == "include":
			for _, pattern := range words[1:] { // a line can name several
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(filepath.Dir(file), pattern)
				}
				matches, _ := filepath.Glob(filepath.Join(root, pattern))
				for _, match := range matches {
					included := strings.TrimPrefix(match, filepath.Clean(root))
					folders = append(folders, readLdSoConf(root, included, depth+1)...)
				}
			}
		case words[0] == "hwcap":
			// An old, rarely used setting; not a folder.
		default:
			folders = append(folders, line)
		}
	}
	return folders
}
