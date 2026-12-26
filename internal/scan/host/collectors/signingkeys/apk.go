package signingkeys

// apk (Alpine) checks the list of packages of each repository, which holds each package's
// hash, with the public keys in two folders. Any of the keys will do for any repository. One
// setting turns the checks off for all of them.
//
// Tried with apk 3.0.12 on Alpine 3.25 (2026-12-26): both folders count, the keys that are
// ready in /usr/share/apk/keys do not, and the setting counts only as a line of its own with
// no spaces around it. /lib/apk/config is read only if /etc/apk/config is not there.

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// ApkKeyrings lists the keys that apk trusts, a file each, and the repositories if their
// packages are not checked.
func ApkKeyrings(root string) (keyrings []Keyring, unsigned []string) {
	repositories := apkRepositories(root)
	if apkUntrusted(root) {
		return nil, repositories
	}
	for _, folder := range []string{"etc/apk/keys", "lib/apk/keys"} {
		for _, file := range globFiles(filepath.Join(root, folder, "*.pub")) {
			keyrings = append(keyrings, Keyring{Manager: "apk", Path: machinePath(root, file), Repositories: repositories})
		}
	}
	return keyrings, nil
}

// apkUntrusted says whether the settings let apk use what nobody has signed.
func apkUntrusted(root string) bool {
	for _, file := range []string{"etc/apk/config", "lib/apk/config"} {
		if data, err := regularfile.Read(filepath.Join(root, file)); err == nil {
			return slices.Contains(strings.Split(string(data), "\n"), "allow-untrusted")
		}
	}
	return false
}

// apkRepositories lists the repositories' addresses. A line is "[@tag] address", and apk 3
// can have the names of several repositories after that.
func apkRepositories(root string) []string {
	found := []string{}
	files := []string{filepath.Join(root, "etc/apk/repositories")}
	for _, folder := range []string{"etc/apk/repositories.d", "lib/apk/repositories.d"} {
		files = append(files, globFiles(filepath.Join(root, folder, "*.list"))...)
	}
	for _, file := range files {
		data, err := regularfile.Read(file)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(data)) {
			for _, word := range strings.Fields(line) {
				if strings.HasPrefix(word, "#") {
					break
				}
				if strings.Contains(word, "://") || strings.HasPrefix(word, "/") {
					found = appendNew(found, withoutLogin(word))
					break
				}
			}
		}
	}
	return found
}
