package signingkeys

// Flatpak checks what it installs with a keyring for each remote (a place that programs come
// from, such as Flathub), beside the settings of the machine's installation. Tried with
// Flatpak 1.18.6 (2026-12-26). The installations of users are not read.

import (
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// flatpakFolder is where the machine's own installation has its settings and keys.
const flatpakFolder = "/var/lib/flatpak/repo"

// FlatpakKeyrings lists the keyring of each remote, and the remotes that are not checked.
func FlatpakKeyrings(root string) (keyrings []Keyring, unsigned []string) {
	data, err := regularfile.Read(filepath.Join(root, flatpakFolder, "config"))
	if err != nil {
		return nil, nil
	}
	name, settings := "", map[string]string{}
	finish := func() {
		// One with no address is left from a file that was installed by hand. The images of
		// a container registry ("oci+https:") are not signed in this way.
		if name == "" || settings["url"] == "" || strings.HasPrefix(settings["url"], "oci+") || settings["xa.disable"] == "true" {
			return
		}
		// The summary holds the hash of each program, and is checked if asked.
		if settings["gpg-verify"] == "false" && settings["gpg-verify-summary"] != "true" {
			unsigned = appendNew(unsigned, name)
			return
		}
		if file := flatpakFolder + "/" + name + ".trustedkeys.gpg"; exists(filepath.Join(root, file)) {
			keyrings = append(keyrings, Keyring{Manager: "flatpak", Path: file, Repositories: []string{name}})
		}
	}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			finish()
			name, settings = "", map[string]string{}
			if rest, found := strings.CutPrefix(line, `[remote "`); found {
				name = strings.TrimSuffix(rest, `"]`)
			}
			if strings.ContainsAny(name, `/\`) { // no name of a remote, and it would lead elsewhere
				name = ""
			}
			continue
		}
		if key, value, found := strings.Cut(line, "="); found && !strings.HasPrefix(line, "#") {
			settings[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	finish()
	return keyrings, unsigned
}
