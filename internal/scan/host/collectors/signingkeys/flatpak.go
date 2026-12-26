package signingkeys

// Flatpak, and OSTree under it, which also installs the whole system on Fedora's
// "atomic" editions. Both check what they install with a keyring for each remote (a place that
// it comes from, such as Flathub). Tried with Flatpak 1.18.6 and OSTree 2026.8 (2026-12-26).

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// flatpakFolder is where programs for all users are installed.
const flatpakFolder = "/var/lib/flatpak"

// flatpakUserFolder is where a user's own are, in their home folder.
const flatpakUserFolder = ".local/share/flatpak"

// FlatpakKeyrings lists the keyring of each remote, and the remotes that are not checked:
// those of the machine, of further places that the administrator has set up, and of users.
func FlatpakKeyrings(root string) (keyrings []Keyring, unsigned []string) {
	for _, folder := range flatpakFolders(root) {
		repository := folder + "/repo"
		for _, r := range readRemotes(root, repository+"/config") {
			called := r.name
			if folder != flatpakFolder {
				called += " in " + folder
			}
			if !r.checked() {
				unsigned = appendNew(unsigned, called)
			} else if file := repository + "/" + r.name + ".trustedkeys.gpg"; exists(filepath.Join(root, file)) {
				keyrings = append(keyrings, Keyring{Manager: "flatpak", Path: file, Repositories: []string{called}})
			}
		}
	}
	return keyrings, unsigned
}

// flatpakFolders are the folders that programs are installed in.
func flatpakFolders(root string) []string {
	folders := []string{flatpakFolder}
	for _, file := range globFiles(filepath.Join(root, "etc/flatpak/installations.d/*.conf")) {
		for _, section := range readSections(root, machinePath(root, file)) {
			if place := section.settings["Path"]; strings.HasPrefix(section.title, `Installation "`) && path.IsAbs(place) {
				folders = appendNew(folders, path.Clean(place))
			}
		}
	}
	homes := []string{"/root"}
	entries, _ := os.ReadDir(filepath.Join(root, "home"))
	for _, entry := range entries {
		homes = append(homes, "/home/"+entry.Name())
	}
	for _, home := range homes {
		folders = append(folders, home+"/"+flatpakUserFolder)
	}
	return folders
}

const (
	ostreeRepository = "/ostree/repo"
	ostreeKeys       = "/usr/share/ostree/trusted.gpg.d" // for a remote with no keys of its own
)

// OSTreeKeyrings does the same for the system itself, where OSTree installs it. A file in
// remotes.d can be there on other systems too: it counts only with a repository.
func OSTreeKeyrings(root string) (keyrings []Keyring, unsigned []string) {
	if !exists(filepath.Join(root, ostreeRepository, "config")) {
		return nil, nil
	}
	remotes := readRemotes(root, ostreeRepository+"/config")
	for _, file := range globFiles(filepath.Join(root, "etc/ostree/remotes.d/*.conf")) {
		remotes = append(remotes, readRemotes(root, machinePath(root, file))...)
	}
	users := map[string]int{} // a file's place in keyrings: several remotes can have it
	add := func(file, remote string) {
		if at, seen := users[file]; seen {
			keyrings[at].Repositories = appendNew(keyrings[at].Repositories, remote)
			return
		}
		users[file] = len(keyrings)
		keyrings = append(keyrings, Keyring{Manager: "ostree", Path: file, Repositories: []string{remote}})
	}
	for _, r := range remotes {
		if !r.checked() {
			unsigned = appendNew(unsigned, r.name)
			continue
		}
		if r.settings["gpg-verify"] == "false" && r.settings["gpg-verify-summary"] != "true" {
			continue // checked with a key of another kind (sign-verify), which is not read
		}
		places := []string{ostreeRepository + "/" + r.name + ".trustedkeys.gpg"}
		if named := r.settings["gpgkeypath"]; named != "" {
			places = append(places, strings.FieldsFunc(named, func(c rune) bool { return c == ';' || c == ',' })...)
		} else if !exists(filepath.Join(root, places[0])) {
			places = []string{ostreeKeys}
		}
		for _, place := range places {
			for _, file := range filesAt(root, place) {
				add(file, r.name)
			}
		}
	}
	return keyrings, unsigned
}

// filesAt gives a file, or the files of a folder, none if it is not there.
func filesAt(root, place string) []string {
	place = path.Clean(strings.TrimSpace(place))
	if !path.IsAbs(place) {
		return nil
	}
	info, err := os.Stat(filepath.Join(root, place))
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		return []string{place}
	}
	found := []string{}
	for _, file := range globFiles(filepath.Join(root, place, "*")) {
		// A folder of keys can have a text for its readers.
		if name := filepath.Base(file); !strings.HasPrefix(name, "README") {
			found = append(found, place+"/"+name)
		}
	}
	return found
}

// remote is a place that software comes from.
type remote struct {
	name     string
	settings map[string]string
}

// checked says whether what comes from it is checked. The summary holds the hash of each
// program, so checking that alone is enough. "sign-verify" is OSTree's other kind of
// signature.
func (r remote) checked() bool {
	other := r.settings["sign-verify"]
	return r.settings["gpg-verify"] != "false" || r.settings["gpg-verify-summary"] == "true" || other != "" && other != "false"
}

// readRemotes gives the remotes in a file that are in use.
func readRemotes(root, file string) []remote {
	found := []remote{}
	for _, section := range readSections(root, file) {
		name, is := strings.CutPrefix(section.title, `remote "`)
		name = strings.TrimSuffix(name, `"`)
		// A name with a slash is none, and would lead elsewhere. One with no address is left
		// from a file that was installed by hand. The images of a container registry
		// ("oci+https:") are not signed in this way.
		if !is || name == "" || strings.ContainsAny(name, `/\`) || section.settings["url"] == "" ||
			strings.HasPrefix(section.settings["url"], "oci+") || section.settings["xa.disable"] == "true" {
			continue
		}
		found = append(found, remote{name: name, settings: section.settings})
	}
	return found
}

// section is a part of a settings file: "[remote "flathub"]", and "name=value" lines.
type section struct {
	title    string
	settings map[string]string
}

// readSections reads a settings file, none if it cannot be read.
func readSections(root, file string) []section {
	data, err := regularfile.Read(filepath.Join(root, file))
	if err != nil {
		return nil
	}
	found := []section{}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			found = append(found, section{title: strings.TrimSuffix(line[1:], "]"), settings: map[string]string{}})
			continue
		}
		if key, value, is := strings.Cut(line, "="); is && len(found) > 0 && !strings.HasPrefix(line, "#") {
			found[len(found)-1].settings[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return found
}
