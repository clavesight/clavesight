package packages

import (
	"sort"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// uninstallKey is where installed programs list themselves.
const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// uninstallLocation is one place programs list themselves: a registry root
// (the machine, or a user's loaded profile under HKEY_USERS), the key's
// path, and the 64-bit or 32-bit view of the registry.
type uninstallLocation struct {
	root registry.Key
	path string
	view uint32
}

// uninstallLocations are every place to look: the machine's 64-bit and
// 32-bit lists, and the same two lists of every user whose profile is
// loaded (a user who is logged on, or has a program running). Programs
// installed for one user only, such as Visual Studio Code's and Chrome's
// per-user installs, are listed there and not in the machine's.
func uninstallLocations() []uninstallLocation {
	locations := []uninstallLocation{}
	views := []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY}
	for _, view := range views {
		locations = append(locations, uninstallLocation{registry.LOCAL_MACHINE, uninstallKey, view})
	}
	if users, err := registry.OpenKey(registry.USERS, ``, registry.ENUMERATE_SUB_KEYS); err == nil {
		names, _ := users.ReadSubKeyNames(-1)
		users.Close()
		for _, name := range names {
			// A person's profile has a name like S-1-5-21-...; the
			// "_Classes" keys are another part of the same profile, and
			// the short names are Windows' own accounts.
			if !strings.HasPrefix(name, "S-1-5-21-") || strings.HasSuffix(name, "_Classes") {
				continue
			}
			for _, view := range views {
				locations = append(locations, uninstallLocation{registry.USERS, name + `\` + uninstallKey, view})
			}
		}
	}
	return locations
}

// WindowsPrograms lists the installed programs, from the registry's
// Uninstall keys (see uninstallLocations): those with a name, leaving out
// Windows' own parts (SystemComponent = 1) and repeats. Sorted by name.
func WindowsPrograms() ([]Package, error) {
	programs := []Package{}
	seen := map[string]bool{}
	var firstErr error
	for _, where := range uninstallLocations() {
		key, err := registry.OpenKey(where.root, where.path, registry.ENUMERATE_SUB_KEYS|where.view)
		if err != nil {
			// Most users have no per-user list; only the machine's missing
			// is worth reporting.
			if firstErr == nil && where.root == registry.LOCAL_MACHINE {
				firstErr = err
			}
			continue
		}
		names, _ := key.ReadSubKeyNames(-1)
		key.Close()
		for _, name := range names {
			entry, err := registry.OpenKey(where.root, where.path+`\`+name, registry.QUERY_VALUE|where.view)
			if err != nil {
				continue
			}
			displayName, _, _ := entry.GetStringValue("DisplayName")
			version, _, _ := entry.GetStringValue("DisplayVersion")
			publisher, _, _ := entry.GetStringValue("Publisher")
			systemComponent, _, _ := entry.GetIntegerValue("SystemComponent")
			entry.Close()
			if displayName == "" || systemComponent == 1 || seen[displayName+"|"+version] {
				continue
			}
			seen[displayName+"|"+version] = true
			programs = append(programs, Package{Manager: ManagerWindows, Name: displayName, Version: version, Publisher: publisher})
		}
	}
	sort.Slice(programs, func(i, j int) bool {
		if programs[i].Name != programs[j].Name {
			return programs[i].Name < programs[j].Name
		}
		return programs[i].Version < programs[j].Version // two versions of one program
	})
	if len(programs) == 0 && firstErr != nil {
		return programs, firstErr
	}
	return programs, nil
}
