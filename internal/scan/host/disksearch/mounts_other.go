//go:build !linux && !windows

package disksearch

// defaultStarts is where the walk starts when no folders are given.
func defaultStarts() []string { return []string{"/"} }

// skipFolders are the folders left out on macOS and the BSDs. Network
// file systems are not recognised here; on macOS they are normally under
// /Volumes, which is left out.
func skipFolders(root string) map[string]string {
	return map[string]string{
		"/dev":            "not real files",
		"/proc":           "not real files",
		"/System/Volumes": "the same files again (macOS)",
		"/Volumes":        "other disks and network shares (macOS)",
		"/net":            "network file systems",
		"/afs":            "network file system",
	}
}
