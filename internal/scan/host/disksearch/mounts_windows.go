package disksearch

import (
	"golang.org/x/sys/windows"
)

// defaultStarts lists the fixed local disks (C:\ and any others), leaving
// out network drives, removable drives and CD/DVD drives.
func defaultStarts() []string {
	starts := []string{}
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return []string{`C:\`}
	}
	for letter := 'A'; letter <= 'Z'; letter++ {
		if mask&(1<<uint(letter-'A')) == 0 {
			continue
		}
		drive := string(letter) + `:\`
		if windows.GetDriveType(windows.StringToUTF16Ptr(drive)) == windows.DRIVE_FIXED {
			starts = append(starts, drive)
		}
	}
	return starts
}

// skipFolders are the folders left out on each fixed disk.
func skipFolders(root string) map[string]string {
	skips := map[string]string{}
	for _, drive := range defaultStarts() {
		skips[drive+`Windows\WinSxS`] = "Windows' store of its own component copies"
		skips[drive+`$Recycle.Bin`] = "deleted files"
		skips[drive+`System Volume Information`] = "Windows' own restore points"
		// After an in-place upgrade Windows keeps the old system here for
		// about ten days, in case the user rolls back. Nothing in it runs,
		// but it can hold 150,000 files, making the scan several times
		// slower and listing old libraries nothing uses. Asking for the
		// folder itself with --search-path still searches it.
		skips[drive+`Windows.old`] = "the previous Windows system, kept after an upgrade"
	}
	return skips
}
