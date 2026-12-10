//go:build !windows

package libfiles

// windowsFolders is only used on Windows (folders_windows.go).
func windowsFolders() []string { return nil }

// displayPath changes nothing outside Windows.
func displayPath(path string) string { return path }

// Uses32BitView is only true on Windows (folders_windows.go).
func Uses32BitView() bool { return false }
