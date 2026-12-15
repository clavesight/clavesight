package libfiles

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// windowsFolders lists where Windows programs load libraries from:
//
//   - System32, Windows' own 64-bit libraries (Windows Server 2025, for
//     example, has LibreSSL there as libcrypto.dll);
//   - SysWOW64, the 32-bit copies;
//   - the folders on the PATH, where programs such as OpenSSL's Windows
//     installers put their libraries.
//
// A 32-bit clavesight asking for System32 would be shown SysWOW64
// instead (Windows redirects it), so it uses the "Sysnative" name, which
// reaches the real System32.
func windowsFolders() []string {
	windowsFolder := systemRoot()
	system32 := filepath.Join(windowsFolder, "System32")
	if runtime.GOARCH == "386" {
		if info, err := os.Stat(filepath.Join(windowsFolder, "Sysnative")); err == nil && info.IsDir() {
			system32 = filepath.Join(windowsFolder, "Sysnative")
		}
	}
	candidates := []string{system32, filepath.Join(windowsFolder, "SysWOW64")}
	candidates = append(candidates, filepath.SplitList(os.Getenv("PATH"))...)

	folders := []string{}
	seen := map[string]bool{}
	for _, candidate := range candidates {
		candidate = strings.Trim(strings.TrimSpace(candidate), `"`)
		if candidate == "" {
			continue
		}
		folder := filepath.Clean(candidate)
		key := strings.ToLower(folder)
		if folder == filepath.Clean(filepath.Join(windowsFolder, "Sysnative")) {
			key = strings.ToLower(filepath.Join(windowsFolder, "System32"))
		}
		if seen[key] {
			continue
		}
		if info, err := os.Stat(folder); err != nil || !info.IsDir() {
			continue
		}
		seen[key] = true
		folders = append(folders, folder)
	}
	return folders
}

// displayPath shows a path through "Sysnative" as the System32 path
// people know (the file is the same).
func displayPath(path string) string {
	windowsFolder := systemRoot()
	sysnative := filepath.Join(windowsFolder, "Sysnative")
	if len(path) > len(sysnative) && strings.EqualFold(path[:len(sysnative)], sysnative) {
		return filepath.Join(windowsFolder, "System32") + path[len(sysnative):]
	}
	return path
}

// Uses32BitView says whether this is the 32-bit clavesight on 64-bit
// Windows, which Windows shows SysWOW64 in place of System32 when it
// walks the disk (the disk search).
func Uses32BitView() bool {
	if runtime.GOARCH != "386" {
		return false
	}
	windowsFolder := systemRoot()
	info, err := os.Stat(filepath.Join(windowsFolder, "Sysnative"))
	return err == nil && info.IsDir()
}

// systemRoot is the Windows folder, spelt as on the disk ("C:\\Windows",
// though the SystemRoot variable may say "C:\\WINDOWS"), so paths are the
// same in every report and CBOM.
func systemRoot() string {
	folder := os.Getenv("SystemRoot")
	if folder == "" {
		folder = `C:\Windows`
	}
	if real, err := filepath.EvalSymlinks(folder); err == nil {
		return real
	}
	return folder
}
