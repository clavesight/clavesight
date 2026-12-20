package main

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestSavedReportIsPrivate checks that a web page saved by itself lists only
// its three readers, whatever its folder lets others do.
func TestSavedReportIsPrivate(t *testing.T) {
	t.Chdir(t.TempDir())
	atScreen(t, true)
	write(t, formatHTML, "web01", "page")
	descriptor, err := windows.GetNamedSecurityInfo("web01.html", windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	list := descriptor.String()
	if !strings.HasPrefix(list, "D:P") || strings.Count(list, "(A;") != 3 {
		t.Errorf("permissions %s: want a protected list of three entries", list)
	}
}
