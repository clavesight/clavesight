package privatefile

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestCreateIsPrivate checks that a new file lists only its three readers and
// takes nothing from its folder.
func TestCreateIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.html")
	file, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	list := descriptor.String()
	if !strings.HasPrefix(list, "D:P") || strings.Count(list, "(A;") != 3 {
		t.Errorf("permissions %s: want a protected list of three entries", list)
	}
	for _, others := range []string{";;;WD)", ";;;BU)", ";;;AU)"} {
		if strings.Contains(list, others) {
			t.Errorf("permissions %s: others can reach the file", list)
		}
	}
}
