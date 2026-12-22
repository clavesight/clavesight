//go:build windows

package running

import (
	"testing"

	"golang.org/x/sys/windows"
)

// Run as administrator, the privilege can be switched on, and is then seen to
// be on; without, it says it cannot.
func TestEnableDebugPrivilege(t *testing.T) {
	err := EnableDebugPrivilege()
	if !windows.GetCurrentProcessToken().IsElevated() {
		if err == nil {
			t.Error("switched on without administrator rights")
		}
		return
	}
	if err != nil || !debugPrivilegeEnabled() {
		t.Errorf("not switched on: %v", err)
	}
}
