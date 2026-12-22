//go:build windows

package running

// The debug privilege (SeDebugPrivilege) lets an administrator look into the
// processes of the system and of other users. An administrator has it but it
// is often switched off (in a scheduled task, for one), and then Windows
// refuses most processes, so the scan counts them as hidden rather than as
// protected. It is only switched on when asked for (--debug-privilege):
// security software may take note of a program that does.

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// debugPrivilege is Windows' name for it.
const debugPrivilege = "SeDebugPrivilege"

// errNoDebugPrivilege means the privilege is not one this process holds.
var errNoDebugPrivilege = errors.New("this account does not have the debug privilege here: run as administrator")

// EnableDebugPrivilege switches the debug privilege on for this process,
// until it ends.
func EnableDebugPrivilege() error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	id, err := debugPrivilegeID()
	if err != nil {
		return err
	}
	wanted := windows.Tokenprivileges{PrivilegeCount: 1}
	wanted.Privileges[0] = windows.LUIDAndAttributes{Luid: id, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(token, false, &wanted, 0, nil, nil); err != nil {
		return err
	}
	// The call succeeds even for a privilege that is not held, so look.
	if !debugPrivilegeEnabled() {
		return errNoDebugPrivilege
	}
	return nil
}

func debugPrivilegeID() (windows.LUID, error) {
	var id windows.LUID
	name, err := windows.UTF16PtrFromString(debugPrivilege)
	if err != nil {
		return id, err
	}
	err = windows.LookupPrivilegeValue(nil, name, &id)
	return id, err
}

// debugPrivilegeEnabled says whether the debug privilege is switched on. If
// that cannot be told it says no, so that nothing is claimed to be complete.
func debugPrivilegeEnabled() bool {
	id, err := debugPrivilegeID()
	if err != nil {
		return false
	}
	token := windows.GetCurrentProcessToken()
	var size uint32
	windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &size)
	if size < uint32(unsafe.Sizeof(windows.Tokenprivileges{})) {
		return false
	}
	buffer := make([]byte, size)
	if windows.GetTokenInformation(token, windows.TokenPrivileges, &buffer[0], size, &size) != nil {
		return false
	}
	held := (*windows.Tokenprivileges)(unsafe.Pointer(&buffer[0]))
	for _, privilege := range unsafe.Slice(&held.Privileges[0], held.PrivilegeCount) {
		if privilege.Luid == id {
			return privilege.Attributes&windows.SE_PRIVILEGE_ENABLED != 0
		}
	}
	return false
}
