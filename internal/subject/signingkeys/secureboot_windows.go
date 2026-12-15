package signingkeys

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows reads firmware variables with GetFirmwareEnvironmentVariableEx,
// which needs the "modify firmware environment values" privilege
// (SeSystemEnvironmentPrivilege). Administrators hold it, switched off;
// it is switched on only while the variables are read. It only reads.

var getFirmwareVariable = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetFirmwareEnvironmentVariableExW")

// The GUIDs the variables are filed under, as Windows writes them.
const (
	efiGlobal   = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}" // SecureBoot, SetupMode, PK, KEK
	efiSecurity = "{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}" // db, dbx
)

// ReadSecureBoot reads Secure Boot's state and keys. root is not used on
// Windows.
func ReadSecureBoot(root string) *SecureBoot {
	switchOff, err := enablePrivilege("SeSystemEnvironmentPrivilege")
	if err != nil {
		return &SecureBoot{Problem: "Secure Boot's keys need administrator rights (run as administrator)"}
	}
	defer switchOff()

	result := &SecureBoot{Variables: map[string][]byte{}}
	value, err := readFirmwareVariable("SecureBoot", efiGlobal)
	switch {
	case errors.Is(err, windows.ERROR_INVALID_FUNCTION):
		return &SecureBoot{NotUEFI: true} // a BIOS machine has no firmware variables
	case errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD):
		return &SecureBoot{Problem: "Secure Boot's keys need administrator rights (run as administrator)"}
	case err == nil && len(value) == 1:
		result.State = "off"
		if value[0] == 1 {
			result.State = "on"
		}
	}
	if value, err := readFirmwareVariable("SetupMode", efiGlobal); err == nil && len(value) == 1 && value[0] == 1 {
		result.State = "setup mode"
	}
	for _, v := range []struct{ name, guid string }{{"PK", efiGlobal}, {"KEK", efiGlobal}, {"db", efiSecurity}, {"dbx", efiSecurity}} {
		if value, err := readFirmwareVariable(v.name, v.guid); err == nil {
			result.Variables[v.name] = value
		}
	}
	return result
}

// readFirmwareVariable reads one variable, with a larger buffer if the
// first is too small (dbx grows with every refused boot program).
func readFirmwareVariable(name, guid string) ([]byte, error) {
	namePointer, _ := windows.UTF16PtrFromString(name)
	guidPointer, _ := windows.UTF16PtrFromString(guid)
	for size := 64 * 1024; size <= 4*1024*1024; size *= 4 {
		buffer := make([]byte, size)
		var attributes uint32
		length, _, err := getFirmwareVariable.Call(uintptr(unsafe.Pointer(namePointer)), uintptr(unsafe.Pointer(guidPointer)),
			uintptr(unsafe.Pointer(&buffer[0])), uintptr(size), uintptr(unsafe.Pointer(&attributes)))
		if length != 0 {
			return buffer[:length], nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, err
		}
	}
	return nil, errors.New("variable too large")
}

// enablePrivilege switches on a privilege the process holds, and returns
// how to switch it off again.
func enablePrivilege(name string) (switchOff func(), err error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	var luid windows.LUID
	namePointer, _ := windows.UTF16PtrFromString(name)
	if err := windows.LookupPrivilegeValue(nil, namePointer, &luid); err != nil {
		token.Close()
		return nil, err
	}
	set := func(attributes uint32) error {
		privileges := windows.Tokenprivileges{PrivilegeCount: 1}
		privileges.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: attributes}
		return windows.AdjustTokenPrivileges(token, false, &privileges, 0, nil, nil)
	}
	if err := set(windows.SE_PRIVILEGE_ENABLED); err != nil {
		token.Close()
		return nil, err
	}
	return func() { set(0); token.Close() }, nil
}
