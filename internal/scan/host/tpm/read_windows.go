//go:build windows

package tpm

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows' TPM Base Services, which pass commands to the chip.
var (
	tbs           = windows.NewLazySystemDLL("tbs.dll")
	getDeviceInfo = tbs.NewProc("Tbsi_GetDeviceInfo")
	contextCreate = tbs.NewProc("Tbsi_Context_Create")
	submitCommand = tbs.NewProc("Tbsip_Submit_Command")
	contextClose  = tbs.NewProc("Tbsip_Context_Close")
)

// Read describes the TPM, or returns nil if the machine has none. root is
// not used on Windows.
func Read(root string) *Info {
	if getDeviceInfo.Find() != nil {
		return nil
	}
	var device struct{ structVersion, tpmVersion, interfaceType, revision uint32 }
	if result, _, _ := getDeviceInfo.Call(unsafe.Sizeof(device), uintptr(unsafe.Pointer(&device))); result != 0 {
		return nil // no TPM
	}
	info := &Info{Version: "2.0"}
	command, parse, include := command20, parse20, uint32(4) // include TPM 2.0
	if device.tpmVersion == 1 {
		info.Version = "1.2"
		command, parse, include = command12, parse12, 2 // include TPM 1.2
	}
	reply, err := submit(command, include)
	if err == nil {
		err = parse(reply, info)
	}
	if err != nil {
		info.Note = "its maker and firmware could not be read: " + err.Error()
	}
	return info
}

// submit sends one command and returns the reply.
func submit(command []byte, include uint32) ([]byte, error) {
	params := struct{ version, flags uint32 }{2, include}
	var context uintptr
	if result, _, _ := contextCreate.Call(uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(&context))); result != 0 {
		return nil, fmt.Errorf("the TPM service of Windows refused (0x%08x)", result)
	}
	defer contextClose.Call(context)

	reply := make([]byte, 4096)
	size := uint32(len(reply))
	const localityZero, normalPriority = 0, 200
	result, _, _ := submitCommand.Call(context, localityZero, normalPriority,
		uintptr(unsafe.Pointer(&command[0])), uintptr(len(command)),
		uintptr(unsafe.Pointer(&reply[0])), uintptr(unsafe.Pointer(&size)))
	if result != 0 || size > uint32(len(reply)) {
		return nil, fmt.Errorf("the TPM service of Windows could not send the command (0x%08x)", result)
	}
	return reply[:size], nil
}
