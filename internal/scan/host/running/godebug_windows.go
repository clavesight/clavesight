//go:build windows

package running

// Windows has no call that gives another process's environment: it is in that
// process's own memory. The process block (PEB) points to its parameters,
// which point to the environment, as UTF-16 entries each ended by a zero and
// the whole by an empty one. This is the environment the process started
// with, which is what Go reads.

import (
	"encoding/binary"
	"io"
	"unsafe"

	"golang.org/x/sys/windows"
)

// readGODEBUG gives the GODEBUG setting in the environment of a process, or ""
// if there is none. It first checks that the program is a Go program; unread
// means it is, and its environment could not be read.
func readGODEBUG(pid uint32, program string) (setting string, unread bool) {
	if !isGoFile(program) {
		return "", false
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return "", true
	}
	defer windows.CloseHandle(handle)
	environment, err := environmentOf(handle)
	if err != nil {
		return "", true
	}
	return godebugOf(environment, true), false
}

// environmentOf gives a reader of a process's environment. A 32-bit
// clavesight cannot follow a 64-bit process's addresses, so that fails.
func environmentOf(process windows.Handle) (io.Reader, error) {
	var ownWow, theirWow bool
	if windows.IsWow64Process(windows.CurrentProcess(), &ownWow) == nil && ownWow {
		if err := windows.IsWow64Process(process, &theirWow); err != nil || !theirWow {
			return nil, windows.ERROR_NOT_SUPPORTED
		}
	}
	var basic windows.PROCESS_BASIC_INFORMATION
	var length uint32
	if err := windows.NtQueryInformationProcess(process, windows.ProcessBasicInformation,
		unsafe.Pointer(&basic), uint32(unsafe.Sizeof(basic)), &length); err != nil {
		return nil, err
	}
	var block windows.PEB
	if err := windows.ReadProcessMemory(process, uintptr(unsafe.Pointer(basic.PebBaseAddress)),
		(*byte)(unsafe.Pointer(&block)), unsafe.Sizeof(block), nil); err != nil {
		return nil, err
	}
	var parameters windows.RTL_USER_PROCESS_PARAMETERS
	if err := windows.ReadProcessMemory(process, uintptr(unsafe.Pointer(block.ProcessParameters)),
		(*byte)(unsafe.Pointer(&parameters)), unsafe.Sizeof(parameters), nil); err != nil {
		return nil, err
	}
	size := min(parameters.EnvironmentSize, maxEnvironment)
	// The addresses are the other process's: they are only ever passed back
	// to ReadProcessMemory, never followed here.
	start := uintptr(parameters.Environment)
	data := make([]byte, size)
	if size > 0 {
		if err := windows.ReadProcessMemory(process, start, &data[0], size, nil); err != nil {
			return nil, err
		}
	}
	return &narrowed{data: data}, nil
}

// narrowed reads UTF-16 as bytes, one for each unit, and forgets what it has
// read. Anything that is not ASCII becomes "?", which no setting may hold.
type narrowed struct{ data []byte }

func (n *narrowed) Read(p []byte) (int, error) {
	count := 0
	for ; count < len(p) && len(n.data) >= 2; count++ {
		unit := binary.LittleEndian.Uint16(n.data)
		p[count] = '?'
		if unit < 0x80 {
			p[count] = byte(unit)
		}
		clear(n.data[:2]) // the environment can hold passwords
		n.data = n.data[2:]
	}
	if count == 0 {
		return 0, io.EOF
	}
	return count, nil
}
