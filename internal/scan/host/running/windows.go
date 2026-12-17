//go:build windows

package running

// Windows: a "snapshot" lists the processes, and another lists the DLLs
// each has loaded. GetExtendedTcpTable says which process listens on which
// port, and GetExtendedUdpTable which receives on which UDP port. Nothing
// is run.

import (
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Read lists the running programs.
func Read() (Result, error) {
	result := Result{}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return result, err
	}
	defer windows.CloseHandle(snapshot)

	ports, addresses := listeningPorts()
	udpPorts := receivingPorts()
	result.KernelPorts, result.KernelAddresses = ports[4], addresses[4]
	elevated := windows.GetCurrentProcessToken().IsElevated()
	entry := windows.ProcessEntry32{}
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		pid := entry.ProcessID
		// 0 and 4 are Windows itself, not programs.
		if pid == 0 || pid == 4 || pid == windows.GetCurrentProcessId() {
			continue
		}
		files, err := modules(pid)
		if err != nil || len(files) == 0 {
			if elevated && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				result.Protected++
			} else if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) { // it has ended
				result.Hidden++
			}
			// Its ports are known even so, and so is its name.
			if len(ports[pid])+len(udpPorts[pid]) > 0 && !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
				result.Unread = append(result.Unread, Process{Program: windows.UTF16ToString(entry.ExeFile[:]), Ports: ports[pid], Addresses: addresses[pid], UDPPorts: udpPorts[pid]})
			}
			continue
		}
		// The first module is the program itself.
		result.Processes = append(result.Processes, Process{Program: files[0], Files: files, Ports: ports[pid], Addresses: addresses[pid], UDPPorts: udpPorts[pid]})
	}
	return result, nil
}

// modules lists the files a process has loaded.
func modules(pid uint32) ([]string, error) {
	var snapshot windows.Handle
	var err error
	// Windows asks callers to try again while a process is loading DLLs.
	for attempt := 0; attempt < 5; attempt++ {
		snapshot, err = windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
		if !errors.Is(err, windows.ERROR_BAD_LENGTH) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snapshot)

	files := []string{}
	entry := windows.ModuleEntry32{}
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Module32First(snapshot, &entry); err == nil; err = windows.Module32Next(snapshot, &entry) {
		files = append(files, windows.UTF16ToString(entry.ExePath[:]))
	}
	return files, nil
}

var (
	getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")
	getExtendedUDPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")
)

// listeningPorts maps each process number to the ports it listens on for
// other machines.
func listeningPorts() (map[uint32][]int, map[uint32]map[int]string) {
	ports := map[uint32][]int{}
	addresses := map[uint32]map[int]string{}
	add := func(address []byte, port []byte, pid uint32) {
		// The port is in network byte order.
		number := int(binary.BigEndian.Uint16(port))
		if !net.IP(address).IsLoopback() {
			if !slices.Contains(ports[pid], number) {
				ports[pid] = append(ports[pid], number)
			}
			// A copy: address is part of a table.
			addresses[pid] = noteAddress(addresses[pid], number, slices.Clone(net.IP(address)))
		}
	}
	// An IPv4 row is six 4-byte numbers: state, local address, local port,
	// remote address, remote port, process.
	for _, row := range tableRows(getExtendedTCPTable, windows.AF_INET, listenersWithProcess, 24) {
		add(row[4:8], row[8:10], binary.LittleEndian.Uint32(row[20:24]))
	}
	// An IPv6 row is: local address (16), scope, port, remote address (16),
	// scope, port, state, process.
	for _, row := range tableRows(getExtendedTCPTable, windows.AF_INET6, listenersWithProcess, 56) {
		add(row[0:16], row[20:22], binary.LittleEndian.Uint32(row[52:56]))
	}
	return ports, addresses
}

// The kinds of table asked for: TCP_TABLE_OWNER_PID_LISTENER and
// UDP_TABLE_OWNER_PID.
const (
	listenersWithProcess = 3
	endpointsWithProcess = 1
)

// windowsEphemeral is where Windows' default settings begin the ports it
// picks a sending port from (49152 to 65535): a UDP socket there is a
// client's, not a server's.
const windowsEphemeral = 49152

// receivingPorts maps each process number to the UDP ports it receives on
// from other machines. Windows lists every UDP socket, with no sign of
// whether it waits for packets, so those in the ephemeral range, which
// clients take to send from, are left out.
func receivingPorts() map[uint32][]int {
	ports := map[uint32][]int{}
	add := func(address []byte, port []byte, pid uint32) {
		number := int(binary.BigEndian.Uint16(port)) // network byte order
		if !net.IP(address).IsLoopback() && number < windowsEphemeral && !slices.Contains(ports[pid], number) {
			ports[pid] = append(ports[pid], number)
		}
	}
	// An IPv4 row is three 4-byte numbers: local address, local port,
	// process.
	for _, row := range tableRows(getExtendedUDPTable, windows.AF_INET, endpointsWithProcess, 12) {
		add(row[0:4], row[4:6], binary.LittleEndian.Uint32(row[8:12]))
	}
	// An IPv6 row is: local address (16), scope, port, process.
	for _, row := range tableRows(getExtendedUDPTable, windows.AF_INET6, endpointsWithProcess, 28) {
		add(row[0:16], row[20:22], binary.LittleEndian.Uint32(row[24:28]))
	}
	return ports
}

// tableRows asks Windows (with GetExtendedTcpTable or GetExtendedUdpTable)
// for a table of sockets of one address family: a count followed by that
// many rows.
func tableRows(call *windows.LazyProc, family, class, rowSize int) [][]byte {
	size := uint32(0)
	call.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
	if size == 0 {
		return nil
	}
	size += 4096 // in case sockets are opened in between
	table := make([]byte, size)
	status, _, _ := call.Call(uintptr(unsafe.Pointer(&table[0])), uintptr(unsafe.Pointer(&size)),
		0, uintptr(family), uintptr(class), 0)
	if status != 0 {
		return nil
	}
	rows := [][]byte{}
	count := int(binary.LittleEndian.Uint32(table))
	for i := 0; i < count && 4+(i+1)*rowSize <= len(table); i++ {
		rows = append(rows, table[4+i*rowSize:4+(i+1)*rowSize])
	}
	return rows
}

// ReadContainer is not supported on this system.
func ReadContainer(init int) (Result, error) { return Result{}, ErrNotSupported }
