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
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Read lists the running programs.
func Read(settings []StartSetting) (Result, error) {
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
	// Without the debug privilege, most refusals are only for want of it.
	debugging := debugPrivilegeEnabled()
	result.DebugPrivilegeOff = elevated && !debugging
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
			// Windows refuses even an administrator the files of its
			// protected programs: with "access denied", or, for those it
			// isolates from the rest of the system (LsaIso.exe, of
			// Credential Guard), with "invalid access to memory location".
			if elevated && debugging && (errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_NOACCESS)) {
				result.Protected++
			} else if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) { // it has ended
				result.Hidden++
			}
			if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
				result.Refused = append(result.Refused, windows.UTF16ToString(entry.ExeFile[:]))
			}
			// Its ports are known even so, and so is its name.
			if len(ports[pid])+len(udpPorts[pid]) > 0 && !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
				result.Unread = append(result.Unread, Process{Program: windows.UTF16ToString(entry.ExeFile[:]), Ports: ports[pid], Addresses: addresses[pid], UDPPorts: udpPorts[pid]})
			}
			continue
		}
		// The first module is the program itself.
		process := Process{Program: files[0], Files: files, Ports: ports[pid], Addresses: addresses[pid], UDPPorts: udpPorts[pid]}
		process.Application, process.Home, process.JavaName, process.JavaNameFrom, process.JavaPath = javaProgram(pid, files[0])
		// Settings it was started with that override files (start.go). The
		// folder it was started in is not read.
		describeStart(&process, files[0], func() []string { return javaArguments(pid, process) }, windowsEnvironment(pid), true, "", settings)
		result.Processes = append(result.Processes, process)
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
func ReadContainer(int, []StartSetting) (Result, error) { return Result{}, ErrNotSupported }

// javaProgram says which Java web server or application a listening program
// is, and its home folder, or "" if it is not one that is recognised. Only a
// Java program (java.exe) or Tomcat's service wrapper (tomcat10.exe) has its
// command line read, and only the kind and home folder are kept: the line
// can hold passwords.
func javaProgram(pid uint32, program string) (application, home, javaName, javaSource, javaPath string) {
	name := strings.ToLower(filepath.Base(program))
	switch {
	case isTomcatProgram(name):
		// The service wrapper: Tomcat's home is the folder above "bin", and
		// the service's own settings in the registry may move catalina.base.
		home = filepath.Dir(filepath.Dir(program))
		if service := tomcatService(commandLine(pid)); service != "" {
			if base := procrunHome(service); base != "" {
				home = base
			}
		}
		return "Tomcat", home, "Tomcat", NameFromServer, home
	case name == "java.exe" || name == "javaw.exe":
		command := commandLine(pid)
		if application, home = javaApplication(command); application == "" {
			// "java -jar app.jar": the jar's manifest says what it is. A jar
			// named by a relative path is not followed, as the program's
			// current folder is not read.
			if jar := jarArgument(command); filepath.IsAbs(jar) {
				application, home = applicationOfClasses(readJarClasses(filepath.Clean(jar)))
				if home == "" && startsFromJar(application) {
					home = jarHome(application, command, "")
				}
			}
		}
		named := nameJavaProgram(command, application, home, sameFile)
		return application, home, named.name, named.source, named.path
	}
	return "", "", "", "", ""
}

// commandLine gives a process's command line as its arguments, or nil if it
// cannot be read (a program of another user, or a protected one).
func commandLine(pid uint32) []string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(handle)
	// The answer is a UNICODE_STRING followed by the text it points to. If
	// the buffer is too small the call says how big it should be.
	size := uint32(4096)
	for attempt := 0; attempt < 3; attempt++ {
		buffer := make([]byte, size)
		var needed uint32
		err := windows.NtQueryInformationProcess(handle, windows.ProcessCommandLineInformation, unsafe.Pointer(&buffer[0]), size, &needed)
		if err == nil {
			text := (*windows.NTUnicodeString)(unsafe.Pointer(&buffer[0])).String()
			if len(text) > maxCommandLine {
				text = text[:maxCommandLine]
			}
			args, _ := windows.DecomposeCommandLine(text)
			return args
		}
		if needed <= size || needed > maxCommandLine*2+64 {
			return nil
		}
		size = needed
	}
	return nil
}

// javaArguments gives the options a Java program was started with: its
// command line, or for Tomcat's service wrapper the Java options the service
// keeps in the registry (with a made-up program name before them, as a
// command line has). Nil for any other program.
func javaArguments(pid uint32, process Process) []string {
	name := strings.ToLower(filepath.Base(process.Program))
	switch {
	case isTomcatProgram(name):
		if service := tomcatService(commandLine(pid)); service != "" {
			return append([]string{"java"}, procrunOptions(service)...)
		}
	case name == "java.exe" || name == "javaw.exe":
		return commandLine(pid)
	}
	return nil
}

// procrunHome gives the catalina.base or catalina.home that Tomcat's
// service wrapper (Apache procrun) was installed with, from the Java options
// stored in the registry for the service, or "".
func procrunHome(service string) string {
	return propertyValue(procrunOptions(service), []string{"catalina.base", "catalina.home"})
}

// procrunOptions gives the Java options stored in the registry for a Tomcat
// service.
func procrunOptions(service string) []string {
	// The wrapper is usually 32-bit or 64-bit to match the Tomcat download.
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Apache Software Foundation\Procrun 2.0\`+service+`\Parameters\Java`, registry.QUERY_VALUE|view)
		if err != nil {
			continue
		}
		options, _, err := key.GetStringsValue("Options")
		key.Close()
		if err == nil {
			return options
		}
	}
	return nil
}
