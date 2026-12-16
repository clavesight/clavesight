//go:build linux

package running

// Linux: every process has a folder /proc/<number> holding
//
//	exe     a link to its program
//	maps    the memory it has mapped, including each library file
//	fd/     its open files; a socket reads as "socket:[12345]"
//
// and /proc/net/tcp and tcp6 list the sockets that are listening.

import (
	"bufio"
	"encoding/hex"
	"errors"
	"io/fs"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// deleted is what Linux adds to the path of a file that has been replaced
// or removed since it was loaded.
const deleted = " (deleted)"

// Read lists the running programs.
func Read() (Result, error) {
	result := Result{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result, err
	}
	listening := listeningSockets("/proc/net/tcp", "/proc/net/tcp6")
	ownUsr, ownErr := os.Stat("/usr")

	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		folder := "/proc/" + entry.Name()
		// A process in a container sees a different /usr.
		if theirUsr, err := os.Stat(folder + "/root/usr"); err == nil && ownErr == nil && !os.SameFile(ownUsr, theirUsr) {
			if _, err := os.Readlink(folder + "/exe"); err == nil {
				result.Containers++
			}
			continue
		}
		readProcess(folder, listening, &result)
	}
	result.Unread = unclaimed(listening, result.Processes)
	return result, nil
}

// unclaimed gathers the listening ports that no process read has open. Only
// root can see the open files of other users' processes, and the kernel's
// own listeners (NFS) belong to no process.
func unclaimed(listening map[string]socket, processes []Process) []Process {
	claimed := map[int]bool{}
	for _, process := range processes {
		for _, port := range process.Ports {
			claimed[port] = true
		}
	}
	unknown := Process{Program: processreport.UnknownProgram}
	for _, found := range listening {
		if claimed[found.port] {
			continue
		}
		if !slices.Contains(unknown.Ports, found.port) {
			unknown.Ports = append(unknown.Ports, found.port)
		}
		unknown.Addresses = noteAddress(unknown.Addresses, found.port, found.address)
	}
	if unknown.Ports == nil {
		return nil
	}
	slices.Sort(unknown.Ports)
	return []Process{unknown}
}

// ReadContainer lists the programs running in one container: those that
// share the mount namespace (the file system) of the container's first
// process, init. Their program paths are the container's own, and the ports
// are those of the container's network, which can be this machine's.
func ReadContainer(init int) (Result, error) {
	result := Result{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result, err
	}
	same := func(folder string) bool {
		return sameNamespace(folder+"/ns/mnt", "/proc/"+strconv.Itoa(init)+"/ns/mnt")
	}
	listening := listeningSockets("/proc/"+strconv.Itoa(init)+"/net/tcp", "/proc/"+strconv.Itoa(init)+"/net/tcp6")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		if folder := "/proc/" + entry.Name(); same(folder) {
			readProcess(folder, listening, &result)
		}
	}
	return result, nil
}

// sameNamespace says whether two /proc/<pid>/ns links name the same
// namespace.
func sameNamespace(a, b string) bool {
	first, err1 := os.Readlink(a)
	second, err2 := os.Readlink(b)
	return err1 == nil && err2 == nil && first == second
}

// readProcess adds the process in a /proc folder to the result, or counts it
// as hidden if it cannot be read.
func readProcess(folder string, listening map[string]socket, result *Result) {
	program, err := os.Readlink(folder + "/exe")
	if err != nil {
		// Kernel threads have no program; others may have just ended.
		if errors.Is(err, fs.ErrPermission) {
			result.Hidden++
		}
		return
	}
	maps, err := os.Open(folder + "/maps")
	if err != nil {
		result.Hidden++
		return
	}
	process := Process{}
	process.Files, process.Replaced, process.ReplacedCopies = loadedFiles(bufio.NewScanner(maps), folder)
	maps.Close()
	process.Program = strings.TrimSuffix(program, deleted)
	process.Ports, process.Addresses = portsOf(folder+"/fd", listening)
	result.Processes = append(result.Processes, process)
}

// loadedFiles reads a maps file. A line looks like this, and only mappings
// that can be run ("x") are wanted, which is programs and libraries:
//
//	7f1c2a000000-7f1c2a100000 r-xp 00000000 08:01 1234   /usr/lib/libssl.so.3
//
// folder is the process's /proc folder. For a file that has been replaced
// ("... (deleted)"), copies says where its running copy can still be read:
// the kernel offers every mapping as a file named by its address range,
// /proc/<pid>/map_files/7f1c2a000000-7f1c2a100000, which opens the file
// that was mapped even though its name is gone. Reading it needs root.
func loadedFiles(lines *bufio.Scanner, folder string) (files, replaced []string, copies map[string]string) {
	for lines.Scan() {
		line := lines.Text()
		fields := strings.Fields(line)
		start := strings.IndexByte(line, '/') // the path may contain spaces
		if len(fields) < 6 || start < 0 || !strings.Contains(fields[1], "x") {
			continue
		}
		path := line[start:]
		list := &files
		if trimmed, gone := strings.CutSuffix(path, deleted); gone {
			path, list = trimmed, &replaced
			if copies == nil {
				copies = map[string]string{}
			}
			if _, have := copies[path]; !have {
				copies[path] = folder + "/map_files/" + fields[0]
			}
		}
		if !slices.Contains(*list, path) {
			*list = append(*list, path)
		}
	}
	return files, replaced, copies
}

// socket is a listening socket: its port, and the address it listens on.
type socket struct {
	port    int
	address net.IP
}

// listeningSockets maps socket numbers (inodes) to the socket, for sockets
// listening on an address other machines can reach.
func listeningSockets(tables ...string) map[string]socket {
	sockets := map[string]socket{}
	for _, table := range tables {
		contents, err := os.ReadFile(table)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(contents), "\n") {
			// number, local address:port, remote, state (0A = listening),
			// ..., the tenth field is the socket's inode.
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "0A" {
				continue
			}
			address, portText, _ := strings.Cut(fields[1], ":")
			port, err := strconv.ParseUint(portText, 16, 16)
			if err != nil || isLoopback(address) {
				continue
			}
			sockets[fields[9]] = socket{int(port), procAddress(address)}
		}
	}
	return sockets
}

// isLoopback recognises 127.x.x.x and ::1 as /proc/net writes them: in
// hexadecimal, each group of four bytes backwards.
func isLoopback(address string) bool {
	switch len(address) {
	case 8:
		return strings.HasSuffix(address, "7F")
	case 32:
		return address == "00000000000000000000000001000000" ||
			(strings.HasPrefix(address, "0000000000000000FFFF0000") && strings.HasSuffix(address, "7F"))
	}
	return false
}

// procAddress reads an address as /proc/net writes it (see isLoopback); nil
// if it is not one.
func procAddress(text string) net.IP {
	bytes, err := hex.DecodeString(text)
	if err != nil || (len(bytes) != net.IPv4len && len(bytes) != net.IPv6len) {
		return nil
	}
	for i := 0; i < len(bytes); i += 4 {
		slices.Reverse(bytes[i : i+4])
	}
	return net.IP(bytes)
}

// portsOf lists the listening ports among a process's open files, and how
// to connect to each.
func portsOf(folder string, listening map[string]socket) ([]int, map[int]string) {
	ports := []int{}
	var addresses map[int]string
	entries, err := os.ReadDir(folder)
	if err != nil {
		return ports, nil
	}
	for _, entry := range entries {
		link, err := os.Readlink(folder + "/" + entry.Name())
		inode, isSocket := strings.CutPrefix(link, "socket:[")
		if err != nil || !isSocket {
			continue
		}
		if found, ok := listening[strings.TrimSuffix(inode, "]")]; ok {
			if !slices.Contains(ports, found.port) {
				ports = append(ports, found.port)
			}
			addresses = noteAddress(addresses, found.port, found.address)
		}
	}
	slices.Sort(ports)
	return ports, addresses
}
