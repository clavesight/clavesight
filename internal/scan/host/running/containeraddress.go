package running

// Where this machine connects to reach a service in a container. A
// container usually has a network of its own, so "127.0.0.1" and "any
// address" in its sockets mean its own loopback, not ours. Its own address
// (Docker's bridge, a Kubernetes pod's) can be reached from this machine.

import (
	"net"
	"os"
	"strconv"
	"strings"
)

// ContainerAddress gives an address of the network of the container whose
// first process is pid, as this machine can connect to it: its first
// non-loopback IPv4 address. shared is true if the container uses this
// machine's own network (--network host), where the addresses its sockets
// show already work. address is "" if none is found.
func ContainerAddress(pid int) (address string, shared bool) {
	folder := "/proc/" + strconv.Itoa(pid)
	first, err1 := os.Readlink(folder + "/ns/net")
	second, err2 := os.Readlink("/proc/self/ns/net")
	if err1 == nil && err2 == nil && first == second {
		return "", true
	}
	data, err := os.ReadFile(folder + "/net/fib_trie")
	if err != nil {
		return "", false
	}
	return localAddress(string(data)), false
}

// localAddress finds the first non-loopback address the kernel's routing
// table (/proc/<pid>/net/fib_trie) marks as the network's own:
//
//	|-- 10.88.0.2
//	   /32 host LOCAL
//
// The address is on the line before its "/32 host LOCAL".
func localAddress(fibTrie string) string {
	previous := ""
	for _, line := range strings.Split(fibTrie, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "/32 host LOCAL") {
			if ip := net.ParseIP(previous); ip != nil && !ip.IsLoopback() && ip.To4() != nil {
				return ip.String()
			}
		}
		if address, found := strings.CutPrefix(line, "|-- "); found {
			previous = address
		}
	}
	return ""
}
