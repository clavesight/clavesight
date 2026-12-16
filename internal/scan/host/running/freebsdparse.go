package running

// This file reads what FreeBSD's procstat and sockstat print. It builds
// everywhere, so it can be tested anywhere.

import (
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
)

// parseFreeBSD combines the listings (after is "procstat -ab" run again). They look like this:
//
//	procstat -ab:  PID COMM OSREL PATH
//	procstat -av:  PID START END PRT RES PRES REF SHD FLAG TP PATH
//	sockstat:      USER COMMAND PID FD PROTO LOCAL FOREIGN
func parseFreeBSD(programs, mappings, after, sockets string, self int) Result {
	stillThere := map[string]bool{} // process numbers
	for _, line := range strings.Split(after, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			stillThere[fields[0]] = true
		}
	}

	files := map[int][]string{}
	for _, line := range strings.Split(mappings, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 11 || !strings.Contains(fields[3], "x") || !strings.HasPrefix(fields[10], "/") {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		path := strings.Join(fields[10:], " ")
		if err == nil && !slices.Contains(files[pid], path) {
			files[pid] = append(files[pid], path)
		}
	}

	ports := map[int][]int{}
	addresses := map[int]map[int]string{}
	commands := map[int]string{}
	for _, line := range strings.Split(sockets, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		pid, err := strconv.Atoi(fields[2])
		colon := strings.LastIndex(fields[5], ":")
		if err != nil || colon < 0 {
			continue
		}
		// sockstat puts an IPv6 address in brackets ("[::1]:5432").
		address := strings.Trim(fields[5][:colon], "[]")
		port, err := strconv.Atoi(fields[5][colon+1:])
		if err != nil || address == "::1" || strings.HasPrefix(address, "127.") {
			continue
		}
		commands[pid] = fields[1]
		if !slices.Contains(ports[pid], port) {
			ports[pid] = append(ports[pid], port)
		}
		// "*" is every address; the protocol column says of which family.
		if address == "*" {
			address = "0.0.0.0"
			if strings.HasSuffix(fields[4], "6") {
				address = "::"
			}
		}
		addresses[pid] = noteAddress(addresses[pid], port, net.ParseIP(address))
	}

	result := Result{}
	for _, line := range strings.Split(programs, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasPrefix(fields[3], "/") { // the heading and kernel threads
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid == self {
			continue
		}
		if len(files[pid]) == 0 {
			if stillThere[fields[0]] {
				result.Hidden++
			}
			continue
		}
		result.Processes = append(result.Processes, Process{
			Program: strings.Join(fields[3:], " "), Files: files[pid], Ports: ports[pid], Addresses: addresses[pid]})
		delete(commands, pid) // its ports are listed
	}
	// sockstat shows every user's sockets, though procstat may not show the
	// program, so what is left still has a name and ports.
	delete(commands, self)
	for _, pid := range slices.Sorted(maps.Keys(commands)) {
		result.Unread = append(result.Unread, Process{Program: commands[pid], Ports: ports[pid], Addresses: addresses[pid]})
	}
	return result
}
