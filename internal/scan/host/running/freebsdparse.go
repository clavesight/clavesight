package running

// This file reads what FreeBSD's procstat and sockstat print. It builds
// everywhere, so it can be tested anywhere.

import (
	"maps"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
)

// parseFreeBSD combines the listings (after is "procstat -ab" run again). They look like this:
//
//	procstat -ab:  PID COMM OSREL PATH
//	procstat -av:  PID START END PRT RES PRES REF SHD FLAG TP PATH
//	sockstat:      USER COMMAND PID FD PROTO LOCAL FOREIGN
//
// sockets are the listening TCP sockets ("sockstat -l -P tcp"), datagrams
// the UDP ones ("sockstat -l -P udp").
func parseFreeBSD(programs, mappings, after, sockets, datagrams string, self int) Result {
	return parseFreeBSDWithArguments(programs, mappings, after, sockets, datagrams, "", nil, nil, self)
}

// parseFreeBSDWithArguments is parseFreeBSD that also tells Java web servers
// apart. arguments is "procstat -ac" (PID COMM ARGS, the arguments joined by
// spaces), read only for a Java program that listens. readJar gives the
// classes a jar's manifest starts from, and describe fills in the
// run-time settings (describeFreeBSD); either may be nil.
func parseFreeBSDWithArguments(programs, mappings, after, sockets, datagrams, arguments string, readJar func(file string) []string, describe func(pid int, process *Process, arguments []string), self int) Result {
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

	ports, addresses, commands := sockstatPorts(sockets, false)
	udpPorts, _, udpCommands := sockstatPorts(datagrams, true)
	maps.Copy(commands, udpCommands)

	argumentsOf := freebsdArguments(arguments)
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
		process := Process{
			Program: strings.Join(fields[3:], " "), Files: files[pid], Ports: ports[pid], Addresses: addresses[pid], UDPPorts: udpPorts[pid]}
		if strings.HasPrefix(path.Base(process.Program), "java") {
			process.Application, process.Home = javaFromArguments(argumentsOf[pid], readJar)
			name := nameJavaProgram(argumentsOf[pid], process.Application, process.Home, sameFile)
			process.JavaName, process.JavaNameFrom, process.JavaPath = name.name, name.source, name.path
		}
		if describe != nil {
			describe(pid, &process, append([]string{process.Program}, tail(argumentsOf[pid])...))
		}
		result.Processes = append(result.Processes, process)
		delete(commands, pid) // its ports are listed
	}
	// sockstat shows every user's sockets, though procstat may not show the
	// program, so what is left still has a name and ports.
	delete(commands, self)
	for _, pid := range slices.Sorted(maps.Keys(commands)) {
		result.Unread = append(result.Unread, Process{Program: commands[pid], Ports: ports[pid], Addresses: addresses[pid], UDPPorts: udpPorts[pid]})
	}
	return result
}

// tail gives a command line without the program.
func tail(arguments []string) []string {
	if len(arguments) == 0 {
		return nil
	}
	return arguments[1:]
}

// freebsdEphemeral is where FreeBSD's default settings begin the ports it
// picks a sending port from (net.inet.ip.portrange.hifirst, 49152 to
// 65535): a UDP socket there is a client's, not a server's.
const freebsdEphemeral = 49152

// sockstatPorts reads a sockstat listing into each process's ports (by
// process number), the address to reach each at (see noteAddress), and each
// process's command name. Sockets on loopback are left out. For UDP, which
// has no listening state, only a socket connected to nothing ("*:*") counts,
// and not one in the ephemeral range.
func sockstatPorts(text string, udp bool) (ports map[int][]int, addresses map[int]map[int]string, commands map[int]string) {
	ports, addresses, commands = map[int][]int{}, map[int]map[int]string{}, map[int]string{}
	for _, line := range strings.Split(text, "\n") {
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
		if udp && ((len(fields) > 6 && fields[6] != "*:*") || port >= freebsdEphemeral) {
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
	return ports, addresses, commands
}

// freebsdArguments reads "procstat -ac" into each process's arguments. A
// line is the process number, its command name and its arguments joined by
// spaces (the system does not say where one ends), so a name with a space in
// it is split. Kernel threads have "-".
func freebsdArguments(text string) map[int][]string {
	result := map[int][]string{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if pid, err := strconv.Atoi(fields[0]); err == nil {
			result[pid] = fields[2:]
		}
	}
	return result
}

// javaFromArguments says which Java server a program is, as javaApplication
// does, and falls back on the manifest of a jar named by a full path.
func javaFromArguments(args []string, readJar func(file string) []string) (application, home string) {
	if application, home = javaApplication(args); application != "" || readJar == nil {
		return application, home
	}
	if jar := jarArgument(args); strings.HasPrefix(jar, "/") {
		application, home = applicationOfClasses(readJar(path.Clean(jar)))
		if home == "" && startsFromJar(application) {
			home = jarHome(application, args, "")
		}
		return application, home
	}
	return "", ""
}
