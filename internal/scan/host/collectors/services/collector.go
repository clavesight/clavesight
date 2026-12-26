// Package services chooses which of the machine's listening ports are connected to,
// and as what protocol, for the services subject (package subject/services). The
// connecting itself is done by hostscan/services.go, and the subject says what to make
// of the answers.
//
// Only a port or a program that clavesight knows to speak TLS is connected
// to: probes sent to an unknown program could upset it. Every other port is
// listed as not checked. SSH is left out altogether, as the OpenSSH settings
// answer for it.
package services

import (
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/tlsport"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
	"github.com/clavesight/clavesight/internal/subject"
)

const (
	protocolAuto = "auto" // look at what the server says (scanner.ProtocolAuto)
	protocolTLS  = "tls"

	// windowsKernel is the program name given to ports Windows itself
	// listens on (HTTP.sys, which IIS and others use).
	windowsKernel = "System"
)

// Why a port is not connected to.
const (
	notRecognised = "neither the port nor the program is one Clavesight knows to speak TLS"
	plainHTTP     = "port 80 is for plain HTTP"
	wouldBeBanned = "MySQL and MariaDB block an address after broken-off connections, so one that does not listen on loopback is not connected to"
	mayBeBanned   = "MySQL and MariaDB block an address after broken-off connections, and this port may lead to one in a container or on another machine"

	mySQLPort = 3306
)

// portProtocols says what is spoken on well-known ports.
var portProtocols = func() map[int]string {
	// Plain text first, then TLS.
	ports := map[int]string{}
	for _, protocol := range starttls.Protocols() {
		for _, port := range protocol.Ports {
			ports[port] = protocol.Name
		}
	}
	for _, port := range tlsport.Connected() { // TLS from the first byte
		ports[port] = protocolTLS
	}
	return ports
}()

// tlsPrograms are programs whose other ports are worth looking at, with
// what each is taken to speak there.
var tlsPrograms = map[string]string{
	"httpd-prefork": protocolAuto, "httpd-worker": protocolAuto, "httpd-event": protocolAuto, // SUSE's Apache
	"nginx": protocolAuto, "httpd": protocolAuto, "apache2": protocolAuto, "lighttpd": protocolAuto,
	"caddy": protocolAuto, "traefik": protocolAuto, "envoy": protocolAuto, "haproxy": protocolAuto,
	"dovecot": protocolAuto, "exim": protocolAuto, "exim4": protocolAuto, "slapd": protocolAuto,
	"proftpd": protocolAuto, "vsftpd": protocolAuto, "pure-ftpd": protocolAuto,
	"mysqld": protocolAuto, "mariadbd": protocolAuto, "postgres": starttls.Postgres,
}

// Collector chooses the ports. It holds nothing.
type Collector struct{}

var _ subject.Probing = Collector{}

// listener is one port and the programs listening on it.
type listener struct {
	application, home string // the kind of Java server, if told
	address           string
	programs          []string // their file names, as the running programs report them
	paths             []string
}

// Targets lists the listening ports, saying which to connect to and how.
func (Collector) Targets(processes processreport.Result) []subject.ProbeTarget {
	ports := map[int]*listener{}
	add := func(port int, address, program, path, application, home string) {
		l := ports[port]
		if l == nil {
			l = &listener{address: address}
			ports[port] = l
		}
		// An IPv4 address is preferred, and then the lower one, so that
		// the choice is the same whatever order the programs come in.
		if better(address, l.address) {
			l.address = address
		}
		if application != "" {
			l.application, l.home = application, home
		}
		if !slices.Contains(l.programs, program) {
			l.programs = append(l.programs, program)
			l.paths = append(l.paths, path)
		}
	}
	// A process that could not be read still has a name and ports.
	for _, process := range slices.Concat(processes.Processes, processes.Unread) {
		for _, port := range process.Ports {
			add(port, process.Addresses[port], filepath.Base(process.Program), process.Program, process.Application, process.Home)
		}
	}
	for _, port := range processes.KernelPorts {
		add(port, processes.KernelAddresses[port], windowsKernel, windowsKernel, "", "")
	}

	numbers := []int{}
	for port := range ports {
		numbers = append(numbers, port)
	}
	sort.Ints(numbers)
	targets := []subject.ProbeTarget{}
	for _, port := range numbers {
		l := ports[port]
		if port == 22 || slices.ContainsFunc(l.programs, isSSHServer) {
			continue
		}
		address := l.address
		if address == "" {
			address = "127.0.0.1"
		}
		sort.Strings(l.programs)
		target := subject.ProbeTarget{Home: l.home, ReportService: servicereport.Service{
			Port: port, Transport: netreport.TransportTCP, Address: address, Programs: l.programs, Application: l.application}}
		// Its own server on loopback is safe to probe (see isMySQL).
		target.IsMySQLServer = slices.ContainsFunc(l.programs, isMySQL) && net.ParseIP(address).IsLoopback()
		switch protocol, known := portProtocols[port]; {
		case port == 80:
			target.NotChecked = plainHTTP
		case port == mySQLPort && !slices.ContainsFunc(l.programs, isMySQL):
			target.NotChecked = mayBeBanned
		case slices.ContainsFunc(l.programs, isMySQL) && !net.ParseIP(address).IsLoopback():
			// A server open on every address is reached on loopback,
			// which it does not count.
			target.NotChecked = wouldBeBanned
		case known:
			target.Protocol = protocol
		case l.application != "":
			// A Java program known to be a web server, not any Java program:
			// the others (Kafka's, JMX's) are left alone.
			target.Protocol = protocolAuto
		default:
			if target.Protocol = programProtocol(l.paths); target.Protocol == "" {
				target.NotChecked = notRecognised
			}
		}
		targets = append(targets, target)
	}
	return targets
}

// isMySQL says whether a program is the MySQL or MariaDB server. They shut
// out an address after enough connections that stop short, as a probe's do
// ("Host is blocked because of many connection errors"), but never count
// connections from loopback.
//
// On MySQL's port any other program is left alone, even on loopback: it may
// pass connections on (docker-proxy does, for a container's published port),
// and the server then counts them against this machine's address. Two scans
// blocked a machine from its own database that way (tried with MariaDB
// 12.3.4 in Docker with its host cache on).
func isMySQL(program string) bool {
	name := programName(program)
	return name == "mysqld" || name == "mariadbd"
}

// better says whether address is to be used rather than old.
func better(address, old string) bool {
	if address == "" || old == "" {
		return address != ""
	}
	six, oldSix := strings.Contains(address, ":"), strings.Contains(old, ":")
	if six != oldSix {
		return oldSix
	}
	return address < old
}

// programName is a program's name without its folder or ".exe", in lower
// case.
func programName(program string) string {
	return strings.TrimSuffix(strings.ToLower(filepath.Base(program)), ".exe")
}

func isSSHServer(program string) bool {
	name := programName(program)
	return name == "sshd" || name == "sshd-session"
}

// programProtocol says what the programs are taken to speak on a port that
// is not a well-known one; "" if none of them is known.
func programProtocol(paths []string) string {
	for _, path := range paths {
		// Postfix's listening program is called just "master".
		if programName(path) == "master" && strings.Contains(path, "postfix") {
			return protocolAuto
		}
		if protocol, found := tlsPrograms[programName(path)]; found {
			return protocol
		}
	}
	return ""
}
