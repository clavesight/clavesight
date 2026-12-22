// Package processreport is the list of the programs running on a machine,
// with the files each has loaded and the TCP and UDP ports it listens on. The host
// package running reads it; it is defined here so that looking at the list
// does not need the code that reads it.
package processreport

// Process is one running program.
type Process struct {
	Program string   // the program file's full path
	Files   []string // the files it has loaded (not always the program itself)

	// Replaced lists files it has loaded that have since been replaced or
	// removed on disk (by an update): it runs the old copy until restarted.
	// Linux only.
	Replaced []string

	// ReplacedCopies says, for each file in Replaced, a path from which the
	// copy it is still running can be read, if the system offers one
	// (Linux's /proc/<pid>/map_files, which only root can open).
	ReplacedCopies map[string]string

	// Application names the kind of server a Java program is ("Tomcat"),
	// told from its command line, and Home is the folder its configuration
	// is under (Tomcat's catalina.base). "" if it is not a server clavesight
	// knows. The command line itself is never kept: it can hold passwords.
	Application string
	Home        string

	// JavaName is what a person would call a Java program ("Apache Kafka",
	// "payroll-service"), for every Java program, not only the servers
	// Application knows; JavaNameFrom says where it came from (the
	// NameFrom... constants of the running package) and JavaPath is the file
	// or folder that gave it. "" if the program is not Java.
	JavaName, JavaNameFrom, JavaPath string

	// GODEBUG is the GODEBUG setting in the environment of a program written
	// in Go ("tlsmlkem=1,tls10server=1"), "" if it has none or it could not
	// be read. It is the only part of the environment that is
	// read, and only for Go programs: the environment can hold passwords,
	// so nothing else is kept, and what is kept is cut to well-formed
	// "name=value" settings (see the running package).
	GODEBUG string

	// OpenSSLConf is the OPENSSL_CONF of a program that uses OpenSSL, ""
	// if it has none.
	OpenSSLConf string

	// JavaNamedGroups and JavaSecurityFile are a Java program's
	// -Djdk.tls.namedGroups and -Djava.security.properties, and
	// JavaSecurityReplaces says the file replaces java.security ("==").
	JavaNamedGroups      string
	JavaSecurityFile     string
	JavaSecurityReplaces bool

	// EnvironmentUnread means the program has settings to look for and its
	// environment could not be opened, so that their being empty says
	// nothing.
	EnvironmentUnread bool

	// Ports are the TCP ports it listens on for other machines (not those
	// listening only on 127.0.0.1 or ::1).
	Ports []int

	// Addresses gives, for each of those ports, an address this machine can
	// connect to it at: the loopback address for a port open on every
	// address.
	Addresses map[int]string

	// UDPPorts are the UDP ports it receives on from other machines (not
	// those on 127.0.0.1 or ::1, and not the system's ephemeral ports,
	// which a program takes only to send from). There is no connection to
	// accept, so a socket bound to a port and not connected counts.
	UDPPorts []int
}

// UnknownProgram stands for the program of a listening port whose owner
// could not be told.
const UnknownProgram = "unknown program"

// Result is what could be seen.
type Result struct {
	Processes []Process

	// Unread lists what listens on a port but is not in Processes, because
	// its files could not be read, so that the port is still reported. Only
	// Program, Ports and Addresses are set. Program is a name without a
	// folder, or UnknownProgram where the system does not say which process
	// a port belongs to (Linux, without root).
	Unread []Process

	// KernelPorts are the ports Windows itself listens on (HTTP.sys, which
	// IIS and others use, is in the kernel's "System" process 4, which is
	// not a program and so not in Processes).
	KernelPorts []int
	// KernelAddresses is Process.Addresses for the kernel's ports.
	KernelAddresses map[int]string

	// Hidden counts processes whose files could not be read, normally
	// because the scan was not run as root or administrator.
	Hidden int

	// Protected counts Windows' protected processes, which not even an
	// administrator may read.
	Protected int

	// DebugPrivilegeOff means Windows was asked as an administrator without
	// the debug privilege switched on, so that processes it would have shown
	// are counted in Hidden.
	DebugPrivilegeOff bool

	// Refused names the program files (without their folders) of the
	// processes counted in Hidden and Protected, where the system says
	// (Windows).
	Refused []string

	// Containers counts processes with their own filesystem (containers,
	// and similar). Their paths mean different files, so they are left out.
	Containers int
}
