package hostreport

// How a part is used.
const (
	UseListening = "listening"
	UseRunning   = "running"
	UseLinked    = "linked"
	UseNotSeen   = "not seen"
)

// RunningPrograms says how much of what is running could be seen.
type RunningPrograms struct {
	Seen       int `json:"seen"`
	Hidden     int `json:"hidden"`     // could not be read
	Protected  int `json:"protected"`  // Windows protected processes
	Containers int `json:"containers"` // in containers, left out

	// DebugPrivilegeOff is true if Windows was scanned as administrator
	// without the debug privilege switched on (see --debug-privilege), so
	// that many processes could not be read.
	DebugPrivilegeOff bool `json:"debug_privilege_off"`

	// Complete is true if everything could be seen, so "not seen" means
	// something.
	Complete bool `json:"complete"`

	// Replaced lists cryptography libraries replaced on disk that programs
	// still run the old copy of.
	Replaced []ReplacedLibrary `json:"replaced"`

	// JavaPrograms are the Java programs that were running, each named as a
	// person would (see running.nameJavaProgram) and the Java installation
	// it ran on. Several processes of one program are one entry.
	JavaPrograms []JavaProgram `json:"java_programs"`
}

// JavaProgram is a Java program that was running.
type JavaProgram struct {
	// Name is what the program is called ("Apache Kafka"), NameFrom where
	// that came from ("known server", "jar manifest", "jar file name" or
	// "main class"), and Path the file or folder that gave it: the jar, or a
	// server's home folder. Path may be "".
	Name     string `json:"name"`
	NameFrom string `json:"name_from"`
	Path     string `json:"path,omitempty"`
	// Installation is the Java installation (folder) it ran on, "" if that
	// is not one the scan found. Its answer is the program's.
	Installation string `json:"installation,omitempty"`
	// Ports are the TCP ports it listens on, and Processes how many
	// processes of it ran.
	Ports     []int `json:"ports"`
	Processes int   `json:"processes"`
}

// Idle says in words that something was not found running: "not running"
// when every program could be seen, and otherwise only "not seen running", as it
// may be running where the scan could not look.
func (r *RunningPrograms) Idle() string {
	if r != nil && !r.Complete {
		return "not seen running"
	}
	return "not running"
}

// NoUser says the same of a library, which does not run itself: the programs
// that load it do.
func (r *RunningPrograms) NoUser() string {
	if r != nil && !r.Complete {
		return "no running program was seen using it"
	}
	return "no running program uses it"
}

// What the IN USE BY cell of a library says after NoUser: that installed
// software links to it (named after it), that none was found, or that the
// disk was not searched fully enough to say. The web page explains each behind
// a "?" button.
const (
	LinkedPhrase         = ", but installed software links to it: "
	NoLinkedPhrase       = ", and no installed software was found that links to it"
	PartlySearchedPhrase = ", and the disk was not fully searched, so installed software may link to it"
)

// ReplacedLibrary is an updated library whose old copy is still loaded.
type ReplacedLibrary struct {
	Path     string   `json:"path"`
	Programs []string `json:"programs"` // restart these
	Ports    []int    `json:"ports"`
	UDPPorts []int    `json:"udp_ports"`

	// ProgramPorts says which program listens on which of those ports (see
	// FileUse).
	ProgramPorts []ProgramPorts `json:"program_ports,omitempty"`

	// What the running copy holds, where it could still be read from the
	// programs' memory; Name is "" where it could not.
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	LibraryEvidence

	// Capabilities are worked out, as those of a Library are.
	Capabilities []string `json:"-"`
}
