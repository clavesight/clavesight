package hostreport

import (
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// How a part is used.
const (
	UseListening = "listening"
	UseRunning   = "running"
	UseLinked    = "linked"
	UseNotSeen   = "not seen"

	// Of a server that was not running: whether the machine starts it by itself.
	// Both count towards the answer. One that is set to start is also as good
	// as in use (see readiness.Overall).
	UseSetToStart  = "set to start"
	UseSwitchedOff = "switched off"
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
	JavaPrograms []javareport.Program `json:"java_programs"`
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

// IdleServer is Idle for a server, with whether it is set to start.
func (r *RunningPrograms) IdleServer(use string) string {
	if use == UseSetToStart {
		return r.Idle() + ", but set to start"
	}
	return r.Idle() + ", and not set to start"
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
	softwarereport.LibraryEvidence

	// Capabilities are worked out, as those of a Library are.
	Capabilities []string `json:"-"`
}
