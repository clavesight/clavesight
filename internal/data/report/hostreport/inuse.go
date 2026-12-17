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
	Hidden     int `json:"hidden"`               // could not be read
	Protected  int `json:"protected,omitempty"`  // Windows protected processes
	Containers int `json:"containers,omitempty"` // in containers, left out

	// Complete is true if everything could be seen, so "not seen" means
	// something.
	Complete bool `json:"complete"`

	// Replaced lists cryptography libraries replaced on disk that programs
	// still run the old copy of.
	Replaced []ReplacedLibrary `json:"replaced"`
}

// Idle says in words that something was not found running: "not running"
// when every program could be seen, and otherwise only "not seen", as it
// may be running where the scan could not look.
func (r *RunningPrograms) Idle() string {
	if r != nil && !r.Complete {
		return "not seen"
	}
	return "not running"
}

// ReplacedLibrary is an updated library whose old copy is still loaded.
type ReplacedLibrary struct {
	Path     string   `json:"path"`
	Programs []string `json:"programs"` // restart these
	Ports    []int    `json:"ports,omitempty"`
	UDPPorts []int    `json:"udp_ports,omitempty"`

	// What the running copy holds, where it could still be read from the
	// programs' memory; Name is "" where it could not.
	Name         string   `json:"name,omitempty"`
	Version      string   `json:"version,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}
