package hostscan

// A scan of a whole machine can take minutes, mostly in the disk search, and
// someone waiting needs to see that it is working. The scan says how far it
// has got; what is shown, if anything, is for its caller to decide.

// Progress hears how far a scan has got. Scan calls it from the goroutine it
// was called on, and the calls must be quick: File is called for every file
// on the machine.
type Progress interface {
	// Stage says that a part of the scan is beginning. name says what the
	// part does, for a person to read ("Searching the disks").
	Stage(name string)
	// File says that the disk search has reached another file.
	File()
}

// noProgress is used when nobody asked to hear.
type noProgress struct{}

func (noProgress) Stage(string) {}
func (noProgress) File()        {}

// progress gives whom to tell: never nil.
func (o Options) progress() Progress {
	if o.Progress == nil {
		return noProgress{}
	}
	return o.Progress
}
