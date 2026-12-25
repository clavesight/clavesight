package gnutlsreport

// InContainers is the settings file that GnuTLS reads for its system's own in images,
// or in one container that has another than its image: mounted over it, or changed there.
type InContainers struct {
	// Path is the file, all links followed: on this machine for an image's, and its place
	// in the container for a container's.
	Path string `json:"path"`

	// Images are the images whose GnuTLS reads the file, each told by its layers. None for
	// a container's.
	Images [][]string `json:"images"`

	// Container names the container ("Docker container web"), "" for a file of images.
	Container string `json:"container,omitempty"`

	// Libraries are the copies of GnuTLS in that container, by their path on this machine.
	Libraries []string `json:"libraries"`

	// Programs are those seen running in the container with GnuTLS loaded.
	Programs []string `json:"programs"`

	// These are as in Config.
	Read          bool     `json:"read"`
	Settings      []string `json:"settings"`
	SystemDefault bool     `json:"system_default"`
}
