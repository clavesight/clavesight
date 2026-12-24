// Package opensslsettings reads OpenSSL's configuration files into the report, for
// the subject of the same name: those of images and containers (containers.go), and
// those that running programs were started with (started.go, and node.go for the
// part of one that Node.js reads). This machine's own openssl.cnf is read with the
// libraries.
package opensslsettings

import "github.com/clavesight/clavesight/internal/subject"

// Collector reads the configuration files. It holds nothing.
type Collector struct{}

var (
	_ subject.Collecting = Collector{}
	_ subject.Started    = Collector{}
)
