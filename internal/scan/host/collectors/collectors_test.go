package collectors

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// nothingToRead are the subjects whose facts other parts of the scan put in the
// report: the packages, the version of macOS, the running programs.
var nothingToRead = []string{"packages", "tls-stacks", "ssh-stacks", "macos-tls", "nodejs", "services"}

// TestEverySubjectIsRead: a subject whose collector was left out of the table
// would find nothing, without an error.
func TestEverySubjectIsRead(t *testing.T) {
	names := map[string]bool{}
	for _, host := range list.All().Hosts {
		names[host.Name()] = true
		if _, reads := For(host); reads == slices.Contains(nothingToRead, host.Name()) {
			t.Errorf("%s: something reads for it: %v", host.Name(), reads)
		}
		if _, itself := host.(subject.Collecting); itself && bySubject[host.Name()] != nil {
			t.Errorf("%s has a collector, but still reads for itself as well", host.Name())
		}
	}
	for _, finder := range list.All().Finders {
		if names[finder.Name()] {
			t.Errorf("%s is the name of a host subject and of a finder, which share the table", finder.Name())
		}
		names[finder.Name()] = true
	}
	for name := range bySubject {
		if !names[name] {
			t.Errorf("there is a collector for %q, which is not a host subject or a finder", name)
		}
	}
}
