package readiness

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// A copy in a container's image is never "not in use", as containers are not looked into,
// wherever the engine keeps its files.
func TestUseInContainerStorage(t *testing.T) {
	report := &hostreport.Report{Running: &hostreport.RunningPrograms{}}
	for file, want := range map[string]string{
		"/usr/lib/libssl.so.3":                              hostreport.UseNotSeen,
		"/var/lib/docker/volumes/a/_data/libssl.so.3":       "",
		"/srv/disk2/overlay2/ab/diff/usr/lib/libssl.so.3":   "",
		"/data/storage/overlay/ab/diff/usr/lib/libssl.so.3": "",
	} {
		part := subject.StackPart{}
		part.File = file
		if got := ApplyUse(subject.Set{}, report, []subject.StackPart{part}); len(got) != 1 || got[0].Use != want {
			t.Errorf("%s: %+v", file, got)
		}
	}
}
