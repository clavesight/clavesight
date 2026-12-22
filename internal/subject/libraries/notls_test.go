package libraries

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
)

// A copy without TLS is known by its field, and in a record from before the
// field, by its description.
func TestWithoutTLS(t *testing.T) {
	for _, c := range []struct {
		library softwarereport.Library
		want    bool
	}{
		{softwarereport.Library{NoTLS: true, Description: "any wording"}, true},
		{softwarereport.Library{Description: libfiles.InsideNoTLS}, true},
		{softwarereport.Library{Description: libfiles.WithoutLibssl}, true},
		{softwarereport.Library{Description: libfiles.InsideProgram}, false},
		{softwarereport.Library{}, false},
	} {
		if got := withoutTLS(c.library); got != c.want {
			t.Errorf("%+v: %v", c.library, got)
		}
	}
}
