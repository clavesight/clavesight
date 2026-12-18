package libraries

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
)

// A copy without TLS is known by its field, and in a record from before the
// field, by its description.
func TestWithoutTLS(t *testing.T) {
	for _, c := range []struct {
		library hostreport.Library
		want    bool
	}{
		{hostreport.Library{NoTLS: true, Description: "any wording"}, true},
		{hostreport.Library{Description: libfiles.InsideNoTLS}, true},
		{hostreport.Library{Description: libfiles.WithoutLibssl}, true},
		{hostreport.Library{Description: libfiles.InsideProgram}, false},
		{hostreport.Library{}, false},
	} {
		if got := withoutTLS(c.library); got != c.want {
			t.Errorf("%+v: %v", c.library, got)
		}
	}
}
