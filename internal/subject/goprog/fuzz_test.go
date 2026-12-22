package goprog

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// The Go version and GODEBUG settings come from a program's own file.
func FuzzBuildSettings(f *testing.F) {
	f.Add("go1.24.4", "tlsmlkem=0,x509sha1=1")
	f.Add("go1.22.5 X:boringcrypto", "tlskyber=0")
	f.Add("devel go1.", "=,,a=b=c")
	f.Fuzz(func(t *testing.T, goVersion, godebug string) {
		values := parseGODEBUG(godebug)
		if version, ok := minorVersion(goVersion); ok {
			postQuantum(version, values)
			checks(version, values)
		}
	})
}

// Any GODEBUG a running copy has, however odd, can be applied.
func FuzzApplyRunning(f *testing.F) {
	f.Add("tlsmlkem=0", "tlsmlkem=1", "go1.25.3")
	f.Add("", "=,,a=b=c", "devel go1.")
	f.Fuzz(func(t *testing.T, defaults, environment, goVersion string) {
		g := hostreport.GoProgram{GoVersion: goVersion, UsesTLS: true, DefaultGODEBUG: defaults, Primitives: []string{primitiveNoPQ}}
		ApplyRunning(&g, []string{environment, ""})
		if len(g.Primitives) != 1 {
			t.Errorf("primitives %v", g.Primitives)
		}
	})
}
