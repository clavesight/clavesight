package goprog

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
)

// The Go version and GODEBUG settings come from a program's own file.
func FuzzBuildSettings(f *testing.F) {
	f.Add("go1.24.4", "tlsmlkem=0,x509sha1=1")
	f.Add("go1.22.5 X:boringcrypto", "tlskyber=0")
	f.Add("devel go1.", "=,,a=b=c")
	f.Fuzz(func(t *testing.T, goVersion, godebug string) {
		values := parseGODEBUG(godebug)
		if version, ok := catalogue.GoVersion(goVersion); ok {
			checks(version, values, "")
		}
	})
}

// Any GODEBUG a running copy has, however odd, can be applied.
func FuzzRunningSettings(f *testing.F) {
	f.Add("tlsmlkem=0", "tlsmlkem=1", "go1.25.3")
	f.Add("", "=,,a=b=c", "devel go1.")
	f.Fuzz(func(t *testing.T, defaults, environment, goVersion string) {
		g := goreport.Program{GoVersion: goVersion, UsesTLS: true, DefaultGODEBUG: defaults}
		g.RunningWithout = true
		if environment != "" {
			g.RunningGODEBUG = []string{environment}
		}
		answer(&g, g.OpenSSL)
		if _, known := catalogue.GoVersion(goVersion); known != (len(g.Primitives) == 1) {
			t.Errorf("primitives %v", g.Primitives)
		}
	})
}
