package goprog

import "testing"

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
