package dotnetprog

// Fuzz tests: they feed the reading of .NET Framework programs and their
// .config files with random changes of real-shaped ones, to find input that
// makes it crash (a "panic"), hang or use too much memory. The host scan
// reads such files from anywhere on the machine, and anyone who can write a
// file there decides what is in it.
//
// "go test" runs each fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./internal/subject/dotnetprog -run '^$' -fuzz '^FuzzProgram$' -fuzztime 5m

import "testing"

// FuzzProgram checks the search of a program file for the .NET version it
// was built for and the runtime it asks for.
func FuzzProgram(f *testing.F) {
	f.Add([]byte("xx.NETFramework,Version=v4.6.2\x00yy"))
	f.Add([]byte("BSJB\x01\x00\x01\x00\x00\x00\x00\x00\x0c\x00\x00\x00v2.0.50727\x00\x00"))
	f.Fuzz(func(t *testing.T, contents []byte) {
		framework(contents)
		metadataVersion(contents)
	})
}

// FuzzConfig checks the reading of a program's .config file.
func FuzzConfig(f *testing.F) {
	f.Add([]byte(`<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.5"/></startup>
<runtime><AppContextSwitchOverrides value="Switch.Other=1;Switch.System.Net.DontEnableSystemDefaultTlsVersions=false"/></runtime></configuration>`))
	f.Fuzz(func(t *testing.T, config []byte) {
		configTarget(config)
		configSwitch(config)
	})
}
