package dotnetprog

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
)

func TestFramework(t *testing.T) {
	// A made-up file holding the attribute text.
	target, _ := framework([]byte("xx.NETFramework,Version=v4.6.2\x00yy"))
	if target != "4.6.2" {
		t.Errorf("target = %q", target)
	}
	if target, _ = framework([]byte(".NETCoreApp,Version=v8.0")); target != "" {
		t.Errorf(".NET program read as Framework: %q", target)
	}
	// No attribute: the metadata header names the runtime.
	header := append([]byte("BSJB"), make([]byte, 8)...)
	header = binary.LittleEndian.AppendUint32(header, 12)
	header = append(header, []byte("v2.0.50727\x00\x00")...)
	if target, runtime := framework(header); target != "3.5 or older" || runtime != "v2.0.50727" {
		t.Errorf("old program: %q %q", target, runtime)
	}
}

func TestConfigSwitches(t *testing.T) {
	const system, strong = "Switch.System.Net.DontEnableSystemDefaultTlsVersions", "Switch.System.Net.DontEnableSchUseStrongCrypto"
	for value, want := range map[string]string{
		"Switch.Other=1;" + system + "=false": "1/", system + "=true": "0/", strong + "=false": "/1",
		" " + strings.ToUpper(system) + " = TRUE ; " + strong + "=true": "0/0", system + "=maybe": "/", system: "/", "": "/",
	} {
		config := `<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8"/></startup><runtime><AppContextSwitchOverrides value="` + value + `"/></runtime></configuration>`
		if a, b := configSwitches([]byte(config)); a+"/"+b != want {
			t.Errorf("%q: %s/%s, want %s", value, a, b, want)
		}
	}
	// .NET reads any encoding, whatever Go's own reader makes of it.
	if a, _ := configSwitches([]byte(`<?xml version="1.0" encoding="windows-1252"?><configuration><runtime><AppContextSwitchOverrides value="` + system + `=true"/></runtime></configuration>`)); a != "0" {
		t.Errorf("another encoding: %q", a)
	}
	if a, b := configSwitches([]byte("<configuration>")); a+b != "" {
		t.Errorf("damaged: %q %q", a, b)
	}
}

// What programs really did (2026-12-23): each was built for a version, run with
// these switches, and connected to Clavesight, which saw whether it offered TLS
// 1.3. The machines had .NET Framework 4.8.1 (Server 2028), 4.8 (Server 2022)
// and 4.7.2 (Server 2019), and neither registry value.
func TestAsWindowsDoes(t *testing.T) {
	for _, test := range []struct {
		builtFor, systemDefault, strong string
		tls13, tls13With472             bool // as offered, or listed by ServicePointManager
	}{
		{"4.0", "", "", false, false},
		{"4.5", "", "", false, false},
		{"4.5.2", "", "", false, false},
		{"4.5", "", "1", true, false},
		{"4.5", "0", "", false, false},
		{"4.5", "1", "", true, true},
		{"4.6", "", "", true, false},
		{"4.6.2", "", "", true, false},
		{"4.6.2", "", "0", false, false},
		{"4.7", "", "", true, true},
		{"4.8", "", "", true, true},
		{"4.8", "", "0", true, true},
		{"4.8", "0", "", true, false},
		{"4.8", "0", "0", false, false},
	} {
		p := Program{Target: test.builtFor, SystemDefault: test.systemDefault, StrongCrypto: test.strong}
		for installed, want := range map[string]bool{"4.8.1": test.tls13, "4.8": test.tls13, "4.7.2": test.tls13With472} {
			machine := &dotnetreport.Framework{Version: installed, Settings: []dotnetreport.Setting{{Runtime: "v4.0.30319"}, {Runtime: "v2.0.50727"}}}
			if below, why := p.StaysBelowTLS13(machine); below == want || (why != "") != below {
				t.Errorf("%+v with %s: below TLS 1.3 %v (%s)", p, installed, below, why)
			}
		}
	}
}

// The machine's settings count where the program has none, and the words say
// what to change.
func TestMachineSettings(t *testing.T) {
	const neither = ", and neither `SystemDefaultTlsVersions` nor `SchUseStrongCrypto` is 1"
	setting := func(systemDefault, strong string) dotnetreport.Setting {
		return dotnetreport.Setting{Runtime: "v4.0.30319", SystemDefaultTLSVersions: systemDefault, SchUseStrongCrypto: strong}
	}
	for name, test := range map[string]struct {
		program   Program
		installed string
		settings  []dotnetreport.Setting
		want      string
	}{
		"not set":                      {Program{Target: "4.5"}, "4.8", []dotnetreport.Setting{setting("", "")}, "built for .NET Framework 4.5" + neither},
		"no .NET read":                 {Program{Target: "4.6"}, "", nil, "built for .NET Framework 4.6, and `SystemDefaultTlsVersions` is not 1"},
		"before 4.8":                   {Program{Target: "4.6"}, "4.7.2", []dotnetreport.Setting{setting("", "1")}, "built for .NET Framework 4.6, and `SystemDefaultTlsVersions` is not 1"},
		"Windows chooses":              {Program{Target: "3.5 or older"}, "4.8", []dotnetreport.Setting{setting("1", ""), setting("1", "")}, ""},
		"strong":                       {Program{Target: "4.5"}, "4.8", []dotnetreport.Setting{setting("", "1")}, ""},
		"only for 64-bit":              {Program{Target: "4.5"}, "4.8", []dotnetreport.Setting{setting("1", ""), setting("", "")}, "built for .NET Framework 4.5" + neither},
		"both off":                     {Program{Target: "4.6"}, "4.8", []dotnetreport.Setting{setting("0", "0")}, "built for .NET Framework 4.6" + neither},
		"both off, a new program":      {Program{Target: "4.8"}, "4.8", []dotnetreport.Setting{setting("0", "0")}, ""}, // the framework's own part says so
		"switched off by .config":      {Program{Target: "4.8", SystemDefault: "0"}, "4.8", []dotnetreport.Setting{setting("", "0")}, "its .config switches TLS 1.3 off"},
		".config where nothing is set": {Program{Target: "4.5", SystemDefault: "1"}, "4.8", []dotnetreport.Setting{setting("", "0")}, ""},
		".config against a machine":    {Program{Target: "4.5", SystemDefault: "1"}, "4.8", []dotnetreport.Setting{setting("0", "0")}, "built for .NET Framework 4.5" + neither},
		"a switch for every program":   {Program{Target: "4.5"}, "4.8", []dotnetreport.Setting{{Runtime: "v4.0.30319", AppContextSystemDefault: "1"}}, ""},
		".config against that":         {Program{Target: "4.5", SystemDefault: "0"}, "4.8", []dotnetreport.Setting{{Runtime: "v4.0.30319", AppContextSystemDefault: "1"}}, "its .config switches TLS 1.3 off"},
		"a version not read":           {Program{Target: "x"}, "4.8", nil, ""},
	} {
		machine := &dotnetreport.Framework{Version: test.installed, Settings: test.settings}
		if test.installed == "" {
			machine = nil
		}
		if _, why := test.program.StaysBelowTLS13(machine); why != test.want {
			t.Errorf("%s: %q, want %q", name, why, test.want)
		}
	}
}
