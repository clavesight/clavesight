package dotnetprog

import (
	"encoding/binary"
	"testing"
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

func TestOld(t *testing.T) {
	for target, want := range map[string]bool{"3.5 or older": true, "4.0": true, "4.5": true, "4.6.2": true, "4.7": false, "4.7.2": false, "4.8": false, "4.8.1": false, "": false} {
		if Old(target) != want {
			t.Errorf("Old(%q) = %v", target, !want)
		}
	}
}

func TestConfig(t *testing.T) {
	config := []byte(`<configuration><startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.5"/></startup>
<runtime><AppContextSwitchOverrides value="Switch.Other=1;Switch.System.Net.DontEnableSystemDefaultTlsVersions=false"/></runtime></configuration>`)
	if configTarget(config) != "4.5" || configSwitch(config) != "on" {
		t.Errorf("config read as %q %q", configTarget(config), configSwitch(config))
	}
	p := Program{Target: "4.5", ConfigSwitch: configSwitch(config)}
	if below, _ := p.StaysBelowTLS13(false); below {
		t.Errorf("a .config that turns the system's versions on was ignored")
	}
	if below, _ := (Program{Target: "4.6.2"}).StaysBelowTLS13(false); !below {
		t.Errorf("4.6.2 with no registry value should stay below TLS 1.3")
	}
	if below, _ := (Program{Target: "4.6.2"}).StaysBelowTLS13(true); below {
		t.Errorf("the registry value 1 was ignored")
	}
	if below, _ := (Program{Target: "4.8", ConfigSwitch: "off"}).StaysBelowTLS13(true); !below {
		t.Errorf("a .config that turns the system's versions off was ignored")
	}
}
