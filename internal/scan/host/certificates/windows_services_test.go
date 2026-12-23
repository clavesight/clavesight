package certificates

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// serviceRegistry is a registry of binary and number values, by key and name.
type serviceRegistry map[string][]byte

func (r serviceRegistry) SubKeys(key string) []string {
	names := []string{}
	prefix := key + `\`
	for k := range r {
		if rest, ok := strings.CutPrefix(k, prefix); ok {
			name, _, _ := strings.Cut(rest, "|")
			if !strings.Contains(name, `\`) && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names
}

// Values are stored under "key|name".
func (r serviceRegistry) Binary(key, name string) ([]byte, bool) {
	value, found := r[key+"|"+name]
	return value, found
}

func (r serviceRegistry) Text(key, name string) (string, bool) {
	value, found := r[key+"|"+name]
	return string(value), found
}

func (r serviceRegistry) Number(key, name string) (uint32, bool) {
	value, found := r[key+"|"+name]
	if !found {
		return 0, false
	}
	return uint32(value[0]) | uint32(value[1])<<8, true
}

// TestWindowsServices: Remote Desktop's and HTTP.sys's certificate hashes
// are read, IIS's identifier is recognised, and a hash is attached to the
// machine's certificate with that thumbprint.
func TestWindowsServices(t *testing.T) {
	rdpHash, _ := hex.DecodeString("0102030405060708090a0b0c0d0e0f1011121314")
	webHash, _ := hex.DecodeString("aabbccddeeff00112233445566778899aabbccdd")
	// IIS's AppId {4dc3e181-e14b-4a21-b022-59fc669b0914}, as Windows stores a GUID.
	iis, _ := hex.DecodeString("81e1c34d4be1214ab02259fc669b0914")
	registry := serviceRegistry{
		rdpKey + "|SSLCertificateSHA1Hash":                               rdpHash,
		rdpKey + "|PortNumber":                                           {0x4d, 0x0d, 0, 0}, // 3405
		httpKey + `\SslBindingInfo\0.0.0.0:443|SslCertHash`:              webHash,
		httpKey + `\SslBindingInfo\0.0.0.0:443|AppId`:                    iis,
		httpKey + `\SslSniBindingInfo\www.example.test:8443|SslCertHash`: webHash,
		httpKey + `\SslBindingInfo\[::]:5986|SslCertHash`:                rdpHash[:19], // too short: not a hash
		// Current Windows names an SNI binding by a GUID.
		httpKey + `\SslSniBindingInfo\{91c5cde0-f568}|SslCertHash`:  webHash,
		httpKey + `\SslSniBindingInfo\{91c5cde0-f568}|HostnamePort`: []byte("old.example.test:9443"),
	}
	bindings := ReadWindowsServices(registry)
	got := map[string]WindowsBinding{}
	for _, b := range bindings {
		got[b.Where] = b
	}
	if len(bindings) != 4 {
		t.Fatalf("%d bindings: %+v", len(bindings), bindings)
	}
	rdp := got[`HKLM\`+rdpKey]
	if rdp.Service != "Remote Desktop" || rdp.Port != 3405 || rdp.Thumbprint != "0102030405060708090A0B0C0D0E0F1011121314" {
		t.Errorf("RDP: %+v", rdp)
	}
	web := got[`HKLM\`+httpKey+`\SslBindingInfo\0.0.0.0:443`]
	if web.Service != "IIS (HTTP.sys)" || web.Port != 443 || web.Host != "" || web.Thumbprint != "AABBCCDDEEFF00112233445566778899AABBCCDD" {
		t.Errorf("IIS: %+v", web)
	}
	if sni := got[`HKLM\`+httpKey+`\SslSniBindingInfo\www.example.test:8443`]; sni.Service != "HTTP.sys binding" || sni.Port != 8443 || sni.Host != "www.example.test" {
		t.Errorf("SNI: %+v", sni)
	}

	if guid := got[`HKLM\`+httpKey+`\SslSniBindingInfo\{91c5cde0-f568}`]; guid.Port != 9443 || guid.Host != "old.example.test" {
		t.Errorf("SNI named by a GUID: %+v", guid)
	}

	// Attaching: a machine certificate gets the services; a binding with no
	// certificate is a problem; a user's certificate is not used.
	result := &Result{Certificates: []Own{
		{Owner: "machine", Thumbprint: "aabbccddeeff00112233445566778899aabbccdd"},
		{Owner: "user S-1-5-21-1", Thumbprint: "0102030405060708090A0B0C0D0E0F1011121314"},
	}}
	result.AttachWindowsServices(bindings)
	if n := len(result.Certificates[0].Services); n != 3 {
		t.Errorf("the web certificate has %d services: %+v", n, result.Certificates[0].Services)
	}
	if len(result.Certificates[1].Services) != 0 {
		t.Error("a user's certificate was attached")
	}
	// No Remote Desktop thumbprint is set in a registry without one: the
	// certificate in its own store is the one in use.
	implied := &Result{Certificates: []Own{
		{Owner: "machine", Store: `HKLM\SOFTWARE\Microsoft\SystemCertificates\Remote Desktop`},
		{Owner: "machine", Store: `HKLM\SOFTWARE\Microsoft\SystemCertificates\MY`},
	}}
	implied.AttachWindowsServices(nil)
	if len(implied.Certificates[0].Services) != 1 || implied.Certificates[0].Services[0].Port != 3389 || len(implied.Certificates[1].Services) != 0 {
		t.Errorf("implied Remote Desktop: %+v", implied.Certificates)
	}
	// The port is Remote Desktop's own setting, whether or not a certificate is
	// chosen: a machine moved to port 3390 has only that value.
	moved := &Result{Certificates: []Own{{Owner: "machine", Store: `HKLM\SOFTWARE\Microsoft\SystemCertificates\Remote Desktop`}}}
	moved.AttachWindowsServices(ReadWindowsServices(serviceRegistry{rdpKey + "|PortNumber": {0x3e, 0x0d, 0, 0}}))
	if s := moved.Certificates[0].Services; len(s) != 1 || s[0].Port != 3390 || len(moved.Problems) != 0 {
		t.Errorf("Remote Desktop on another port: %+v, problems %v", s, moved.Problems)
	}
	// A certificate chosen and no port: the usual port.
	if b := ReadWindowsServices(serviceRegistry{rdpKey + "|SSLCertificateSHA1Hash": rdpHash}); len(b) != 1 || b[0].Port != 3389 || b[0].Thumbprint == "" {
		t.Errorf("Remote Desktop with no port set: %+v", b)
	}
	if b := ReadWindowsServices(serviceRegistry{}); len(b) != 0 {
		t.Errorf("an empty registry: %+v", b)
	}
	if len(result.Problems) != 1 || !strings.Contains(result.Problems[0], "Remote Desktop") {
		t.Errorf("problems: %v", result.Problems)
	}
}
