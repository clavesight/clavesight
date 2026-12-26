package servicesettings

import (
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

func TestCaddyVersions(t *testing.T) {
	for value, want := range map[string][]string{"tls1.2 tls1.2": {"TLS 1.2"}, "tls1.2 tls1.3": {"TLS 1.2", "TLS 1.3"}, "tls1.3": {"TLS 1.3"}, "": {}} {
		if got := VersionsNamed(servicereport.Setting{Service: "Caddy", Name: "protocols", Value: value}); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q, want %q", value, got, want)
		}
	}
}

// The settings in Caddy's JSON have names of their own, and the same meaning.
func TestCaddyJSONIsJudged(t *testing.T) {
	for _, test := range []struct{ name, value, why, fix string }{
		{"srv0.tls_connection_policies[a.example].curves", "x25519 secp256r1", noMLKEM, "remove the setting, or add `x25519mlkem768` to it"},
		{"srv0.tls_connection_policies.curves", "x25519mlkem768 x25519", "", ""},
		{"srv0.tls_connection_policies.curves", "{env.CURVES}", "", ""},
		{"srv0.transport[a.example:443].tls.curves", "x25519", noMLKEM, "remove the setting"},
		{"srv0.tls_connection_policies.protocol_max", "tls1.2", noTLS13, "remove the setting"},
		{"srv0.tls_connection_policies.protocol_max", "tls1.3", "", ""},
		{"srv0.tls_connection_policies.protocol_min", "tls1.2", "", ""},
		{"curves", "x25519", noMLKEM, "remove the line"},
	} {
		why, fix := caddy.restriction(servicereport.Setting{Service: "Caddy", Name: test.name, Value: test.value}, nil)
		if why != test.why || !strings.HasPrefix(fix, test.fix) {
			t.Errorf("%s %s: %q, %q", test.name, test.value, why, fix)
		}
	}
	if got := VersionsNamed(servicereport.Setting{Service: "Caddy", Name: "srv0.tls_connection_policies.protocol_min", Value: "tls1.1"}); !reflect.DeepEqual(got, []string{"TLS 1.1"}) {
		t.Errorf("the lowest version: %q", got)
	}
}
