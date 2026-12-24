package servicesettings

import (
	"reflect"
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
