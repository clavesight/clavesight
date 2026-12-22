package libraries

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

func TestTLSNames(t *testing.T) {
	// A constructor and a virtual table of Botan::TLS, as C++ writes them.
	for _, symbol := range []string{"_ZN5Botan3TLS6ClientC1Ev", "_ZTVN5Botan3TLS9CallbacksE"} {
		if !isBotanTLS(symbol) {
			t.Errorf("%s is TLS", symbol)
		}
	}
	for _, symbol := range []string{"_ZN5Botan10system_rngEv", "botan_cipher_init"} {
		if isBotanTLS(symbol) {
			t.Errorf("%s is not TLS", symbol)
		}
	}
	for name, want := range map[string]bool{"libmbedtls.so.21": true, "mbedtls.dll": true,
		"libmbedcrypto.so.16": false, "libmbedx509.so.7": false} {
		if isMbedTLS(name) != want {
			t.Errorf("isMbedTLS(%s) is not %v", name, want)
		}
	}
}

// A copy whose TLS nothing uses takes no part in the TLS answer.
func TestTLSUnused(t *testing.T) {
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "Botan", UpstreamVersion: "3.7.1", Path: "/usr/lib/libbotan-3.so.7", TLSUnused: true},
	}}
	if parts := (Finder{}).Stacks(report); len(parts) != 0 {
		t.Errorf("parts: %+v", parts)
	}
}
