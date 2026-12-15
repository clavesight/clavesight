package hostscan

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"testing"
)

// Only a WinHTTP setting that keeps TLS 1.3 out is a finding.
func TestWinHTTPParts(t *testing.T) {
	parts := winHTTPParts([]hostreport.WinHTTPSetting{
		{Programs: "64-bit", Protocols: []string{"TLS 1.2"}, AllowsTLS13: false},
		{Programs: "32-bit", Protocols: []string{"TLS 1.2", "TLS 1.3"}, AllowsTLS13: true},
	})
	if len(parts) != 1 || parts[0].PostQuantum != hostreport.ReadyNo || parts[0].What != "WinHTTP (64-bit programs)" {
		t.Errorf("%+v", parts)
	}
	if len(winHTTPParts(nil)) != 0 {
		t.Error("nothing set should give nothing")
	}
}
