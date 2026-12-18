package winhttp

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// Each setting is recorded; only one without TLS 1.3 gets a note and a
// readiness part.
func TestRecordSettings(t *testing.T) {
	report := &hostreport.Report{}
	record(report, []Setting{{Programs: "64-bit", Protocols: 0x2800}, {Programs: "32-bit", Protocols: 0x0800}})
	if len(report.WinHTTP) != 2 || !report.WinHTTP[0].AllowsTLS13 || report.WinHTTP[1].AllowsTLS13 {
		t.Fatalf("settings: %+v", report.WinHTTP)
	}
	if len(report.Notes) != 1 || !strings.Contains(report.Notes[0], "32-bit") || !strings.Contains(report.Notes[0], "TLS 1.2") {
		t.Errorf("notes: %q", report.Notes)
	}
	if parts := (Subject{}).Stacks(report); len(parts) != 1 || parts[0].PostQuantum != hostreport.ReadyNo {
		t.Errorf("parts: %+v", parts)
	}
}
