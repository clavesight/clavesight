package scanner

import (
	"slices"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

func TestServerCoverage(t *testing.T) {
	// Nothing went wrong: complete, with the default options filled in.
	report := &netreport.Server{Protocol: ProtocolTLS, TLS: &tlsreport.Report{}}
	got := serverCoverage(report, Options{Timeout: 5 * time.Second})
	if !got.Complete || len(got.Incomplete) != 0 || got.Options.TimeoutSeconds != 5 ||
		got.Options.RedirectCheck != "auto" || got.Options.QUICCheck != "on" {
		t.Errorf("a finished scan: %+v", got)
	}

	// Each reason is listed once, from whichever part has it.
	report.TLS.Incomplete = []string{coverage.NoAnswer}
	report.MSSQLStrict = &tlsreport.Report{Incomplete: []string{coverage.NoAnswer, coverage.Blocked}}
	got = serverCoverage(report, Options{})
	if got.Complete || !slices.Equal(got.Incomplete, []string{coverage.NoAnswer, coverage.Blocked}) {
		t.Errorf("an unfinished scan: %+v", got)
	}

	// QUIC shows only what the server picked.
	got = serverCoverage(&netreport.Server{Protocol: netreport.ProtocolQUIC}, Options{})
	if !slices.Equal(got.NotLookedAt, []string{"cipher_suites", "signature_schemes"}) {
		t.Errorf("QUIC: not looked at %v", got.NotLookedAt)
	}
}
