package scanner

import (
	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// serverCoverage gathers how much a server scan covered. A redirect or QUIC
// scan inside the report has its own.
func serverCoverage(report *netreport.Server, options Options) *coverage.Server {
	c := &coverage.Server{Incomplete: []string{}, NotLookedAt: []string{}, Options: coverage.ServerOptions{
		TimeoutSeconds:  options.Timeout.Seconds(),
		FollowRedirects: options.FollowRedirects,
		RedirectCheck:   options.RedirectCheck,
		QUICCheck:       options.QUICCheck,
	}}
	// Empty options mean the defaults.
	if c.Options.RedirectCheck == "" {
		c.Options.RedirectCheck = RedirectAuto
	}
	if c.Options.QUICCheck == "" {
		c.Options.QUICCheck = QUICCheckOn
	}

	// Each subject says what its part could not cover.
	for _, s := range list.All().Servers {
		c.Incomplete = coverage.Add(c.Incomplete, s.Incomplete(report)...)
	}
	c.Complete = len(c.Incomplete) == 0

	// What this scan does not look at, by choice or by its nature.
	if report.Protocol == ProtocolTLS && report.StartTLS == "" && report.HTTPS == nil &&
		report.TLS != nil && acceptedAnyVersion(report.TLS) {
		c.NotLookedAt = append(c.NotLookedAt, "https_check")
	}
	if report.HTTPS != nil && report.HTTPS.HTTP3 != "" && report.QUICScan == nil {
		c.NotLookedAt = append(c.NotLookedAt, "quic_scan")
	}
	// QUIC, and the TLS inside VNC, show only what the server picked.
	if report.Protocol == netreport.ProtocolQUIC || report.VNC != nil && report.TLS != nil {
		c.NotLookedAt = append(c.NotLookedAt, "cipher_suites", "signature_schemes")
	}
	return c
}
