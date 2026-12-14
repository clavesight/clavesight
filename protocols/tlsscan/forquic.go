package tlsscan

// This file lets the QUIC scanner (protocols/quicscan) fill in the same
// report as a TLS scan. QUIC carries TLS 1.3 inside it, so the groups,
// cipher suites and certificates are the same things with the same names.

import (
	"crypto/tls"
	"crypto/x509"
	"github.com/clavesight/clavesight/report/tlsreport"
)

// NewTLS13Report returns an empty report for a server that speaks TLS 1.3.
// answered says whether the server completed any TLS 1.3 handshake.
func NewTLS13Report(serverName string, answered bool) *tlsreport.Report {
	return &tlsreport.Report{
		ServerNameSent: serverName,
		ProtocolVersions: []tlsreport.VersionReport{{
			Version:    tlsreport.VersionName(tlsreport.VersionTLS13),
			Supported:  answered,
			Primitives: tlsreport.VersionPrimitives(tlsreport.VersionTLS13),
		}},
		KeyExchange: tlsreport.KeyExchangeReport{
			TLS13Groups:       []tlsreport.GroupReport{},
			LegacyECDHECurves: []tlsreport.GroupReport{},
			LegacyDHEGroups:   []tlsreport.DHEGroupReport{},
		},
		SignatureSchemes:   tlsreport.SignatureReport{TLS13: []tlsreport.SchemeReport{}, TLS12: []tlsreport.SchemeReport{}},
		CipherSuites:       []tlsreport.CipherSuiteListing{},
		Certificates:       []tlsreport.CertificateReport{},
		NonCompliant:       []string{},
		NotCoveredByPolicy: []string{},
		Notes:              []string{},
		Problems:           []string{},
	}
}

// DescribeTLS13Group describes a TLS 1.3 key exchange group by its number.
func DescribeTLS13Group(id uint16) (tlsreport.GroupReport, bool) {
	for _, group := range tlsreport.TLS13Groups {
		if group.ID == id {
			return tlsreport.GroupReport{ID: tlsreport.HexID(group.ID), Name: group.Name, Type: group.Type, Primitives: group.Primitives}, true
		}
	}
	return tlsreport.GroupReport{}, false
}

// TLS13SuiteListing describes one TLS 1.3 cipher suite the server chose.
func TLS13SuiteListing(id uint16) tlsreport.CipherSuiteListing {
	listing := tlsreport.CipherSuiteListing{Version: tlsreport.VersionName(tlsreport.VersionTLS13), Suites: []tlsreport.CipherSuiteReport{}}
	if suite, known := tlsreport.FindTLS13CipherSuite(id); known {
		listing.Suites = append(listing.Suites, tlsreport.CipherSuiteReport{
			ID: tlsreport.HexID(suite.ID), Name: suite.Name,
			KeyExchange: suite.KeyExchange, Authentication: suite.Authentication,
			Primitives: tlsreport.CipherSuitePrimitives(suite),
		})
	}
	return listing
}

// DescribeChain describes the certificate chain a server sent. hostName is
// the name to check the certificate against, or "" for none.
func DescribeChain(chain []*x509.Certificate, hostName string, seenDuring string) []tlsreport.CertificateReport {
	certificates := newCertificateCollection()
	certificates.add(chain, seenDuring)
	return certificates.reports(hostName)
}

// OneHandshakeReport describes a single completed handshake, for services
// where a full scan is not possible (VNC servers block repeated
// connections). It shows only what the server chose.
func OneHandshakeReport(state tls.ConnectionState, serverName, hostName string) *tlsreport.Report {
	report := NewTLS13Report(serverName, true)
	version := state.Version
	report.ProtocolVersions[0] = tlsreport.VersionReport{Version: tlsreport.VersionName(version), Supported: true, Primitives: tlsreport.VersionPrimitives(version)}

	if version == tlsreport.VersionTLS13 {
		report.CipherSuites = append(report.CipherSuites, TLS13SuiteListing(state.CipherSuite))
	} else if suite, known := tlsreport.FindLegacyCipherSuite(state.CipherSuite); known {
		report.CipherSuites = append(report.CipherSuites, tlsreport.CipherSuiteListing{Version: tlsreport.VersionName(version), Suites: []tlsreport.CipherSuiteReport{{
			ID: tlsreport.HexID(suite.ID), Name: suite.Name, KeyExchange: suite.KeyExchange,
			Authentication: suite.Authentication, Primitives: tlsreport.CipherSuitePrimitives(suite),
		}}})
	}
	if group, known := DescribeTLS13Group(uint16(state.CurveID)); known {
		if version == tlsreport.VersionTLS13 {
			report.KeyExchange.TLS13Groups = append(report.KeyExchange.TLS13Groups, group)
		} else {
			report.KeyExchange.LegacyECDHECurves = append(report.KeyExchange.LegacyECDHECurves, group)
		}
	}
	report.Certificates = DescribeChain(state.PeerCertificates, hostName, "one handshake")
	report.SessionFeatures = OneHandshakeFeatures(state)
	return report
}
