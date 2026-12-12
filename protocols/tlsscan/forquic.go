package tlsscan

// This file lets the QUIC scanner (protocols/quicscan) fill in the same
// report as a TLS scan. QUIC carries TLS 1.3 inside it, so the groups,
// cipher suites and certificates are the same things with the same names.

import (
	"crypto/tls"
	"crypto/x509"
)

// NewTLS13Report returns an empty report for a server that speaks TLS 1.3.
// answered says whether the server completed any TLS 1.3 handshake.
func NewTLS13Report(serverName string, answered bool) *Report {
	return &Report{
		ServerNameSent: serverName,
		ProtocolVersions: []VersionReport{{
			Version:    versionName(versionTLS13),
			Supported:  answered,
			Primitives: versionPrimitives(versionTLS13),
		}},
		KeyExchange: KeyExchangeReport{
			TLS13Groups:       []GroupReport{},
			LegacyECDHECurves: []GroupReport{},
			LegacyDHEGroups:   []DHEGroupReport{},
		},
		SignatureSchemes:   SignatureReport{TLS13: []SchemeReport{}, TLS12: []SchemeReport{}},
		CipherSuites:       []CipherSuiteListing{},
		Certificates:       []CertificateReport{},
		NonCompliant:       []string{},
		NotCoveredByPolicy: []string{},
		Notes:              []string{},
		Problems:           []string{},
	}
}

// DescribeTLS13Group describes a TLS 1.3 key exchange group by its number.
func DescribeTLS13Group(id uint16) (GroupReport, bool) {
	for _, group := range tls13Groups {
		if group.ID == id {
			return GroupReport{ID: hexID(group.ID), Name: group.Name, Type: group.Type, Primitives: group.Primitives}, true
		}
	}
	return GroupReport{}, false
}

// TLS13SuiteListing describes one TLS 1.3 cipher suite the server chose.
func TLS13SuiteListing(id uint16) CipherSuiteListing {
	listing := CipherSuiteListing{Version: versionName(versionTLS13), Suites: []CipherSuiteReport{}}
	if suite, known := findTLS13CipherSuite(id); known {
		listing.Suites = append(listing.Suites, CipherSuiteReport{
			ID: hexID(suite.ID), Name: suite.Name,
			KeyExchange: suite.KeyExchange, Authentication: suite.Authentication,
			Primitives: cipherSuitePrimitives(suite),
		})
	}
	return listing
}

// DescribeChain describes the certificate chain a server sent. hostName is
// the name to check the certificate against, or "" for none.
func DescribeChain(chain []*x509.Certificate, hostName string, seenDuring string) []CertificateReport {
	certificates := newCertificateCollection()
	certificates.add(chain, seenDuring)
	return certificates.reports(hostName)
}

// OneHandshakeReport describes a single completed handshake, for services
// where a full scan is not possible (VNC servers block repeated
// connections). It shows only what the server chose.
func OneHandshakeReport(state tls.ConnectionState, serverName, hostName string) *Report {
	report := NewTLS13Report(serverName, true)
	version := state.Version
	report.ProtocolVersions[0] = VersionReport{Version: versionName(version), Supported: true, Primitives: versionPrimitives(version)}

	if version == versionTLS13 {
		report.CipherSuites = append(report.CipherSuites, TLS13SuiteListing(state.CipherSuite))
	} else if suite, known := findLegacyCipherSuite(state.CipherSuite); known {
		report.CipherSuites = append(report.CipherSuites, CipherSuiteListing{Version: versionName(version), Suites: []CipherSuiteReport{{
			ID: hexID(suite.ID), Name: suite.Name, KeyExchange: suite.KeyExchange,
			Authentication: suite.Authentication, Primitives: cipherSuitePrimitives(suite),
		}}})
	}
	if group, known := DescribeTLS13Group(uint16(state.CurveID)); known {
		if version == versionTLS13 {
			report.KeyExchange.TLS13Groups = append(report.KeyExchange.TLS13Groups, group)
		} else {
			report.KeyExchange.LegacyECDHECurves = append(report.KeyExchange.LegacyECDHECurves, group)
		}
	}
	report.Certificates = DescribeChain(state.PeerCertificates, hostName, "one handshake")
	report.SessionFeatures = OneHandshakeFeatures(state)
	return report
}
