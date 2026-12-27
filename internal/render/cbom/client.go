package cbom

// This file builds a CBOM from a client report, from listening mode
// (clavesight listen). It is laid out like the server CBOM (see
// build.go): one protocol component per TLS version the client offered,
// or one for SSH, pointing by bom-ref at the algorithm components it
// offered. Clients have no certificates or keys to list.
//
// The CBOM's subject (metadata.component) is the client, and every
// protocol component has the property "clavesight:role" set to "client",
// so a reader can tell this inventory from a server's.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// BuildClient makes a CycloneDX CBOM from one client report.
func BuildClient(subjects subject.Set, report *netreport.Client) *BOM {
	b := newBuilder(subjects, report.ConnectedAt, clientComponent(report))
	// The protocols that are subjects add themselves, and describe the
	// client.
	added := false
	for _, s := range subjects.Clients {
		if s.Present(report) {
			s.AddToCBOM(report, b)
			added = true
			break
		}
	}
	if !added {
		b.addNotes(nil, report.Problems)
	}
	return b.bom
}

// clientComponent describes the client that connected: what any client
// has. The protocol the client spoke adds its own description and facts
// (see DescribeClient).
func clientComponent(report *netreport.Client) *Component {
	properties := []Property{
		{"clavesight:role", "client"},
		{"clavesight:ip-address", report.Client.IPAddress},
		{"clavesight:client-port", report.Client.Port.String()},
		{"clavesight:listening-on", report.ListeningOn},
		{"clavesight:protocol-detection", report.ProtocolDetection},
	}
	if report.StartTLS != "" {
		properties = append(properties, Property{"clavesight:starttls", report.StartTLS})
	}
	return &Component{
		Type:        "application",
		BOMRef:      "client",
		Name:        "client " + report.Client.IPAddress,
		Description: "client",
		Properties:  properties,
	}
}

// DescribeClient says what kind of client connected, and adds facts about
// it, to the CBOM's subject.
func (b *builder) DescribeClient(description string, properties []subject.Property) {
	client := b.bom.Metadata.Component
	client.Description = description
	for _, property := range properties {
		client.Properties = append(client.Properties, Property{property.Name, property.Value})
	}
}

// AddTLSClient describes a TLS client (its STARTTLS protocol, the server
// name it asked for, its application protocols and session features) and
// adds a protocol component for each TLS version it offered.
func (b *builder) AddTLSClient(report *netreport.Client) {
	description := "TLS client"
	switch report.Protocol {
	case netreport.ProtocolDTLS, netreport.ProtocolVNC, "openvpn":
		description = netreport.ProtocolLabel(report.Protocol) + " client"
	}
	if report.StartTLS != "" {
		description = strings.ToUpper(report.StartTLS) + " client (STARTTLS)"
	}
	var properties []subject.Property
	if report.TLS.ServerNameRequested != "" {
		properties = append(properties, subject.Property{Name: "clavesight:server-name-requested", Value: report.TLS.ServerNameRequested})
	}
	for _, protocol := range report.TLS.ALPNProtocols {
		properties = append(properties, subject.Property{Name: "clavesight:alpn-protocol", Value: protocol})
	}
	for _, property := range clientSessionFeatureProperties(report.TLS.SessionFeatures) {
		properties = append(properties, subject.Property{Name: property.Name, Value: property.Value})
	}
	b.DescribeClient(description, properties)
	b.addTLSClient(report.TLS)
}

// addTLSClient adds a protocol component for each TLS version the client
// offered, pointing at the groups and signature schemes it offered.
func (b *builder) addTLSClient(report *tlsreport.ClientReport) {
	// TLS 1.3 can use every group. Older versions can only use the
	// elliptic curves and finite-field groups (not post-quantum ones),
	// and TLS 1.0 and 1.1 have no signature scheme negotiation.
	allGroups := []string{}
	classicalGroups := []string{}
	olderGroups := []tlsreport.GroupReport{}
	for _, g := range report.Groups {
		ref := b.addAlgorithm(algorithm{
			name: g.Name, role: roleKeyExchange, primitives: g.Primitives,
			ianaID: g.ID,
		})
		allGroups = append(allGroups, ref)
		if g.Type == "elliptic curve" || g.Type == "finite-field Diffie-Hellman" {
			classicalGroups = append(classicalGroups, ref)
		}
		if g.Type == "elliptic curve" {
			olderGroups = append(olderGroups, g)
		}
	}
	schemes := []string{}
	for _, list := range [][]tlsreport.SchemeReport{report.SignatureSchemes, report.CertificateSignatureSchemes} {
		for _, s := range list {
			ref := b.addAlgorithm(algorithm{
				name: s.Name, role: roleSignature, primitives: s.Primitives,
				ianaID: s.ID,
			})
			if !contains(schemes, ref) {
				schemes = append(schemes, ref)
			}
		}
	}

	for _, version := range report.ProtocolVersions {
		isTLS13 := strings.HasSuffix(version.Version, "TLS 1.3") // or DTLS 1.3

		refs := []string{}
		switch {
		case isTLS13:
			refs = append(append(refs, allGroups...), schemes...)
		case strings.HasSuffix(version.Version, "TLS 1.2"):
			refs = append(append(refs, classicalGroups...), schemes...)
		default:
			refs = append(refs, classicalGroups...)
		}

		// TLS 1.3 suites go with TLS 1.3, and the older suites with the
		// older versions.
		suites := []CipherSuite{}
		properties := []Property{{"clavesight:role", "client"}}
		for _, suite := range report.CipherSuites {
			if suite.IsTLS13() != isTLS13 {
				continue
			}
			entry := CipherSuite{
				Name: suite.Name, Identifiers: suiteIdentifiers(suite.ID),
				Algorithms: b.addSuiteAlgorithms(suite.Name, version.Version, suite.Primitives),
			}
			switch {
			case isTLS13:
				entry.addNegotiated(report.Groups, report.SignatureSchemes)
			case strings.HasSuffix(version.Version, "TLS 1.2"):
				entry.addNegotiated(olderGroups, report.SignatureSchemes)
			default:
				entry.addNegotiated(olderGroups, nil)
			}
			suites = append(suites, entry)
		}

		// CycloneDX's protocol types include "tls" but not SSL 3.0 or
		// versions we do not know.
		protocolType, protocolVersion := "other", version.Version
		if strings.HasPrefix(version.Version, "TLS ") {
			protocolType, protocolVersion = "tls", strings.TrimPrefix(version.Version, "TLS ")
		} else if strings.HasPrefix(version.Version, "DTLS ") {
			protocolType, protocolVersion = "dtls", strings.TrimPrefix(version.Version, "DTLS ")
		}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:" + version.Version,
			Name:   version.Version + " (offered by the client)",
			CryptoProperties: &CryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &ProtocolProperties{
					Type:                       protocolType,
					Version:                    protocolVersion,
					CipherSuites:               suites,
					RelatedCryptographicAssets: related(refs),
				},
			},
			Properties: properties,
		})
	}
}
