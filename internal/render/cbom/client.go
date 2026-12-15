package cbom

// This file builds a CBOM from a client report, from listening mode
// (clavesight -listen). It is laid out like the server CBOM (see
// build.go): one protocol component per TLS version the client offered,
// or one for SSH, pointing by bom-ref at the algorithm components it
// offered. Clients have no certificates or keys to list.
//
// The CBOM's subject (metadata.component) is the client, and every
// protocol component has the property "clavesight:role" set to "client",
// so a reader can tell this inventory from a server's.

import (
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/ssh"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// BuildClient makes a CycloneDX CBOM from one client report.
func BuildClient(report *netreport.Client) *BOM {
	b := newBuilder(report.ConnectedAt, clientComponent(report))
	switch {
	case report.TLS != nil:
		b.addTLSClient(report.TLS)
		b.addNotes(report.TLS.Notes, report.TLS.Problems)
	case report.SSH != nil:
		b.addSSHClient(report.SSH)
		b.addNotes(report.SSH.Notes, report.SSH.Problems)
	case report.IKE != nil:
		b.addIKEClient(report.IKE)
		b.addNotes(report.IKE.Notes, report.IKE.Problems)
	default:
		b.addNotes(nil, report.Problems)
	}
	return b.bom
}

// clientComponent describes the client that connected.
func clientComponent(report *netreport.Client) *Component {
	properties := []Property{
		{"clavesight:role", "client"},
		{"clavesight:ip-address", report.Client.IPAddress},
		{"clavesight:client-port", report.Client.Port},
		{"clavesight:listening-on", report.ListeningOn},
		{"clavesight:protocol-detection", report.ProtocolDetection},
	}
	if report.StartTLS != "" {
		properties = append(properties, Property{"clavesight:starttls", report.StartTLS})
	}
	description := "client"
	switch {
	case report.TLS != nil:
		description = "TLS client"
		if report.StartTLS != "" {
			description = strings.ToUpper(report.StartTLS) + " client (STARTTLS)"
		}
		if report.TLS.ServerNameRequested != "" {
			properties = append(properties, Property{"clavesight:server-name-requested", report.TLS.ServerNameRequested})
		}
		for _, protocol := range report.TLS.ALPNProtocols {
			properties = append(properties, Property{"clavesight:alpn-protocol", protocol})
		}
		properties = append(properties, clientSessionFeatureProperties(report.TLS.SessionFeatures)...)
	case report.IKE != nil:
		description = "IKE (IPsec VPN) client, " + report.IKE.Version
	case report.SSH != nil:
		description = "SSH client"
		if report.SSH.ClientBanner != "" {
			description += " " + report.SSH.ClientBanner
		}
	}
	return &Component{
		Type:        "application",
		BOMRef:      "client",
		Name:        "client " + report.Client.IPAddress,
		Description: description,
		Properties:  properties,
	}
}

// addTLSClient adds a protocol component for each TLS version the client
// offered, pointing at the groups and signature schemes it offered.
func (b *builder) addTLSClient(report *tlsreport.ClientReport) {
	// TLS 1.3 can use every group. Older versions can only use the
	// elliptic curves and finite-field groups (not post-quantum ones),
	// and TLS 1.0 and 1.1 have no signature scheme negotiation.
	allGroups := []string{}
	classicalGroups := []string{}
	for _, g := range report.Groups {
		ref := b.addAlgorithm(algorithm{
			name: g.Name, role: roleKeyExchange, primitives: g.Primitives,
			ianaID: g.ID,
		})
		allGroups = append(allGroups, ref)
		if g.Type == "elliptic curve" || g.Type == "finite-field Diffie-Hellman" {
			classicalGroups = append(classicalGroups, ref)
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
		isTLS13 := version.Version == "TLS 1.3"

		refs := []string{}
		switch {
		case isTLS13:
			refs = append(append(refs, allGroups...), schemes...)
		case version.Version == "TLS 1.2":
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
			suites = append(suites, CipherSuite{
				Name: suite.Name, Identifiers: suiteIdentifiers(suite.ID),
				Algorithms: b.addSuiteAlgorithms(suite.Name, suite.Primitives),
			})
		}

		// CycloneDX's protocol types include "tls" but not SSL 3.0 or
		// versions we do not know.
		protocolType, protocolVersion := "other", version.Version
		if strings.HasPrefix(version.Version, "TLS ") {
			protocolType, protocolVersion = "tls", strings.TrimPrefix(version.Version, "TLS ")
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

// addSSHClient adds one protocol component for SSH, pointing at the key
// exchange methods and host key algorithms the client offered.
func (b *builder) addSSHClient(report *sshreport.ClientReport) {
	var assets []subject.Asset
	for _, kex := range report.KeyExchange {
		assets = append(assets, subject.Algorithm{Name: kex.Name, Role: subject.KeyExchange, Primitives: kex.Primitives})
	}
	for _, a := range report.HostKeyAlgorithms {
		assets = append(assets, subject.Algorithm{Name: a.Name, Role: subject.Signature, Primitives: a.Primitives})
	}
	symmetric, symmetricProperties := ssh.SymmetricAssets(report.Encryption, report.MAC, report.Compression)
	refs := b.addAssets(append(assets, symmetric...))

	properties := []Property{{"clavesight:role", "client"}, {"clavesight:client-banner", report.ClientBanner}}
	for _, marker := range report.ExtensionMarkers {
		properties = append(properties, Property{"clavesight:ssh-feature", marker.Name + ": " + marker.Description})
	}
	for _, property := range symmetricProperties {
		properties = append(properties, Property{property.Name, property.Value})
	}

	version := ssh.Version(report.ClientBanner)
	b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: "protocol:SSH " + version,
		Name:   "SSH " + version + " (offered by the client)",
		CryptoProperties: &CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &ProtocolProperties{
				Type:                       "ssh",
				Version:                    version,
				RelatedCryptographicAssets: related(refs),
			},
		},
		Properties: properties,
	})
}

// addIKEClient adds a protocol component for the IKE version the client
// offered. For IKEv2 it lists every algorithm from all the proposals, by
// transform type, as the server CBOM does; for IKEv1 the component only
// carries the offers, as text.
func (b *builder) addIKEClient(report *ikereport.ClientReport) {
	properties := []Property{{"clavesight:role", "client"}}
	for _, feature := range report.Features {
		properties = append(properties, Property{"clavesight:ike-feature", feature})
	}
	for _, vendor := range report.VendorIDs {
		properties = append(properties, Property{"clavesight:vendor-id", vendor})
	}

	if report.Version == "IKEv1" {
		for _, transform := range report.IKEv1Transforms {
			properties = append(properties, Property{"clavesight:ikev1-transform", transform})
		}
		b.add(Component{
			Type:        "cryptographic-asset",
			BOMRef:      "protocol:IKEv1",
			Name:        "IKEv1 (offered by the client)",
			Description: report.IKEv1Mode,
			CryptoProperties: &CryptoProperties{
				AssetType:          "protocol",
				ProtocolProperties: &ProtocolProperties{Type: "ike", Version: "1"},
			},
			Properties: properties,
		})
		return
	}

	// Gather the algorithms of every proposal, each only once, then
	// describe them as for a server.
	var encryption, prf, integrity, keyExchange, additional []ikereport.AlgorithmReport
	for _, proposal := range report.Proposals {
		encryption = onlyOnce(encryption, proposal.Encryption)
		prf = onlyOnce(prf, proposal.PRF)
		integrity = onlyOnce(integrity, proposal.Integrity)
		keyExchange = onlyOnce(keyExchange, proposal.KeyExchange)
		for _, round := range proposal.AdditionalKeyExchanges {
			additional = onlyOnce(additional, round.Algorithms)
		}
	}
	transforms := b.ikeTransforms(encryption, prf, integrity, keyExchange, additional)
	if report.KeyExchangeSent != nil {
		properties = append(properties, Property{"clavesight:key-exchange-sent", report.KeyExchangeSent.Name})
	}
	b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: "protocol:IKEv2",
		Name:   "IKEv2 (offered by the client)",
		CryptoProperties: &CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &ProtocolProperties{
				Type:                       "ike",
				Version:                    "2",
				IKEv2TransformTypes:        transforms,
				RelatedCryptographicAssets: related(b.addIKEAlgorithms("signature-hash", roleHash, report.SignatureHashes)),
			},
		},
		Properties: properties,
	})
}

// onlyOnce adds to list each algorithm of items that is not in it yet (the
// same name and number), so that algorithms offered in several proposals
// are listed once.
func onlyOnce(list []ikereport.AlgorithmReport, items []ikereport.AlgorithmReport) []ikereport.AlgorithmReport {
	for _, item := range items {
		found := false
		for _, existing := range list {
			found = found || (existing.Name == item.Name && existing.ID == item.ID)
		}
		if !found {
			list = append(list, item)
		}
	}
	return list
}
