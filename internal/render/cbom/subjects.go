package cbom

// This file lets a subject (package subject) add to the CBOM without
// knowing CycloneDX: the builder meets subject.CBOM, taking a subject's
// description of a protocol and turning it into components.

import (
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.CBOM = (*builder)(nil)

// AddApplication adds a component of type "application" for a program found
// on the machine.
func (b *builder) AddApplication(a subject.ApplicationComponent) string {
	properties := []Property{}
	for _, property := range a.Properties {
		properties = append(properties, Property{property.Name, property.Value})
	}
	kind := "application"
	switch {
	case a.Library:
		kind = "library"
	case a.Framework:
		kind = "framework"
	}
	return b.add(Component{Type: kind, BOMRef: a.Ref, Name: a.Name, Version: a.Version, Purl: a.PURL,
		Description: a.Description, Publisher: a.Publisher, Properties: properties})
}

// ProvidesPostQuantumTLS links a component to the post-quantum TLS key
// exchange's component with "provides".
func (b *builder) ProvidesPostQuantumTLS(ref string) { b.provides(ref, b.tlsGroups()...) }

// ProvidesPostQuantumSSH links a component to the post-quantum SSH key
// exchanges' components with "provides".
func (b *builder) ProvidesPostQuantumSSH(ref string) {
	refs := []string{}
	for _, name := range providedSSHKex {
		refs = append(refs, b.addAlgorithm(algorithm{name: name, role: roleKeyExchange, primitives: sshreport.KeyExchangePrimitives(name)}))
	}
	b.provides(ref, refs...)
}

// AddProtocol adds a protocol component for what the subject describes,
// and a component for each algorithm it allows, which it points at.
func (b *builder) AddProtocol(p subject.ProtocolComponent) {
	protocol := &ProtocolProperties{Type: p.Kind, Version: p.Version}
	refs := []string{}

	if t := p.IKEv2; t != nil {
		protocol.IKEv2TransformTypes = b.ikeTransforms(t.Encryption, t.PRF, t.Integrity, t.KeyExchange, t.Additional)
	}
	refs = append(refs, b.addAssets(p.Assets)...)
	protocol.RelatedCryptographicAssets = related(refs)
	for _, suite := range p.CipherSuites {
		cs := CipherSuite{Name: suite.Name, Algorithms: b.addSuiteAlgorithms(suite.Name, "", suite.Primitives)}
		if suite.ID != "" {
			cs.Identifiers = suiteIdentifiers(suite.ID)
		}
		protocol.CipherSuites = append(protocol.CipherSuites, cs)
	}

	properties := []Property{}
	for _, property := range p.Properties {
		properties = append(properties, Property{property.Name, property.Value})
	}
	b.add(Component{
		Type:        "cryptographic-asset",
		BOMRef:      p.Ref,
		Name:        p.Name,
		Description: p.Description,
		CryptoProperties: &CryptoProperties{
			AssetType:          "protocol",
			ProtocolProperties: protocol,
		},
		Properties: properties,
	})
}

// addAssets adds a component for each algorithm and key a subject
// describes (and the certificate of a key), and returns their references
// in order.
func (b *builder) addAssets(assets []subject.Asset) []string {
	refs := []string{}
	for _, asset := range assets {
		switch a := asset.(type) {
		case subject.Algorithm:
			refs = append(refs, b.addAlgorithm(algorithm{ref: a.Ref, name: a.Name, role: roleOf[a.Role], primitives: a.Primitives, ianaID: a.ID}))
		case subject.Key:
			keyRef := b.addPublicKey(publicKey{ref: a.Ref, name: a.Name, id: a.ID, algorithm: a.Algorithm, bits: a.Bits, curve: a.Curve})
			refs = append(refs, keyRef)
			if c := a.Certificate; c != nil {
				refs = append(refs, b.addSubjectCertificate(*c, keyRef))
			}
		}
	}
	return refs
}

// roleOf is how the CBOM names each role a subject gives an algorithm.
var roleOf = map[subject.Role]string{
	subject.KeyExchange: roleKeyExchange,
	subject.Signature:   roleSignature,
	subject.Encryption:  roleEncryption,
	subject.MAC:         roleMAC,
	subject.Hash:        roleHash,
}

// addSubjectCertificate adds the certificate of a key a subject found,
// pointing at the key, and returns its bom-ref.
func (b *builder) addSubjectCertificate(c subject.Certificate, keyRef string) string {
	properties := []Property{}
	for _, property := range c.Properties {
		properties = append(properties, Property{property.Name, property.Value})
	}
	return b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: c.Ref,
		Name:   c.Name,
		CryptoProperties: &CryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &CertificateProperties{
				SubjectName:       c.Subject,
				IssuerName:        c.Issuer,
				NotValidBefore:    onlyIfTime(c.NotBefore),
				NotValidAfter:     onlyIfTime(c.NotAfter),
				CertificateFormat: c.Format,

				RelatedCryptographicAssets: related([]string{keyRef}),
			},
		},
		Properties: properties,
	})
}

// AddTLS adds the components of a TLS report (see addTLS).
func (b *builder) AddTLS(report *tlsreport.Report, mode subject.TLSMode) {
	b.addTLS(report, tlsMode{refPart: mode.RefPart, label: mode.Label})
}

// AddNotes adds the scan's notes and problems to the CBOM's own
// properties.
func (b *builder) AddNotes(notes, problems []string) {
	b.addNotes(notes, problems)
}

// AddPublicKey adds a key and its algorithm (subject.CBOM).
func (b *builder) AddPublicKey(k subject.KeyComponent) string {
	return b.addPublicKey(publicKey{ref: k.Ref, name: k.Name, id: k.ID, algorithm: k.Algorithm, bits: k.Bits,
		curve: k.Curve, expires: k.Expires, private: k.Private})
}

// AddCertificate adds a certificate, its key and its signature algorithm
// (subject.CBOM).
func (b *builder) AddCertificate(c subject.CertificateComponent) string {
	name := c.Name
	if name == "" {
		name = certinfo.CertificateName(c.Subject, c.DNSNames, c.Fingerprint)
	}
	return b.addX509(x509Certificate{
		name: name, subject: c.Subject, issuer: c.Issuer, notBefore: c.NotBefore, notAfter: c.NotAfter,
		serialNumber: c.SerialNumber, dnsNames: c.DNSNames, subjectKeyID: c.SubjectKeyID, authorityKeyID: c.AuthorityKeyID,
		details: c.Details, key: c.Key, signatureAlgorithm: c.SignatureAlgorithm, issuerKey: c.IssuerKey,
		fingerprint: c.Fingerprint, fromTrustStore: c.FromTrustStore, issuerFingerprint: c.IssuerFingerprint, issuerMatch: c.IssuerMatch,
	})
}

// AddMachineProperty adds a fact to the machine's own component
// (subject.CBOM).
func (b *builder) AddMachineProperty(p subject.Property) {
	host := b.bom.Metadata.Component
	host.Properties = append(host.Properties, Property{p.Name, p.Value})
}
