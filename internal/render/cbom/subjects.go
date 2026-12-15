package cbom

// This file lets a subject (package subject) add to the CBOM without
// knowing CycloneDX: the builder meets subject.CBOM, taking a subject's
// description of a protocol and turning it into components.

import (
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.CBOM = (*builder)(nil)

// AddProtocol adds a protocol component for what the subject describes,
// and a component for each algorithm it allows, which it points at.
func (b *builder) AddProtocol(p subject.ProtocolComponent) {
	protocol := &ProtocolProperties{Type: p.Kind, Version: p.Version}
	refs := []string{}

	if p.Kind == "ike" {
		// IKE key exchanges are the transform types of IKEv2 (ML-KEM as an
		// additional key exchange, as a network scan of IKE tests it).
		classical, mlkem := []ikereport.AlgorithmReport{}, []ikereport.AlgorithmReport{}
		for _, a := range p.IKEKeyExchange {
			if a.ID >= 35 && a.ID <= 37 {
				mlkem = append(mlkem, a)
			} else {
				classical = append(classical, a)
			}
		}
		transforms := b.ikeTransforms(nil, nil, nil, classical, mlkem)
		for _, k := range transforms.KeyExchange {
			refs = append(refs, k.Algorithm)
		}
		if p.Version == "2" && len(transforms.KeyExchange) > 0 {
			protocol.IKEv2TransformTypes = transforms
		}
	}
	refs = append(refs, b.addAssets(p.Assets)...)
	protocol.RelatedCryptographicAssets = related(refs)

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
			refs = append(refs, b.addAlgorithm(algorithm{ref: a.Ref, name: a.Name, role: roleOf[a.Role], primitives: a.Primitives}))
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

// AddNotes adds the scan's notes and problems to the CBOM's own
// properties.
func (b *builder) AddNotes(notes, problems []string) {
	b.addNotes(notes, problems)
}
