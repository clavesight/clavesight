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
	for _, a := range p.KeyExchange {
		refs = append(refs, b.addAlgorithm(algorithm{ref: a.Ref, name: a.Name, role: roleKeyExchange, primitives: a.Primitives}))
	}
	if p.Kind == "ike" || len(p.KeyExchange) > 0 {
		protocol.RelatedCryptographicAssets = related(refs)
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

// AddNotes adds the scan's notes and problems to the CBOM's own
// properties.
func (b *builder) AddNotes(notes, problems []string) {
	b.addNotes(notes, problems)
}
