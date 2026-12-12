package cbom

import (
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/policy"
	"github.com/clavesight/clavesight/protocols/httpcheck"
	"github.com/clavesight/clavesight/protocols/ikescan"
	"github.com/clavesight/clavesight/protocols/oraclescan"
	"github.com/clavesight/clavesight/protocols/pptpscan"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/starttls"
	"github.com/clavesight/clavesight/protocols/tlsscan"
	"github.com/clavesight/clavesight/protocols/vncscan"
	"github.com/clavesight/clavesight/scanner"
	"github.com/clavesight/clavesight/version"
)

// Build makes a CycloneDX CBOM from a scan report.
func Build(report *scanner.Report) *BOM {
	b := newBuilder(report.ScanStarted, targetComponent(report))

	switch {
	case report.StartTLS == starttls.MSSQL:
		// SQL Server can have two TLS reports, one for each way of
		// starting TLS. Each gets its own protocol components and its
		// findings are labelled; algorithms and certificates they share
		// are added only once.
		if report.TLS != nil {
			b.addTLS(report.TLS, sqlServerTDS7)
			b.addFindings(labelled(sqlServerTDS7.label, report.TLS.NonCompliant), labelled(sqlServerTDS7.label, report.TLS.NotCoveredByPolicy),
				labelled(sqlServerTDS7.label, report.TLS.Notes), labelled(sqlServerTDS7.label, report.TLS.Problems))
		}
		if report.TLSStrict != nil {
			b.addTLS(report.TLSStrict, sqlServerTDS8)
			b.addFindings(labelled(sqlServerTDS8.label, report.TLSStrict.NonCompliant), labelled(sqlServerTDS8.label, report.TLSStrict.NotCoveredByPolicy),
				labelled(sqlServerTDS8.label, report.TLSStrict.Notes), labelled(sqlServerTDS8.label, report.TLSStrict.Problems))
		}
	// VNC comes before TLS: a VNC server may have a TLS report as well.
	case report.VNC != nil:
		b.addVNC(report.VNC)
		b.addFindings(report.VNC.NonCompliant, report.VNC.NotCoveredByPolicy, report.VNC.Notes, report.VNC.Problems)
		if report.TLS != nil {
			b.addTLS(report.TLS, tlsMode{})
			b.addFindings(report.TLS.NonCompliant, report.TLS.NotCoveredByPolicy, report.TLS.Notes, report.TLS.Problems)
		}
	case report.TLS != nil:
		b.addTLS(report.TLS, tlsMode{})
		b.addFindings(report.TLS.NonCompliant, report.TLS.NotCoveredByPolicy, report.TLS.Notes, report.TLS.Problems)
	case report.SSH != nil:
		b.addSSH(report.SSH)
		b.addFindings(report.SSH.NonCompliant, report.SSH.NotCoveredByPolicy, report.SSH.Notes, report.SSH.Problems)
	case report.IKE != nil:
		b.addIKE(report.IKE)
		b.addFindings(report.IKE.NonCompliant, report.IKE.NotCoveredByPolicy, report.IKE.Notes, report.IKE.Problems)
	case report.Oracle != nil:
		b.addOracle(report.Oracle)
		b.addFindings(report.Oracle.NonCompliant, report.Oracle.NotCoveredByPolicy, report.Oracle.Notes, report.Oracle.Problems)
	case report.PPTP != nil:
		b.addPPTP(report.PPTP)
		b.addFindings(report.PPTP.NonCompliant, report.PPTP.NotCoveredByPolicy, report.PPTP.Notes, report.PPTP.Problems)
	}

	b.addRedirects(report, 1)
	b.addPolicy(report.Policy)
	return b.bom
}

// addRedirects records the HTTPS request made after a TLS scan, and, if
// a redirect was followed, adds the TLS of the server it points to. That
// server gets its own protocol components ("protocol:redirect1:<host>:
// <port>:TLS 1.3") and its findings are labelled with its name, the way
// the two SQL Server modes are kept apart. Algorithms and certificates it
// shares with the first server are added only once. hop counts the
// redirects (1 for the first).
func (b *builder) addRedirects(report *scanner.Report, hop int) {
	if report.HTTPS == nil {
		return
	}
	check := report.HTTPS
	text := check.Requested + ": " + check.Status
	if check.Location != "" {
		text += ", redirects to " + check.Location + " (found in " + httpcheck.SourceText(check.LocationSource) + ")"
	}
	if check.RedirectNote != "" {
		text += " (" + check.RedirectNote + ")"
	}
	if check.Problem != "" {
		text += " (" + check.Problem + ")"
	}
	b.bom.Metadata.Properties = append(b.bom.Metadata.Properties, Property{"clavesight:https-check", text})

	next := report.RedirectScan
	if next == nil || next.TLS == nil {
		return
	}
	target := next.Target
	mode := tlsMode{
		refPart: fmt.Sprintf("redirect%d:%s:%s", hop, target.Host, target.Port),
		label:   fmt.Sprintf("redirect target %s port %s", target.Host, target.Port),
	}
	b.bom.Metadata.Properties = append(b.bom.Metadata.Properties,
		Property{"clavesight:redirect-target", fmt.Sprintf("%s:%s (IP address %s)", target.Host, target.Port, target.IPAddress)})
	b.addTLS(next.TLS, mode)
	b.addFindings(labelled(mode.label, next.TLS.NonCompliant), labelled(mode.label, next.TLS.NotCoveredByPolicy),
		labelled(mode.label, next.TLS.Notes), labelled(mode.label, next.TLS.Problems))
	b.addRedirects(next, hop+1)
}

// newBuilder starts an empty CBOM. timestamp is when the scan (or the
// client's connection) started, and subject describes what was scanned.
func newBuilder(timestamp time.Time, subject *Component) *builder {
	return &builder{
		bom: &BOM{
			BOMFormat:    "CycloneDX",
			SpecVersion:  SpecVersion,
			SerialNumber: newSerialNumber(),
			Version:      1,
			Metadata: Metadata{
				Timestamp: timestamp.UTC().Format(time.RFC3339),
				Tools: Tools{Components: []Component{{
					Type:        "application",
					Name:        "clavesight",
					Version:     version.String(),
					Description: "scans a server, or reads what a client offers, and reports the cryptographic capabilities",
				}}},
				Component: subject,
			},
			Components: []Component{},
		},
		index: map[string]int{},
	}
}

// addPolicy records which security policy classified the results.
func (b *builder) addPolicy(info *scanner.PolicyInfo) {
	if info == nil {
		return
	}
	properties := []Property{{"clavesight:policy", info.Name}}
	if info.Version != "" {
		properties = append(properties, Property{"clavesight:policy-version", info.Version})
	}
	properties = append(properties, Property{"clavesight:policy-source", info.Source})
	b.bom.Metadata.Properties = append(b.bom.Metadata.Properties, properties...)
}

// builder collects components, making sure each bom-ref is added only once.
type builder struct {
	bom   *BOM
	index map[string]int // bom-ref -> position in bom.Components
}

// add adds a component, unless one with the same bom-ref is already there.
// It returns the bom-ref, so the caller can point at the component.
func (b *builder) add(component Component) string {
	if _, found := b.index[component.BOMRef]; !found {
		b.index[component.BOMRef] = len(b.bom.Components)
		b.bom.Components = append(b.bom.Components, component)
	}
	return component.BOMRef
}

// dependsOn records that one component depends on another (a
// certificate on its issuer's, a server on its protocols), adding to the
// component's dependencies entry if it has one.
func (b *builder) dependsOn(ref string, on ...string) {
	for i := range b.bom.Dependencies {
		if b.bom.Dependencies[i].Ref == ref {
			for _, other := range on {
				if !slices.Contains(b.bom.Dependencies[i].DependsOn, other) {
					b.bom.Dependencies[i].DependsOn = append(b.bom.Dependencies[i].DependsOn, other)
				}
			}
			return
		}
	}
	b.bom.Dependencies = append(b.bom.Dependencies, Dependency{Ref: ref, DependsOn: append([]string{}, on...)})
}

// provides records that a component implements others (normally
// algorithms), merging into its existing dependency entry, if any.
func (b *builder) provides(ref string, what ...string) {
	for i := range b.bom.Dependencies {
		if b.bom.Dependencies[i].Ref == ref {
			for _, other := range what {
				if !slices.Contains(b.bom.Dependencies[i].Provides, other) {
					b.bom.Dependencies[i].Provides = append(b.bom.Dependencies[i].Provides, other)
				}
			}
			return
		}
	}
	b.bom.Dependencies = append(b.bom.Dependencies, Dependency{Ref: ref, Provides: append([]string{}, what...)})
}

// targetComponent describes the server that was scanned.
func targetComponent(report *scanner.Report) *Component {
	properties := []Property{
		{"clavesight:ip-address", report.Target.IPAddress},
		{"clavesight:protocol-detection", report.ProtocolDetection},
	}
	if report.StartTLS != "" {
		properties = append(properties, Property{"clavesight:starttls", report.StartTLS})
	}
	return &Component{
		Type:        "application",
		BOMRef:      "target",
		Name:        report.Target.Host + ":" + report.Target.Port,
		Description: report.Service,
		Properties:  properties,
	}
}

// addFindings records the scan's policy findings, notes and problems.
func (b *builder) addFindings(nonCompliant, notCovered, notes, problems []string) {
	lists := []struct {
		name  string
		items []string
	}{
		{"clavesight:non-compliant", nonCompliant},
		{"clavesight:not-covered-by-policy", notCovered},
		{"clavesight:note", notes},
		{"clavesight:problem", problems},
	}
	for _, list := range lists {
		for _, item := range list.items {
			b.bom.Metadata.Properties = append(b.bom.Metadata.Properties, Property{list.name, item})
		}
	}
}

// ---------------------------------------------------------------------------
// Algorithms and keys
// ---------------------------------------------------------------------------

// algorithm is what is needed to add one algorithm component.
type algorithm struct {
	ref            string // bom-ref; if empty, made from the name
	name           string
	role           string // what it is used for: see describe.go
	primitives     []string
	parameterSet   string
	classification string
	reason         string
	ianaID         string // the number the protocol uses for it, if any
}

// addAlgorithm adds an algorithm component and returns its bom-ref.
func (b *builder) addAlgorithm(a algorithm) string {
	if a.ref == "" {
		a.ref = "algorithm:" + a.name
	}

	// Already added? An earlier copy may lack a classification (a root
	// certificate's own signature is not classified, for example), so
	// fill that in if this copy has one.
	if position, found := b.index[a.ref]; found {
		existing := &b.bom.Components[position]
		if !hasProperty(existing.Properties, "clavesight:classification") {
			existing.Properties = append(existing.Properties, classificationProperties(a.classification, a.reason)...)
		}
		return a.ref
	}

	properties := classificationProperties(a.classification, a.reason)
	described := describeAlgorithm(a.role, a.primitives, a.parameterSet)
	if a.role == roleKDF && strings.HasPrefix(a.name, "HKDF-") {
		described.AlgorithmFamily = "HKDF" // the TLS 1.2 PRF has the same primitives, and no family
	}
	if len(a.primitives) > 0 {
		properties = append(properties, Property{"clavesight:primitives", strings.Join(a.primitives, ", ")})
	}
	if a.ianaID != "" {
		properties = append(properties, Property{"clavesight:iana-id", a.ianaID})
	}
	return b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: a.ref,
		Name:   a.name,
		CryptoProperties: &CryptoProperties{
			AssetType:           "algorithm",
			OID:                 oidOf(a.role, a.name, a.primitives),
			AlgorithmProperties: described,
		},
		Properties: properties,
	})
}

// publicKey is what is needed to add one public key component.
type publicKey struct {
	ref            string
	name           string
	id             string // a fingerprint, if there is one
	algorithm      string // "RSA", "ECDSA", "Ed25519" ...
	bits           int
	curve          string
	classification string
	reason         string
	expires        time.Time
}

// addPublicKey adds a public key and its algorithm, and returns the key's
// bom-ref.
func (b *builder) addPublicKey(k publicKey) string {
	algorithmRef := b.addAlgorithm(algorithm{
		name:           keyAlgorithmName(k.algorithm, k.bits, k.curve),
		role:           roleKey,
		primitives:     policy.KeyPrimitives(k.algorithm, k.bits, k.curve),
		classification: k.classification,
		reason:         k.reason,
	})
	return b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: k.ref,
		Name:   k.name,
		CryptoProperties: &CryptoProperties{
			AssetType: "related-crypto-material",
			OID:       keyOID(policy.KeyPrimitives(k.algorithm, k.bits, k.curve)),
			RelatedCryptoMaterialProperties: &RelatedCryptoMaterialProperties{
				Type:           "public-key",
				ID:             k.id,
				Size:           k.bits,
				ExpirationDate: formatTime(k.expires),

				RelatedCryptographicAssets: related([]string{algorithmRef}),
			},
		},
		Properties: classificationProperties(k.classification, k.reason),
	})
}

// keyAlgorithmName names a key's algorithm, for example "RSA-2048" or
// "ECDSA-P-256".
func keyAlgorithmName(algorithm string, bits int, curve string) string {
	switch {
	case algorithm == "RSA" && bits > 0:
		return fmt.Sprintf("RSA-%d", bits)
	case algorithm == "ECDSA" && curve != "":
		return "ECDSA-" + curve
	}
	return algorithm
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

// tlsMode says which way of starting TLS a TLS report is for. It is empty
// for ordinary TLS. SQL Server has two ways (see scanner.scanSQLServer),
// and their protocol components need different bom-refs and names. A
// server reached by following an HTTPS redirect is kept apart the same
// way (see addRedirects).
type tlsMode struct {
	refPart string // put in the bom-ref: "protocol:<refPart>:TLS 1.2"
	label   string // added to names and findings, so readers can tell them apart
}

// The two SQL Server modes.
var (
	sqlServerTDS7 = tlsMode{refPart: "mssql-tds7", label: "SQL Server TDS 7.x"}
	sqlServerTDS8 = tlsMode{refPart: "mssql-tds8-strict", label: "SQL Server strict TDS 8.0"}
)

// labelled puts "label: " in front of each item.
func labelled(label string, items []string) []string {
	result := []string{}
	for _, item := range items {
		result = append(result, label+": "+item)
	}
	return result
}

// addTLS adds a protocol component for each supported TLS version, with
// the groups, signature schemes and certificates it uses. mode is empty
// for ordinary TLS (see tlsMode).
func (b *builder) addTLS(report *tlsscan.Report, mode tlsMode) {
	// TLS 1.3 and the older versions negotiate key exchange and
	// signatures separately, so they get separate lists.
	tls13 := []string{}
	older := []string{}

	for _, g := range report.KeyExchange.TLS13Groups {
		tls13 = append(tls13, b.addAlgorithm(algorithm{
			name: g.Name, role: roleKeyExchange, primitives: g.Primitives,
			classification: g.Classification, reason: g.Reason, ianaID: g.ID,
		}))
	}
	for _, g := range report.KeyExchange.LegacyECDHECurves {
		older = append(older, b.addAlgorithm(algorithm{
			name: g.Name, role: roleKeyExchange, primitives: g.Primitives,
			classification: g.Classification, reason: g.Reason, ianaID: g.ID,
		}))
	}
	for _, g := range report.KeyExchange.LegacyDHEGroups {
		older = append(older, b.addAlgorithm(algorithm{
			name: fmt.Sprintf("DHE %d-bit prime", g.Bits), role: roleKeyExchange, primitives: g.Primitives,
			parameterSet: fmt.Sprint(g.Bits), classification: g.Classification, reason: g.Reason,
		}))
	}
	if report.KeyExchange.LegacyRSAKeyTransport {
		// Not classified on its own: the cipher suites that use it are.
		older = append(older, b.addAlgorithm(algorithm{
			name: "RSA key transport", role: roleKeyTransport, primitives: []string{"RSA-key-transport"},
		}))
	}
	for _, s := range report.SignatureSchemes.TLS13 {
		tls13 = append(tls13, b.addAlgorithm(algorithm{
			name: s.Name, role: roleSignature, primitives: s.Primitives,
			classification: s.Classification, reason: s.Reason, ianaID: s.ID,
		}))
	}
	for _, s := range report.SignatureSchemes.TLS12 {
		older = append(older, b.addAlgorithm(algorithm{
			name: s.Name, role: roleSignature, primitives: s.Primitives,
			classification: s.Classification, reason: s.Reason, ianaID: s.ID,
		}))
	}

	certificates := b.addTLSCertificates(report.Certificates)

	for _, version := range report.ProtocolVersions {
		if !version.Supported {
			continue
		}

		// The algorithms and certificates this version uses.
		refs := []string{}
		if version.Version == "TLS 1.3" || version.Version == "DTLS 1.3" {
			refs = append(refs, tls13...)
		} else {
			refs = append(refs, older...)
		}
		refs = append(refs, certificates...)

		// Its cipher suites. Their classifications go in properties,
		// because CycloneDX has no place for them in the suite itself.
		suites := []CipherSuite{}
		properties := classificationProperties(version.Classification, version.Reason)
		properties = append(properties, sessionFeatureProperties(report.SessionFeatures, version.Version)...)
		for _, listing := range report.CipherSuites {
			if listing.Version != version.Version {
				continue
			}
			for _, suite := range listing.Suites {
				suites = append(suites, CipherSuite{
					Name: suite.Name, Identifiers: suiteIdentifiers(suite.ID),
					Algorithms: b.addSuiteAlgorithms(suite.Name, suite.Primitives),
				})
				if suite.Classification != "" {
					properties = append(properties, Property{"clavesight:cipher-suite", suite.Name + ": " + classText(suite.Classification, suite.Reason)})
				}
			}
		}

		ref := "protocol:" + version.Version
		name := version.Version
		if mode.refPart != "" {
			ref = "protocol:" + mode.refPart + ":" + version.Version
			name = version.Version + " (" + mode.label + ")"
		}
		// CycloneDX 1.7 has a protocol type for DTLS as well as TLS.
		protocolType, protocolVersion := "tls", strings.TrimPrefix(version.Version, "TLS ")
		if strings.HasPrefix(version.Version, "DTLS ") {
			protocolType, protocolVersion = "dtls", strings.TrimPrefix(version.Version, "DTLS ")
		}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: ref,
			Name:   name,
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

// addTLSCertificates adds every certificate, including the rest of each
// chain, and returns the bom-refs of the servers' own certificates.
func (b *builder) addTLSCertificates(certificates []tlsscan.CertificateReport) []string {
	refs := []string{}
	for _, c := range certificates {
		refs = append(refs, b.addX509(x509Certificate{
			name:               certificateName(c.Subject, c.DNSNames, c.SHA256Fingerprint),
			subject:            c.Subject,
			issuer:             c.Issuer,
			notBefore:          c.NotBefore,
			notAfter:           c.NotAfter,
			serialNumber:       c.SerialNumber,
			dnsNames:           c.DNSNames,
			details:            &c.Details,
			subjectKeyID:       c.SubjectKeyID,
			authorityKeyID:     c.AuthorityKeyID,
			key:                c.PublicKey,
			signatureAlgorithm: c.SignatureAlgorithm,
			issuerKey:          c.IssuerKey,
			signatureClass:     c.SignatureClass,
			signatureReason:    c.SignatureReason,
			fingerprint:        c.SHA256Fingerprint,
			issuerFingerprint:  c.IssuerFingerprint,
			issuerMatch:        c.IssuerMatch,
		}))
		for _, link := range c.Chain {
			b.addX509(x509Certificate{
				name:               certificateName(link.Subject, nil, link.SHA256Fingerprint),
				subject:            link.Subject,
				issuer:             link.Issuer,
				notBefore:          link.NotBefore,
				notAfter:           link.NotAfter,
				serialNumber:       link.SerialNumber,
				details:            &link.Details,
				subjectKeyID:       link.SubjectKeyID,
				authorityKeyID:     link.AuthorityKeyID,
				key:                link.PublicKey,
				signatureAlgorithm: link.SignatureAlgorithm,
				issuerKey:          link.IssuerKey,
				signatureClass:     link.SignatureClass,
				signatureReason:    link.SignatureReason,
				fingerprint:        link.SHA256Fingerprint,
				fromTrustStore:     link.FromTrustStore,
				issuerFingerprint:  link.IssuerFingerprint,
				issuerMatch:        link.IssuerMatch,
			})
		}
	}
	return refs
}

// certificateDetailParts gives what a certificate's details add to its
// component: the fingerprint (the hash without the signature), the
// extensions, and a property holding the whole certificate, so that
// anything not described can still be read later without scanning again.
// All empty when the details are not known.
func certificateDetailParts(c x509Certificate) (*Hash, []CertificateExtension, []Property) {
	properties := []Property{}
	if c.details == nil {
		return nil, nil, properties
	}
	var fingerprint *Hash
	if c.details.TBSSHA256 != "" {
		fingerprint = &Hash{Algorithm: "SHA-256", Content: c.details.TBSSHA256}
	}
	if c.details.DER != "" {
		properties = append(properties, Property{"clavesight:certificate-der-base64", c.details.DER})
	}
	return fingerprint, certificateExtensions(c.details, c.dnsNames, c.subjectKeyID, c.authorityKeyID), properties
}

// x509Certificate is what is needed to add one certificate component.
type x509Certificate struct {
	name, subject, issuer string
	notBefore, notAfter   time.Time
	serialNumber          string   // hexadecimal; empty if not known
	dnsNames              []string // the names in the subject alternative name
	subjectKeyID          string   // hexadecimal; empty if not known
	authorityKeyID        string   // hexadecimal; empty if not known
	// details holds the extensions, the hash without the signature and
	// the whole certificate. It is nil where these are not known (public
	// roots from a trust store: see hostscan.TrustedRoot).
	details            *tlsscan.CertificateDetails
	key                tlsscan.PublicKeyReport
	signatureAlgorithm string
	issuerKey          *tlsscan.PublicKeyReport // the key that signed, if known
	signatureClass     string
	signatureReason    string
	fingerprint        string // SHA-256, lower-case hex
	fromTrustStore     bool   // a root found in the scanning machine's trust store
	issuerFingerprint  string // the certificate that signed it, if known
	issuerMatch        string // how that was found (tlsscan.IssuerMatchSignature and so on)
}

// addX509 adds a certificate, its public key and its signature algorithm,
// and returns the certificate's bom-ref.
func (b *builder) addX509(c x509Certificate) string {
	ref := "certificate:" + c.fingerprint
	if position, found := b.index[ref]; found {
		// Already added, perhaps without its details (a host's trust
		// store lists a certificate that its own certificates then
		// give in full): fill them in.
		existing := &b.bom.Components[position]
		if c.details != nil && existing.CryptoProperties.CertificateProperties.Fingerprint == nil {
			fingerprint, extensions, properties := certificateDetailParts(c)
			p := existing.CryptoProperties.CertificateProperties
			p.Fingerprint, p.CertificateExtensions = fingerprint, extensions
			if p.SerialNumber == "" {
				p.SerialNumber = c.serialNumber
			}
			existing.Properties = append(existing.Properties, properties...)
		}
		return ref
	}

	keyRef := b.addPublicKey(publicKey{
		ref:            "key:" + c.fingerprint,
		name:           "public key of certificate " + c.name,
		algorithm:      c.key.Algorithm,
		bits:           c.key.Bits,
		curve:          c.key.Curve,
		classification: c.key.Classification,
		reason:         c.key.Reason,
		expires:        c.notAfter,
	})
	// The signature algorithm is named with the key that made it
	// ("ECDSA-SHA256 by ECDSA P-384"), when known, since the algorithm
	// name alone does not give the curve or key size.
	signatureRef := b.addAlgorithm(algorithm{
		name:           signatureComponentName(c.signatureAlgorithm, c.issuerKey),
		role:           roleSignature,
		primitives:     policy.SignedCertificatePrimitives(c.signatureAlgorithm, c.issuerKey),
		classification: c.signatureClass,
		reason:         c.signatureReason,
	})

	fingerprint, extensions, properties := certificateDetailParts(c)
	if c.fromTrustStore {
		properties = append(properties, Property{"clavesight:certificate-source", "root from the scanning machine's trust store; not sent by the server"})
	}
	// CycloneDX 1.7 has no "issued by" field for certificates, so the
	// link to the issuer's certificate is a dependency, and a property
	// says how it was found.
	if c.issuerFingerprint != "" && c.issuerFingerprint != c.fingerprint {
		issuerRef := "certificate:" + c.issuerFingerprint
		properties = append(properties, Property{"clavesight:issued-by", issuerRef + " (" + c.issuerMatch + ")"})
		b.dependsOn(ref, issuerRef)
	}

	return b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: ref,
		Name:   c.name,
		Hashes: []Hash{{Algorithm: "SHA-256", Content: c.fingerprint}},
		CryptoProperties: &CryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &CertificateProperties{
				SerialNumber:      c.serialNumber,
				SubjectName:       c.subject,
				IssuerName:        c.issuer,
				NotValidBefore:    formatTime(c.notBefore),
				NotValidAfter:     formatTime(c.notAfter),
				CertificateFormat: "X.509",

				RelatedCryptographicAssets: related([]string{keyRef, signatureRef}),
				Fingerprint:                fingerprint,
				CertificateExtensions:      extensions,
			},
		},
		Properties: properties,
	})
}

// suiteIdentifiers splits a cipher suite ID such as "0xC02F" into its two
// bytes, ["0xC0", "0x2F"], which is how CycloneDX lists them.
func suiteIdentifiers(id string) []string {
	if len(id) != 6 || !strings.HasPrefix(id, "0x") {
		return []string{id}
	}
	return []string{"0x" + id[2:4], "0x" + id[4:6]}
}

// certificateName names a certificate. Many certificates now have an
// empty subject, so the first host name, or else the start of the
// fingerprint, is used instead.
func certificateName(subject string, dnsNames []string, fingerprint string) string {
	switch {
	case subject != "":
		return subject
	case len(dnsNames) > 0:
		return dnsNames[0]
	case len(fingerprint) > 16:
		return "SHA-256 " + fingerprint[:16] + "..."
	}
	return "(no name)"
}

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

// addSSH adds one protocol component for SSH, with its key exchange
// methods, host key algorithms and host keys.
func (b *builder) addSSH(report *sshscan.Report) {
	refs := []string{}
	for _, kex := range report.KeyExchange {
		refs = append(refs, b.addAlgorithm(algorithm{
			name: kex.Name, role: roleKeyExchange, primitives: kex.Primitives,
			classification: kex.Classification, reason: kex.Reason,
		}))
	}
	for _, a := range report.HostKeyAlgorithms {
		refs = append(refs, b.addAlgorithm(algorithm{
			name: a.Name, role: roleSignature, primitives: a.Primitives,
			classification: a.Classification, reason: a.Reason,
		}))
	}
	for _, key := range report.HostKeys {
		keyRef := b.addPublicKey(publicKey{
			ref:            "key:" + key.SHA256Fingerprint,
			name:           "SSH host key (" + key.KeyType + ")",
			id:             key.SHA256Fingerprint,
			algorithm:      key.Algorithm,
			bits:           key.Bits,
			curve:          key.Curve,
			classification: key.Classification,
			reason:         key.Reason,
		})
		refs = append(refs, keyRef)
		if key.Certificate != nil {
			refs = append(refs, b.addSSHCertificate(key, keyRef))
		}
	}

	symmetricRefs, symmetricProperties := b.addSSHSymmetric(report.Encryption, report.MAC, report.Compression)
	refs = append(refs, symmetricRefs...)

	properties := []Property{{"clavesight:server-banner", report.ServerBanner}}
	for _, marker := range report.ExtensionMarkers {
		properties = append(properties, Property{"clavesight:ssh-feature", marker.Name + ": " + marker.Description})
	}
	properties = append(properties, symmetricProperties...)

	version := sshVersion(report.ServerBanner)
	b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: "protocol:SSH " + version,
		Name:   "SSH " + version,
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

// addSSHSymmetric adds an algorithm component for each SSH cipher and
// MAC of a server or client, and returns their bom-refs, with properties
// for the protocol component: the compression methods (not cryptography,
// so not components) and any algorithm offered in one direction only.
// The bom-refs name the kind ("algorithm:ssh-encryption:none"), as SSH
// uses the name "none" both for no cipher and for no MAC.
func (b *builder) addSSHSymmetric(encryption, macs, compression []sshscan.AlgorithmReport) ([]string, []Property) {
	refs := []string{}
	properties := []Property{}
	for _, list := range []struct {
		kind, role string
		algorithms []sshscan.AlgorithmReport
	}{
		{"encryption", roleEncryption, encryption},
		{"mac", roleMAC, macs},
	} {
		for _, a := range list.algorithms {
			refs = append(refs, b.addAlgorithm(algorithm{
				ref:  "algorithm:ssh-" + list.kind + ":" + a.Name,
				name: a.Name, role: list.role, primitives: a.Primitives,
				classification: a.Classification, reason: a.Reason,
			}))
			if a.Direction != "" {
				properties = append(properties, Property{"clavesight:ssh-" + list.kind + "-direction", a.Name + ": " + a.Direction})
			}
		}
	}
	for _, a := range compression {
		value := a.Name + ": " + a.Description
		if a.Direction != "" {
			value += " (" + a.Direction + ")"
		}
		properties = append(properties, Property{"clavesight:ssh-compression", value})
	}
	return refs, properties
}

// addSSHCertificate adds an OpenSSH host certificate and returns its
// bom-ref.
func (b *builder) addSSHCertificate(key sshscan.HostKeyReport, keyRef string) string {
	c := key.Certificate
	return b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: "certificate:" + key.SHA256Fingerprint,
		Name:   "SSH host certificate " + c.KeyID,
		CryptoProperties: &CryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &CertificateProperties{
				SubjectName:       strings.Join(c.ValidPrincipals, ", "),
				IssuerName:        "certificate authority key " + c.SigningKeySHA256,
				NotValidBefore:    onlyIfTime(c.ValidAfter),
				NotValidAfter:     onlyIfTime(c.ValidBefore),
				CertificateFormat: "OpenSSH",

				RelatedCryptographicAssets: related([]string{keyRef}),
			},
		},
		Properties: append([]Property{{"clavesight:certificate-authority-key", keyAlgorithmName(c.SigningKeyAlgorithm, c.SigningKeyBits, c.SigningKeyCurve)}},
			prefixed("clavesight:certificate-authority-key-", classificationProperties(c.SigningKeyClassification, c.SigningKeyReason))...),
	})
}

// sshVersion reads the protocol version from a banner such as
// "SSH-2.0-OpenSSH_10.0", giving "2.0".
func sshVersion(banner string) string {
	parts := strings.SplitN(banner, "-", 3)
	if len(parts) >= 2 && parts[0] == "SSH" && parts[1] != "" {
		return parts[1]
	}
	return "2.0"
}

// ---------------------------------------------------------------------------
// IKE
// ---------------------------------------------------------------------------

// addIKE adds a protocol component for IKEv2 (if supported), listing the
// accepted algorithms by transform type, and one for IKEv1 if detected.
func (b *builder) addIKE(report *ikescan.Report) {
	if report.IKEv2Supported {
		transforms := b.ikeTransforms(report.Encryption, report.PRF, report.Integrity, report.KeyExchange, report.PostQuantumKeyExchange)
		hashes := b.addIKEAlgorithms("signature-hash", roleHash, report.SignatureHashes)

		properties := []Property{{"clavesight:certificate-requested", fmt.Sprint(report.CertificateRequested)}}
		if c := report.ServerChoice; c != nil {
			choice := fmt.Sprintf("encryption %s, PRF %s, key exchange %s", c.Encryption, c.PRF, c.KeyExchange)
			if c.Integrity != "" {
				choice += ", integrity " + c.Integrity
			}
			properties = append(properties, Property{"clavesight:server-choice", choice})
		}
		for _, feature := range report.Features {
			properties = append(properties, Property{"clavesight:ike-feature", feature})
		}

		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:IKEv2",
			Name:   "IKEv2",
			CryptoProperties: &CryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &ProtocolProperties{
					Type:                       "ike",
					Version:                    "2",
					IKEv2TransformTypes:        transforms,
					RelatedCryptographicAssets: related(hashes), // the signature hashes
				},
			},
			Properties: properties,
		})
	}

	if report.IKEv1Detected {
		b.add(Component{
			Type:        "cryptographic-asset",
			BOMRef:      "protocol:IKEv1",
			Name:        "IKEv1",
			Description: report.IKEv1,
			CryptoProperties: &CryptoProperties{
				AssetType:          "protocol",
				ProtocolProperties: &ProtocolProperties{Type: "ike", Version: "1"},
			},
			Properties: classificationProperties(report.IKEv1Class, report.IKEv1Reason),
		})
	}
}

// ---------------------------------------------------------------------------
// VNC
// ---------------------------------------------------------------------------

// addVNC adds a protocol component for VNC. It lists the security types as
// properties, and points at the RSA keys and Diffie-Hellman groups the
// server revealed.
func (b *builder) addVNC(report *vncscan.Report) {
	if len(report.SecurityTypes) == 0 {
		return
	}
	references := []string{}
	properties := []Property{}
	for _, t := range report.SecurityTypes {
		text := t.Name
		if t.Classification != "" {
			text += ": " + t.Classification + " (" + t.Reason + ")"
		}
		properties = append(properties, Property{"clavesight:vnc-security-type", text})
		if t.KeyBits == 0 {
			continue
		}
		name := fmt.Sprintf("RSA-%d (VNC %s)", t.KeyBits, t.Name)
		if t.Name == "Apple Diffie-Hellman" {
			name = fmt.Sprintf("Diffie-Hellman %d bits (VNC)", t.KeyBits)
		}
		references = append(references, b.addAlgorithm(algorithm{
			ref:  "algorithm:vnc:" + name,
			name: name,
			role: roleKeyExchange, primitives: t.Primitives,
			classification: t.Classification, reason: t.Reason,
		}))
	}
	b.add(Component{
		Type:   "cryptographic-asset",
		BOMRef: "protocol:VNC",
		Name:   "VNC (RFB " + report.ProtocolVersion + ")",
		CryptoProperties: &CryptoProperties{
			AssetType:          "protocol",
			ProtocolProperties: &ProtocolProperties{Type: "other", RelatedCryptographicAssets: related(references)},
		},
		Properties: properties,
	})
}

// ---------------------------------------------------------------------------
// Oracle Net
// ---------------------------------------------------------------------------

// addOracle adds a protocol component for Oracle Net without TLS, if a
// listener was found, pointing at the classic Diffie-Hellman key exchange
// that Native Network Encryption uses. That gives the inventory a key
// exchange with post-quantum level 0, which is the point of reporting it.
// CycloneDX has no protocol type for Oracle Net, so it is "other".
func (b *builder) addOracle(report *oraclescan.Report) {
	if !report.ListenerDetected {
		return
	}
	keyExchange := b.addAlgorithm(algorithm{
		ref:  "algorithm:oracle-nne-dh",
		name: "Diffie-Hellman (Oracle Native Network Encryption, unauthenticated)",
		role: roleKeyExchange, primitives: report.Primitives,
		classification: report.Classification, reason: report.Reason,
	})

	properties := classificationProperties(report.Classification, report.Reason)
	properties = append(properties, Property{"clavesight:listener-reply", report.ListenerReply})
	if report.ListenerVersion != "" {
		properties = append(properties, Property{"clavesight:listener-version", report.ListenerVersion})
	}
	b.add(Component{
		Type:        "cryptographic-asset",
		BOMRef:      "protocol:oracle-net",
		Name:        "Oracle Net (no TLS)",
		Description: report.Encryption,
		CryptoProperties: &CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &ProtocolProperties{
				Type:                       "other",
				RelatedCryptographicAssets: related([]string{keyExchange}),
			},
		},
		Properties: properties,
	})
}

// ---------------------------------------------------------------------------
// PPTP
// ---------------------------------------------------------------------------

// addPPTP adds a protocol component for PPTP, if a server was found. PPTP
// has no public-key algorithms, so the component points at nothing; it is
// there so the inventory lists the server and its classification.
// CycloneDX has no protocol type for PPTP, so it is "other".
func (b *builder) addPPTP(report *pptpscan.Report) {
	if !report.ServerDetected {
		return
	}
	properties := classificationProperties(report.Classification, report.Reason)
	properties = append(properties, Property{"clavesight:server-reply", report.ServerReply})
	for _, detail := range []struct{ name, value string }{
		{"clavesight:host-name", report.HostName},
		{"clavesight:vendor", report.Vendor},
		{"clavesight:firmware-revision", report.FirmwareRevision},
	} {
		if detail.value != "" {
			properties = append(properties, Property{detail.name, detail.value})
		}
	}
	b.add(Component{
		Type:        "cryptographic-asset",
		BOMRef:      "protocol:pptp",
		Name:        "PPTP",
		Description: report.Security,
		CryptoProperties: &CryptoProperties{
			AssetType:          "protocol",
			ProtocolProperties: &ProtocolProperties{Type: "other", Version: report.ProtocolVersion},
		},
		Properties: properties,
	})
}

// ikeTransforms adds the algorithm components of IKEv2's transform types
// and returns the list CycloneDX 1.7 wants: for each algorithm a small
// object with its name (encryption with its key length, key exchange with
// its group number) and its bom-ref. Additional key exchanges (RFC 9370,
// the post-quantum ones) go in the key exchange list too.
func (b *builder) ikeTransforms(encryption, prf, integrity, keyExchange, additional []ikescan.AlgorithmReport) *IKEv2TransformTypes {
	transforms := &IKEv2TransformTypes{}
	for i, ref := range b.addIKEAlgorithms("encr", roleEncryption, encryption) {
		transforms.Encryption = append(transforms.Encryption, IKEv2Encryption{Name: encryption[i].Name, KeyLength: encryption[i].KeyBits, Algorithm: ref})
	}
	for i, ref := range b.addIKEAlgorithms("prf", roleMAC, prf) {
		transforms.PRF = append(transforms.PRF, IKEv2Named{Name: prf[i].Name, Algorithm: ref})
	}
	for i, ref := range b.addIKEAlgorithms("integ", roleMAC, integrity) {
		transforms.Integrity = append(transforms.Integrity, IKEv2Named{Name: integrity[i].Name, Algorithm: ref})
	}
	for i, ref := range b.addIKEAlgorithms("ke", roleKeyExchange, keyExchange) {
		transforms.KeyExchange = append(transforms.KeyExchange, IKEv2KeyExchange{Group: keyExchange[i].ID, Algorithm: ref})
	}
	for i, ref := range b.addIKEAlgorithms("additional-ke", roleKeyExchange, additional) {
		transforms.KeyExchange = append(transforms.KeyExchange, IKEv2KeyExchange{Group: additional[i].ID, Algorithm: ref})
	}
	return transforms
}

// addIKEAlgorithms adds IKE algorithms of one transform type and returns
// their bom-refs. The type is part of the bom-ref, because the same name
// can appear under more than one type with a different ID.
func (b *builder) addIKEAlgorithms(kind string, role string, algorithms []ikescan.AlgorithmReport) []string {
	refs := []string{}
	for _, a := range algorithms {
		refs = append(refs, b.addAlgorithm(algorithm{
			ref: "algorithm:ike-" + kind + ":" + a.Name, name: a.Name, role: role, primitives: a.Primitives,
			classification: a.Classification, reason: a.Reason, ianaID: fmt.Sprint(a.ID),
		}))
	}
	return refs
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// classificationProperties records a policy classification as properties.
func classificationProperties(classification string, reason string) []Property {
	properties := []Property{}
	if classification != "" {
		properties = append(properties, Property{"clavesight:classification", classification})
	}
	if reason != "" {
		properties = append(properties, Property{"clavesight:classification-reason", reason})
	}
	return properties
}

// prefixed renames "clavesight:x" properties to prefix + "x".
func prefixed(prefix string, properties []Property) []Property {
	result := []Property{}
	for _, property := range properties {
		result = append(result, Property{prefix + strings.TrimPrefix(property.Name, "clavesight:"), property.Value})
	}
	return result
}

// hasProperty says whether a property with this name is in the list.
func hasProperty(properties []Property, name string) bool {
	for _, p := range properties {
		if p.Name == name {
			return true
		}
	}
	return false
}

// classText shows a classification with its reason in brackets.
func classText(classification string, reason string) string {
	if reason == "" {
		return classification
	}
	return classification + " (" + reason + ")"
}

// formatTime formats a time as RFC 3339, or "" if it is not known.
func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// onlyIfTime returns text if it is an RFC 3339 time, otherwise "". SSH
// certificates can say "no end limit" instead of a time, which CycloneDX
// cannot hold.
func onlyIfTime(text string) string {
	if _, err := time.Parse(time.RFC3339, text); err != nil {
		return ""
	}
	return text
}

// newSerialNumber makes a random version 4 UUID, which CycloneDX uses to
// tell BOM documents apart.
func newSerialNumber() string {
	var u [16]byte
	rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40 // version 4: random
	u[8] = u[8]&0x3f | 0x80 // the standard (RFC 9562) variant
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// signatureComponentName names a certificate signature algorithm in the
// CBOM: Go's short name, which reads as an identifier, with the key that
// made it when known ("ECDSA-SHA256 by ECDSA P-384"). The reports use
// fuller words ("ECDSA with SHA-256", see policy.SignatureText); the CBOM
// keeps its names unchanged so that they match from one version to the next.
func signatureComponentName(signatureAlgorithm string, issuerKey *tlsscan.PublicKeyReport) string {
	if issuerKey == nil {
		return signatureAlgorithm
	}
	key := policy.KeyText(issuerKey.Algorithm, issuerKey.Bits, issuerKey.Curve)
	if key == signatureAlgorithm { // "Ed25519 by Ed25519" says nothing more
		return signatureAlgorithm
	}
	return signatureAlgorithm + " by " + key
}
