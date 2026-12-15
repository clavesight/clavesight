// Package policy classifies the algorithms a scan finds, using a security
// policy that can be changed without rebuilding the program.
//
// # HOW CLASSIFICATION WORKS
//
// Every algorithm the scanners report comes with a list of the building
// blocks ("primitives") it is made of. For example, the TLS signature scheme
// ecdsa_secp256r1_sha256 is made of ECDSA, P-256 and SHA-256. Those facts
// are recorded in each scanner's registry.go.
//
// A policy says how each primitive is classified:
//
//	recommended    current best practice
//	acceptable     still secure, but not the first choice
//	non-compliant  old, weak, deprecated or not allowed
//
// An algorithm gets the WORST classification of its primitives. So one line
// in a policy, such as "P-256 is non-compliant", flags every algorithm in
// every protocol that uses P-256.
//
// A policy can also name individual algorithms, which then ignore their
// primitives. This is for exceptions, for example allowing a hybrid
// post-quantum group that includes P-256.
//
// A policy can also classify a primitive differently for one use, in its
// "uses" section. For example, P-256 can stay acceptable for key exchange
// and server keys but be non-compliant for certificate authorities:
//
//	"uses": {"certificate-authority": {"P-256": {"classification": "non-compliant"}}}
//
// The uses are listed in policyUses. A use rule replaces the general
// primitive rule only where the scanner says the primitive is used that
// way; everywhere else the general rule still applies. Two uses are more
// specific forms of "certificate-authority" (see useParent): a rule under
// "certificate-authority-root" applies to roots only, and one under
// "certificate-authority" to roots and intermediates alike, unless the
// specific use has its own rule for that primitive.
//
// If an algorithm uses a primitive the policy does not mention, it is
// marked "unclassified" (unless something else already makes it
// non-compliant), so gaps in a policy are always visible.
//
// # POLICY FILES
//
// Policies are JSON files. The built-in default is default-policy.json in
// this folder; "clavesight -write-policy" prints it as a starting point. A
// policy file with "extends_default": true only needs to list its changes.
package policy

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/clavesight/clavesight/internal/subject"

	"os"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/judge/pqc"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
)

// Classifications (see package judgement, whose verdicts hold them).
const (
	Recommended  = judgement.Recommended
	Acceptable   = judgement.Acceptable
	NonCompliant = judgement.NonCompliant
	Unclassified = judgement.Unclassified
)

// Protocol names used in the "algorithms" part of a policy file. The
// subjects use the same ones (see package subject), and so does the scanner
// for the protocols it shares with the policy.
const (
	ProtocolTLS = subject.ProtocolTLS
	ProtocolSSH = subject.ProtocolSSH
	ProtocolIKE = subject.ProtocolIKE
	ProtocolVNC = subject.ProtocolVNC
	// ProtocolHost is for libraries found by "clavesight host": in a
	// policy file, "algorithms": {"host": {"OpenSSL": {...}}} overrides
	// the classification of a library by its name.
	ProtocolHost = subject.ProtocolHost
)

// Uses, for the "uses" part of a policy file. Each place that classifies
// something says which use it is (see apply.go); things with no use, such
// as cipher suites and protocol versions, follow the general rules only.
const (
	// UseKeyExchange: key agreement and key encapsulation, such as TLS
	// groups and curves, DHE primes, SSH key exchange and IKE groups.
	UseKeyExchange = subject.UseKeyExchange
	// UseEndEntity: a server's (or client's) own key and the signatures
	// it makes in the handshake: TLS signature schemes, the key in a
	// server certificate, SSH host keys and host key algorithms.
	UseEndEntity = subject.UseEndEntity
	// UseCertificateAuthority: certificate authorities in general. Its
	// rules apply to both kinds below, and to the schemes a client
	// accepts in certificates.
	UseCertificateAuthority = "certificate-authority"
	// UseCertificateAuthorityRoot: a root certificate's key (a
	// self-signed certificate in a chain, or a root from a trust store)
	// and an OpenSSH certificate authority's key. A root's signature on
	// itself is never classified: it is trusted because it is in a
	// trust store, not because of its signature.
	UseCertificateAuthorityRoot = subject.UseCertificateAuthorityRoot
	// UseCertificateAuthorityIntermediate: an intermediate certificate's
	// key and the signature on it. A cross-signed root sent in a chain
	// (signed by another root) is an intermediate there.
	UseCertificateAuthorityIntermediate = subject.UseCertificateAuthorityIntermediate
	// UseHybridClassical: the classical half (X25519, P-256 and so on) of a
	// hybrid key exchange such as X25519MLKEM768. It is judged separately
	// because the hybrid is meant to stay safe if either half is broken:
	// a quantum computer breaks the classical half, but the post-quantum
	// half still protects the traffic, so the hybrid must not fail for it.
	// It applies only when the key exchange also contains a post-quantum
	// KEM (see pqc.IsKEM); the general rules for such a primitive
	// are in force everywhere else, so a plain X25519 still fails.
	UseHybridClassical = subject.UseHybridClassical
	// UseSoftwareSigning: a key the machine trusts to sign the software
	// it installs or starts: package-signing keys (apt, rpm) and Secure
	// Boot's keys. Like a root's key, only its publisher (the
	// distribution, Microsoft, the firmware maker) can replace it with a
	// post-quantum one.
	UseSoftwareSigning = "software-signing"
)

// Each certificate is classified by the role it plays in the chain, and
// so is the signature on it: the server's own certificate (key and
// signature) as UseEndEntity, an intermediate's as
// UseCertificateAuthorityIntermediate, and a root's key as
// UseCertificateAuthorityRoot. The key that made a signature is not part
// of the signature's classification: that key is classified on its own
// certificate, under its own role.

// policyUses lists the use names allowed in the "uses" part of a policy
// file.
var policyUses = []string{UseKeyExchange, UseEndEntity, UseCertificateAuthority,
	UseCertificateAuthorityRoot, UseCertificateAuthorityIntermediate, UseHybridClassical, UseSoftwareSigning}

// useParent gives the more general use whose rules apply when a specific
// use has no rule for a primitive.
var useParent = map[string]string{
	UseCertificateAuthorityRoot:         UseCertificateAuthority,
	UseCertificateAuthorityIntermediate: UseCertificateAuthority,
}

// policyProtocols lists the protocol names allowed in the "algorithms"
// part of a policy file.
//
// A protocol that is a subject (package subject) gives its own name.
func policyProtocols(subjects subject.Set) []string {
	names := []string{ProtocolTLS}
	for _, scannable := range subjects.Scannables() {
		names = append(names, scannable.Protocol())
	}
	return append(names, ProtocolHost)
}

// defaultPolicyJSON is the built-in policy, compiled into the program.
//
//go:embed default-policy.json
var defaultPolicyJSON []byte

// Rule is the classification of one primitive or algorithm.
type Rule struct {
	Classification string `json:"classification"`
	Reason         string `json:"reason,omitempty"`
}

// Info gives the details of this policy to put in a report.
func (p *Policy) Info() *policyinfo.Info {
	return &policyinfo.Info{Name: p.Name, Version: p.Version, Description: p.Description, Source: p.Source}
}

// Policy is a complete security policy.
type Policy struct {
	// Name, Version and Description describe the policy; they are shown
	// in the report.
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Description string `json:"description,omitempty"`

	// ExtendsDefault means: start from the built-in policy and apply this
	// file's entries on top. The file then only needs its changes.
	ExtendsDefault bool `json:"extends_default,omitempty"`

	// Primitives classifies building blocks, such as "P-256" or "SHA-1".
	Primitives map[string]Rule `json:"primitives"`

	// Algorithms classifies individual algorithms by protocol ("tls",
	// "ssh", "ike", "oracle", "pptp" ...) and by the name shown in the
	// report. These win over the primitives.
	Algorithms map[string]map[string]Rule `json:"algorithms,omitempty"`

	// Uses classifies primitives differently for one use (see
	// policyUses), overriding Primitives for that use only.
	Uses map[string]map[string]Rule `json:"uses,omitempty"`

	// subjects are what the policy judges reports with, and whose protocol
	// and algorithm names a policy file may use (see Default and Load).
	subjects subject.Set

	// Source says where the policy came from: "built-in" or a file path.
	Source string `json:"-"`

	// Warnings are things in the policy file that are allowed but are
	// probably mistakes, such as a misspelt primitive name (see
	// unknownPrimitives). The program prints them before scanning.
	Warnings []string `json:"-"`

	// usage records which rules decided something, when TrackUse is on
	// (usage.go).
	usage *usage
}

// Verdict is the result of classifying one algorithm (see package
// judgement, where it is defined, so the reports can hold it).
type Verdict = judgement.Verdict

// DefaultJSON returns the built-in policy file's text.
func DefaultJSON() []byte {
	return defaultPolicyJSON
}

// Default returns the built-in policy, judging with the given subjects
// (package list has them all).
func Default(subjects subject.Set) *Policy {
	p, err := parse(defaultPolicyJSON, subjects)
	if err != nil {
		// The built-in policy is checked by the tests, so this means
		// the program itself was built wrongly.
		panic("built-in policy is invalid: " + err.Error())
	}
	p.Source = "built-in"
	return p
}

// Load reads a policy file, to judge with the given subjects.
func Load(path string, subjects subject.Set) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read policy file: %w", err)
	}
	p, err := parse(data, subjects)
	if err != nil {
		return nil, fmt.Errorf("policy file %s: %w", path, err)
	}
	p.Source = path
	// Accept names spelt loosely ("p256", "SHA_256") as the names
	// clavesight reports, before anything else looks at them.
	if err := spellPrimitivesProperly(p); err != nil {
		return nil, fmt.Errorf("policy file %s: %w", path, err)
	}
	algorithmWarnings, err := spellAlgorithmsProperly(p)
	if err != nil {
		return nil, fmt.Errorf("policy file %s: %w", path, err)
	}
	warnings := []string{}
	for _, warning := range append(unknownPrimitives(p), algorithmWarnings...) {
		warnings = append(warnings, "policy file "+path+": "+warning)
	}

	fileRules := ruleKeys(p)
	if p.ExtendsDefault {
		p = Default(subjects).with(p)
		p.Source = path + ", extending the built-in policy"
	}
	p.Warnings = warnings
	p.usage = &usage{fromFile: fileRules}
	return p, nil
}

// spellPrimitivesProperly lets a policy file name a primitive loosely. A
// name that matches a known one except for capitals, hyphens, underscores,
// dots or spaces ("p256", "sha_256", "ML KEM 768"), or is another name for
// it (aliases.go: "secp256r1", "ffdhe2048"), is renamed to the name
// clavesight reports ("P-256", "SHA-256", "ML-KEM-768"), so the rule works.
// Names that match nothing are left alone for unknownPrimitives to warn about.
//
// If two entries of one section end up as the same primitive (say "P-256"
// and "P256"), it is an error: it is not clear which rule is meant.
func spellPrimitivesProperly(file *Policy) error {
	canonical := map[string]string{} // loose spelling -> the reported name
	for name := range Default(file.subjects).Primitives {
		canonical[looseName(name)] = name
	}

	fix := func(section string, rules map[string]Rule) (map[string]Rule, error) {
		fixed := make(map[string]Rule, len(rules))
		wrote := map[string]string{}                  // reported name -> the spelling in the file
		for _, name := range sortedRuleNames(rules) { // sorted: the same error every time
			proper := name
			if known, found := canonical[looseName(name)]; found {
				proper = known
			} else if known, found := primitiveAliases[looseName(name)]; found {
				proper = known // another name for it (aliases.go)
			}
			if other, clash := wrote[proper]; clash {
				return nil, fmt.Errorf("%s names %q and %q, which are the same primitive (%s): keep one", section, other, name, proper)
			}
			wrote[proper] = name
			fixed[proper] = rules[name]
		}
		return fixed, nil
	}

	var err error
	if file.Primitives != nil {
		if file.Primitives, err = fix(`"primitives"`, file.Primitives); err != nil {
			return err
		}
	}
	for use, rules := range file.Uses {
		if file.Uses[use], err = fix(`"uses", "`+use+`"`, rules); err != nil {
			return err
		}
	}
	return nil
}

// sortedRuleNames returns the names in a set of rules in alphabetical order.
func sortedRuleNames(rules map[string]Rule) []string {
	names := make([]string, 0, len(rules))
	for name := range rules {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// unknownPrimitives warns about each primitive a policy file names that no
// scanner reports. A rule for one can never apply, so it is almost always a
// typo, such as "P-257" for "P-256", and the user would otherwise believe
// the rule is in force.
//
// The names the scanners report are exactly those the built-in policy
// classifies (a test, TestDefaultPolicyCoversEverything, makes sure of
// that), so the built-in policy serves as the list of known names.
func unknownPrimitives(file *Policy) []string {
	known := Default(file.subjects).Primitives

	// Every place a primitive is named, with where it is, for the message.
	type mention struct{ name, where string }
	mentions := []mention{}
	for name := range file.Primitives {
		mentions = append(mentions, mention{name, `under "primitives"`})
	}
	for use, primitives := range file.Uses {
		for name := range primitives {
			mentions = append(mentions, mention{name, `under "uses", "` + use + `"`})
		}
	}

	warnings := []string{}
	for _, m := range mentions {
		if _, found := known[m.name]; found {
			continue
		}
		warning := fmt.Sprintf("primitive %q %s is not one clavesight reports, so that rule never applies", m.name, m.where)
		if hint := preStandardHint(m.name); hint != "" {
			warning += " (" + hint + ")"
		}
		warnings = append(warnings, warning)
	}
	sort.Strings(warnings) // the same order every time
	return warnings
}

// looseName lowers a name's case and drops everything but letters and
// digits, for comparing names that may be written differently.
func looseName(name string) string {
	loose := []rune{}
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			loose = append(loose, r)
		}
	}
	return string(loose)
}

// parse reads and checks policy JSON.
func parse(data []byte, subjects subject.Set) (*Policy, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields() // catch misspelt field names
	p := &Policy{subjects: subjects}
	if err := decoder.Decode(p); err != nil {
		return nil, fmt.Errorf("not valid policy JSON: %w", err)
	}

	if p.Name == "" {
		return nil, fmt.Errorf(`the policy needs a "name"`)
	}
	for primitive, rule := range p.Primitives {
		if err := checkRule(rule); err != nil {
			return nil, fmt.Errorf("primitive %q: %w", primitive, err)
		}
	}
	for protocol, algorithms := range p.Algorithms {
		if !isPolicyProtocol(protocol, subjects) {
			return nil, fmt.Errorf("unknown protocol %q under \"algorithms\" (use one of: %s)", protocol, strings.Join(policyProtocols(subjects), ", "))
		}
		for name, rule := range algorithms {
			if err := checkRule(rule); err != nil {
				return nil, fmt.Errorf("%s algorithm %q: %w", protocol, name, err)
			}
		}
	}
	for use, primitives := range p.Uses {
		if !isPolicyUse(use) {
			return nil, fmt.Errorf("unknown use %q under \"uses\" (use one of: %s)", use, strings.Join(policyUses, ", "))
		}
		for primitive, rule := range primitives {
			if err := checkRule(rule); err != nil {
				return nil, fmt.Errorf("%s primitive %q: %w", use, primitive, err)
			}
		}
	}
	return p, nil
}

// isPolicyUse says whether a policy file may use this name under "uses".
func isPolicyUse(use string) bool {
	for _, known := range policyUses {
		if known == use {
			return true
		}
	}
	return false
}

// isPolicyProtocol says whether a policy file may use this protocol name
// under "algorithms".
func isPolicyProtocol(protocol string, subjects subject.Set) bool {
	for _, known := range policyProtocols(subjects) {
		if known == protocol {
			return true
		}
	}
	return false
}

// checkRule checks a rule's classification is one we know.
func checkRule(rule Rule) error {
	switch rule.Classification {
	case Recommended, Acceptable, NonCompliant:
		return nil
	}
	return fmt.Errorf("classification %q is not one of %s, %s, %s", rule.Classification, Recommended, Acceptable, NonCompliant)
}

// with returns a copy of p with the entries from changes applied on top.
// The name and description come from changes.
func (p *Policy) with(changes *Policy) *Policy {
	result := &Policy{
		subjects:    p.subjects,
		Name:        changes.Name,
		Version:     changes.Version,
		Description: changes.Description,
		Primitives:  map[string]Rule{},
		Algorithms:  map[string]map[string]Rule{},
		Uses:        map[string]map[string]Rule{},
	}
	for name, rule := range p.Primitives {
		result.Primitives[name] = rule
	}
	for name, rule := range changes.Primitives {
		result.Primitives[name] = rule
	}
	for _, source := range []*Policy{p, changes} {
		for protocol, algorithms := range source.Algorithms {
			if result.Algorithms[protocol] == nil {
				result.Algorithms[protocol] = map[string]Rule{}
			}
			for name, rule := range algorithms {
				result.Algorithms[protocol][name] = rule
			}
		}
	}
	for _, source := range []*Policy{p, changes} {
		for use, primitives := range source.Uses {
			if result.Uses[use] == nil {
				result.Uses[use] = map[string]Rule{}
			}
			for name, rule := range primitives {
				result.Uses[use][name] = rule
			}
		}
	}
	return result
}

// Classify classifies one algorithm, given the protocol, the algorithm's
// name as shown in the report, and the primitives it is made of. Only the
// general rules apply; ClassifyAs also applies the rules for one use.
func (p *Policy) Classify(protocol string, name string, primitives []string) Verdict {
	return p.ClassifyAs(protocol, "", name, primitives)
}

// ClassifyAs classifies one algorithm used in the given way (one of
// policyUses, or "" for none). A primitive with a rule under that use in
// the policy's "uses" section gets that rule; otherwise a rule under the
// more general use (useParent), if any; otherwise its general rule.
func (p *Policy) ClassifyAs(protocol string, use string, name string, primitives []string) Verdict {
	// A rule for this exact algorithm wins.
	if rule, found := p.Algorithms[protocol][name]; found {
		p.noteUse("algorithms", protocol, name)
		return Verdict{Classification: rule.Classification, Reason: rule.Reason}
	}
	if len(primitives) == 0 {
		return Verdict{Classification: Unclassified, Reason: "not covered by the policy"}
	}

	// Otherwise: the worst of the primitives. Unknown primitives are
	// collected separately.
	// In a hybrid key exchange, the classical primitives are judged as the
	// classical half of a hybrid (see UseHybridClassical).
	hybrid := false
	if use == UseKeyExchange {
		for _, primitive := range primitives {
			if pqc.IsKEM(primitive) {
				hybrid = true
			}
		}
	}

	worst := ""
	var reasons []primitiveReason
	unknown := []string{}
	for _, primitive := range primitives {
		primitiveUse := use
		if hybrid && !pqc.IsKEM(primitive) {
			primitiveUse = UseHybridClassical
		}
		rule, found := p.ruleFor(primitiveUse, primitive)
		if !found {
			unknown = append(unknown, primitive)
			continue
		}
		switch {
		case worst == "" || severity(rule.Classification) > severity(worst):
			worst = rule.Classification
			reasons = nil
			reasons = addReason(reasons, primitive, rule.Reason)
		case rule.Classification == worst:
			reasons = addReason(reasons, primitive, rule.Reason)
		}
	}

	// An unknown primitive makes the result "unclassified", unless a
	// known one already makes it non-compliant.
	if len(unknown) > 0 && worst != NonCompliant {
		return Verdict{Classification: Unclassified, Reason: "not covered by the policy: " + strings.Join(unknown, ", ")}
	}
	return Verdict{Classification: worst, Reason: joinReasons(reasons)}
}

// ruleFor finds the rule for a primitive used in the given way: the most
// specific use first, then its more general use, then the general rule.
func (p *Policy) ruleFor(use string, primitive string) (Rule, bool) {
	for use != "" {
		if rule, found := p.Uses[use][primitive]; found {
			p.noteUse("uses", use, primitive)
			return rule, true
		}
		use = useParent[use] // "" when there is no more general use
	}
	rule, found := p.Primitives[primitive]
	if found {
		p.noteUse("primitives", primitive)
	}
	return rule, found
}

// severity orders classifications from best to worst.
func severity(classification string) int {
	switch classification {
	case Recommended:
		return 1
	case Acceptable:
		return 2
	case Unclassified:
		return 3
	case NonCompliant:
		return 4
	}
	return 0
}

// PrimitiveNames lists every primitive the policy classifies, sorted.
func (p *Policy) PrimitiveNames() []string {
	names := []string{}
	for name := range p.Primitives {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// primitiveReason is one reason for a verdict, with the primitives it is
// given for.
type primitiveReason struct {
	text       string
	primitives []string
}

// addReason adds a primitive's reason to the list. Primitives with the very
// same reason are kept together, so that an algorithm made of several
// classical public-key parts says "ECDHE, RSA: classical public-key
// cryptography: broken by ..." once, not once for each.
//
// A primitive that only narrows one already listed for the same reason is
// left out: an RSA 3072 key has the primitives "RSA" and "RSA-3072", and
// "RSA, RSA-3072: quantum-vulnerable" would say RSA twice.
func addReason(reasons []primitiveReason, primitive string, text string) []primitiveReason {
	if text == "" {
		return reasons
	}
	for i := range reasons {
		if reasons[i].text == text {
			for _, listed := range reasons[i].primitives {
				if strings.HasPrefix(primitive, listed+"-") {
					return reasons
				}
			}
			reasons[i].primitives = append(reasons[i].primitives, primitive)
			return reasons
		}
	}
	return append(reasons, primitiveReason{text, []string{primitive}})
}

// joinReasons writes the reasons as "primitive, primitive: reason; ...".
func joinReasons(reasons []primitiveReason) string {
	parts := []string{}
	for _, reason := range reasons {
		parts = append(parts, strings.Join(reason.primitives, ", ")+": "+reason.text)
	}
	return strings.Join(parts, "; ")
}
