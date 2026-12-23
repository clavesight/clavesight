// Package policy classifies the algorithms a scan finds, using a security
// policy that can be changed without rebuilding the program.
//
// # HOW CLASSIFICATION WORKS
//
// Every algorithm the scanners report comes with a list of the building
// blocks ("primitives") it is made of, recorded in each report's
// registry.go. A policy classifies each primitive as "compliant",
// "compliant-not-preferred" or "non-compliant", and an algorithm gets the
// WORST of them. A policy can instead name an algorithm, which then ignores
// its primitives, and can classify a primitive differently for one use
// (policyUses; see useParent for the two forms of certificate authority). A
// primitive the policy does not mention makes the algorithm "not-covered", so
// gaps are always visible. docs/POLICIES.md gives the full rules, with examples.
//
// # POLICY FILES
//
// Policies are JSON files. The two built-in ones (builtin.go) are in
// this folder; "clavesight policy write" prints it as a starting point. A
// policy file with "extends": "standard" only needs to list its changes.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/textfile"
)

// Classifications (see package judgement, whose verdicts hold them).
const (
	Compliant    = judgement.Compliant
	NotPreferred = judgement.NotPreferred
	NonCompliant = judgement.NonCompliant
	NotCovered   = judgement.NotCovered
	NotJudged    = judgement.NotJudged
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
	// KEM (see catalogue.IsKEM); the general rules for such a primitive
	// are in force everywhere else, so a plain X25519 still fails.
	UseHybridClassical = subject.UseHybridClassical
	// UseClassicalFallback: classical key exchange (a group, or a cipher
	// suite's ECDHE or DHE), and TLS 1.2, of a server or client that also has
	// post-quantum key exchange, where whoever prefers that gets it. Only
	// those without it are given the classical one. The same things are
	// judged by the general rules when that is not so (see package subject,
	// Fallback, which decides). A policy file refuses fallback by making
	// these rules non-compliant.
	UseClassicalFallback = subject.UseClassicalFallback
	// UseSoftwareSigning: a key the machine trusts to sign the software
	// it installs or starts: package-signing keys (apt, rpm) and Secure
	// Boot's keys. Like a root's key, only its publisher (the
	// distribution, Microsoft, the firmware maker) can replace it with a
	// post-quantum one.
	UseSoftwareSigning = "software-signing"
	// UseStrongMAC and UseWeakMAC: an SSH or IKE cipher, whose MAC (IKE's
	// integrity algorithm) is chosen separately: either every MAC that
	// could be chosen passes, or one is non-compliant (subject.CipherUse).
	// A strong MAC never lifts a general non-compliant rule (ruleFor).
	UseStrongMAC = subject.UseStrongMAC
	UseWeakMAC   = subject.UseWeakMAC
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
	UseCertificateAuthorityRoot, UseCertificateAuthorityIntermediate, UseHybridClassical, UseSoftwareSigning,
	UseStrongMAC, UseWeakMAC, UseClassicalFallback}

// useParent gives the more general use whose rules apply when a specific
// use has no rule for a primitive.
var useParent = map[string]string{
	UseCertificateAuthorityRoot:         UseCertificateAuthority,
	UseCertificateAuthorityIntermediate: UseCertificateAuthority,
	UseClassicalFallback:                UseKeyExchange,
}

// yieldingUses are the uses whose built-in rules give way to a more general
// rule in a file that extends the built-in policy: a file that says "P-256"
// is non-compliant means everywhere, and must not be undone by a built-in rule
// that accepts P-256 as a fallback. The other uses are about how two parts
// work together (a hybrid, a cipher and its MAC), which a rule about one part
// says nothing of.
var yieldingUses = []string{UseClassicalFallback, UseEndEntity, UseCertificateAuthority,
	UseCertificateAuthorityRoot, UseCertificateAuthorityIntermediate}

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

// Rule is the classification of one primitive or algorithm.
type Rule struct {
	Classification string `json:"classification"`
	Reason         string `json:"reason,omitempty"`
}

// Info gives the details of this policy to put in a report.
func (p *Policy) Info() *policyinfo.Info {
	return &policyinfo.Info{Name: p.Name, Version: p.Version, Description: p.Description, Source: p.Source,
		DoNotTrust: p.trust.DoNotTrust()}
}

// CurrentFormat is the version of the policy file's layout. It goes up only
// when an earlier Clavesight would misread a file, not when a field is added:
// a field it does not know is an error to it already.
const CurrentFormat = 1

// Policy is a complete security policy.
type Policy struct {
	// Format is the version of the policy file's layout (CurrentFormat). A
	// file without one is format 1. It is not Version, which is the
	// author's own.
	Format int `json:"format,omitempty"`

	// Name, Version and Description describe the policy; they are shown
	// in the report.
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Description string `json:"description,omitempty"`

	// Extends names a built-in policy to start from (builtin.go), with this
	// file's entries on top. The file then only needs its changes.
	Extends string `json:"extends,omitempty"`

	// Primitives classifies building blocks, such as "P-256" or "SHA-1".
	Primitives map[string]Rule `json:"primitives"`

	// Algorithms classifies individual algorithms by protocol ("tls",
	// "ssh", "ike", "oracle", "pptp" ...) and by the name shown in the
	// report. These win over the primitives.
	Algorithms map[string]map[string]Rule `json:"algorithms,omitempty"`

	// Uses classifies primitives differently for one use (see
	// policyUses), overriding Primitives for that use only.
	Uses map[string]map[string]Rule `json:"uses,omitempty"`

	// Readiness makes the readiness answers stricter (readiness.go).
	Readiness Readiness `json:"readiness"`

	// trust is Readiness as the answers and the verdicts ask it (settle).
	trust judgement.Trust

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

// Load reads a policy file, to judge with the given subjects.
func Load(path string, subjects subject.Set) (*Policy, error) {
	data, err := textfile.ReadFile(path) // PowerShell may have saved it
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
	if err := p.settleReadiness(); err != nil {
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
	if p.Extends != "" {
		base := BuiltIn(p.Extends, subjects)
		p = base.with(p)
		p.Source = path + ", extending the built-in " + p.Extends + " policy"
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
		warning := fmt.Sprintf("primitive %q %s is not one Clavesight reports, so that rule never applies", m.name, m.where)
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
	// Before anything reads it, as Go's reader would let both of these pass.
	if err := checkWritten(data); err != nil {
		return nil, fmt.Errorf("not valid policy JSON: %w", err)
	}

	// The format comes first: a file of a later one can have fields this
	// version does not know, and "unknown field" would not say why.
	var layout struct {
		Format         *int  `json:"format"`
		ExtendsDefault *bool `json:"extends_default"` // up to version 0.7
	}
	if json.Unmarshal(data, &layout) == nil && layout.Format != nil && (*layout.Format < 1 || *layout.Format > CurrentFormat) {
		return nil, fmt.Errorf("its \"format\" is %d, and this version of Clavesight reads format %d: use a newer Clavesight, or correct the number", *layout.Format, CurrentFormat)
	}

	if layout.ExtendsDefault != nil {
		return nil, errors.New(`"extends_default" is now "extends": write "extends": "standard" to start from the standard policy, or "extends": "strict" for the strict one`)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields() // catch misspelt field names
	p := &Policy{subjects: subjects}
	if err := decoder.Decode(p); err != nil {
		return nil, fmt.Errorf("not valid policy JSON: %w", err)
	}

	if p.Name == "" {
		return nil, fmt.Errorf(`the policy needs a "name"`)
	}
	if p.Extends != "" && !IsBuiltIn(p.Extends) {
		return nil, fmt.Errorf("\"extends\" is %q: it can be %s", p.Extends, strings.Join(BuiltInNames, " or "))
	}
	if err := p.checkClassicalCertificates(); err != nil {
		return nil, err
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

// checkWritten finds two mistakes that Go's JSON reader accepts silently, and
// that leave a policy other than the one its author sees: a name written twice
// in one section, of which only the last would count (so that a ban could be
// undone further down the file), and text after the end of the policy.
func checkWritten(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := checkNamesOnce(decoder, "the policy"); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("there is more text after the end of the policy")
	}
	return nil
}

// checkNamesOnce reads one JSON value, and gives an error if an object in it
// has the same name twice. where says what the value is, for the message.
func checkNamesOnce(decoder *json.Decoder, where string) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('['):
		for decoder.More() {
			if err := checkNamesOnce(decoder, where); err != nil {
				return err
			}
		}
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			name, _ := token.(string) // always one: the decoder checks it
			if seen[name] {
				return fmt.Errorf("%s has %q twice: keep one", where, name)
			}
			seen[name] = true
			if err := checkNamesOnce(decoder, strconv.Quote(name)); err != nil {
				return err
			}
		}
	default:
		return nil // a text, a number, true, false or null
	}
	_, err = decoder.Token() // the closing bracket
	return err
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

// formerWords are the classifications that policy files used up to version
// 0.7, with the word for each now. They are refused, not accepted quietly, so
// that every policy file in use says the same thing in the same words.
var formerWords = map[string]string{
	"recommended": Compliant,
	"acceptable":  NotPreferred,
}

// checkRule checks a rule's classification is one we know.
func checkRule(rule Rule) error {
	if now, former := formerWords[rule.Classification]; former {
		return fmt.Errorf("classification %q is now written %q: change it throughout the file (%q is now %q, and %q is now %q)",
			rule.Classification, now, "recommended", Compliant, "acceptable", NotPreferred)
	}
	switch rule.Classification {
	case Compliant, NotPreferred, NonCompliant:
		return nil
	}
	return fmt.Errorf("classification %q is not one of %s, %s, %s", rule.Classification, Compliant, NotPreferred, NonCompliant)
}

// with returns a copy of p with the entries from changes applied on top.
// The name and description come from changes.
func (p *Policy) with(changes *Policy) *Policy {
	result := &Policy{
		subjects:    p.subjects,
		Format:      p.Format,
		Name:        changes.Name,
		Version:     changes.Version,
		Description: changes.Description,
		Primitives:  map[string]Rule{},
		Algorithms:  map[string]map[string]Rule{},
		Uses:        map[string]map[string]Rule{},
		Extends:     changes.Extends,
		// The built-in policies distrust nothing, so there is nothing to merge
		// but what the file leaves out.
		Readiness: changes.Readiness,
	}
	if result.Readiness.ClassicalCertificates == "" {
		result.Readiness.ClassicalCertificates = p.Readiness.ClassicalCertificates
	}
	result.trust = changes.trust.WithCertificates(result.Readiness.allowsClassicalCertificates())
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
				if source == p && changes.overrules(use, name) {
					continue
				}
				result.Uses[use][name] = rule
			}
		}
	}
	return result
}

// overrules says whether a file that extends the built-in policy has a more
// general rule for a primitive, which replaces the built-in rule for one use
// (yieldingUses).
func (changes *Policy) overrules(use, primitive string) bool {
	if !slices.Contains(yieldingUses, use) {
		return false
	}
	for parent := useParent[use]; parent != ""; parent = useParent[parent] {
		if _, found := changes.Uses[parent][primitive]; found {
			return true
		}
	}
	_, found := changes.Primitives[primitive]
	return found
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
	// A rule for this exact algorithm wins, except over what the policy says
	// not to trust.
	if rule, found := p.Algorithms[protocol][name]; found && !slices.ContainsFunc(primitives, p.distrusts) {
		p.noteUse("algorithms", protocol, name)
		return judgement.Because(rule.Classification, rule.Reason)
	}
	if len(primitives) == 0 {
		return judgement.Because(NotCovered, NotCoveredReason)
	}

	// Otherwise: the worst of the primitives. Unknown primitives are
	// collected separately.
	// In a hybrid key exchange, the classical primitives are judged as the
	// classical half of a hybrid (see UseHybridClassical).
	hybrid := false
	if use == UseKeyExchange || use == UseClassicalFallback {
		for _, primitive := range primitives {
			if catalogue.IsKEM(primitive) && !p.distrusts(primitive) {
				hybrid = true
			}
		}
	}

	worst := ""
	var reasons []judgement.Reason
	unknown := []string{}
	for _, primitive := range primitives {
		primitiveUse := use
		if hybrid && !catalogue.IsKEM(primitive) {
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

	// An unknown primitive makes the result "not-covered", unless a
	// known one already makes it non-compliant.
	if len(unknown) > 0 && worst != NonCompliant {
		return judgement.Because(NotCovered, NotCoveredReason+": "+strings.Join(unknown, ", "))
	}
	return Verdict{Classification: worst, Reasons: reasons}
}

// distrusts says whether a primitive rests only on algorithms that the policy
// says not to trust.
func (p *Policy) distrusts(primitive string) bool {
	_, refused := p.trust.Refusal(catalogue.RestsOn(primitive))
	return refused
}

// ruleFor finds the rule for a primitive used in the given way: the most
// specific use first, then its more general use, then the general rule.
func (p *Policy) ruleFor(use string, primitive string) (Rule, bool) {
	// What the policy says not to trust fails, whatever its rules say, so
	// that the verdicts and the readiness answers agree.
	if entry, refused := p.trust.Refusal(catalogue.RestsOn(primitive)); refused {
		p.noteUse("do_not_trust", entry.Name)
		return Rule{Classification: NonCompliant, Reason: judgement.NotTrustedReason + ": " + entry.Reason}, true
	}
	// A mode the policy bans outright stays banned whatever the MAC, so
	// that a user's ban is not undone by the built-in strong-mac rules.
	if use == UseStrongMAC && p.Primitives[primitive].Classification == NonCompliant {
		use = ""
	}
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
	case Compliant:
		return 1
	case NotPreferred:
		return 2
	case NotCovered:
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

// NotCoveredReason is the reason for a verdict of NotCovered, followed by
// the unknown primitives if only some are.
const NotCoveredReason = "not covered by the policy"

// addReason adds a primitive's reason to the list. Primitives with the very
// same reason are kept together, so that an algorithm made of several
// classical public-key parts says "ECDHE, RSA: classical public-key
// cryptography: broken by ..." once, not once for each.
//
// A primitive that only narrows one already listed for the same reason is
// left out: an RSA 3072 key has the primitives "RSA" and "RSA-3072", and
// "RSA, RSA-3072: quantum-vulnerable" would say RSA twice.
func addReason(reasons []judgement.Reason, primitive string, text string) []judgement.Reason {
	if text == "" {
		return reasons
	}
	for i := range reasons {
		if reasons[i].Text == text {
			for _, listed := range reasons[i].Primitives {
				if strings.HasPrefix(primitive, listed+"-") {
					return reasons
				}
			}
			reasons[i].Primitives = append(reasons[i].Primitives, primitive)
			return reasons
		}
	}
	return append(reasons, judgement.Reason{Primitives: []string{primitive}, Text: text})
}
