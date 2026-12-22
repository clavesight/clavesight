package policy

import (
	"sort"
	"strings"
	"sync"
)

// # CHECKING WHICH RULES ARE USED
//
// A policy file can carry rules that never do anything: a misspelt name that
// matches no algorithm, or a rule for something nobody runs. "clavesight
// policy check my.json results.jsonl" finds them: it classifies the
// saved reports again with the policy, with usage tracking on, and lists the
// rules of the file that decided nothing.
//
// A rule "decides" when it is the one that gave a verdict: an algorithm rule
// that named the algorithm, or the use rule or general rule for a primitive
// that was chosen by ruleFor. A general rule that a use rule always
// overrides therefore decides nothing, and is listed too.

// usage records which rules decided something. It is off (nil) unless
// TrackUse is called, so an ordinary scan pays nothing for it.
type usage struct {
	mu   sync.Mutex
	used map[string]bool
	// fromFile are the rules the user's file itself carries; the built-in
	// rules that "extends_default" adds are not the user's to tidy.
	fromFile map[string]bool
}

// ruleKey names a rule: "primitives|P-256", "uses|<use>|P-256" or
// "algorithms|<protocol>|<name>", or "do_not_trust|lattice" for an algorithm
// that is not to be trusted.
func ruleKey(parts ...string) string {
	return strings.Join(parts, "|")
}

// ruleKeys lists the keys of every rule in a policy.
func ruleKeys(p *Policy) map[string]bool {
	keys := map[string]bool{}
	for name := range p.Primitives {
		keys[ruleKey("primitives", name)] = true
	}
	for use, rules := range p.Uses {
		for name := range rules {
			keys[ruleKey("uses", use, name)] = true
		}
	}
	for protocol, rules := range p.Algorithms {
		for name := range rules {
			keys[ruleKey("algorithms", protocol, name)] = true
		}
	}
	for name := range p.Readiness.DoNotTrust {
		keys[ruleKey("do_not_trust", name)] = true
	}
	return keys
}

// TrackUse starts recording which rules decide something. Call it before
// classifying, and UnusedRules after.
func (p *Policy) TrackUse() {
	if p.usage == nil {
		p.usage = &usage{fromFile: ruleKeys(p)}
	}
	p.usage.used = map[string]bool{}
}

// noteUse records that a rule decided something (if tracking is on).
func (p *Policy) noteUse(parts ...string) {
	if p.usage == nil || p.usage.used == nil {
		return
	}
	p.usage.mu.Lock()
	p.usage.used[ruleKey(parts...)] = true
	p.usage.mu.Unlock()
}

// UnusedRules lists, sorted and in words, the rules of the policy file that
// decided nothing since TrackUse. For a built-in policy, every rule counts.
func (p *Policy) UnusedRules() []string {
	if p.usage == nil {
		return nil
	}
	p.usage.mu.Lock()
	defer p.usage.mu.Unlock()
	lines := []string{}
	for key := range p.usage.fromFile {
		if p.usage.used[key] {
			continue
		}
		parts := strings.Split(key, "|")
		switch parts[0] {
		case "primitives":
			lines = append(lines, "primitive "+parts[1])
		case "uses":
			lines = append(lines, "primitive "+parts[2]+", for use "+parts[1])
		case "do_not_trust":
			lines = append(lines, "do not trust "+parts[1])
		case "algorithms":
			lines = append(lines, parts[1]+" algorithm "+strings.Join(parts[2:], "|"))
		}
	}
	sort.Strings(lines)
	return lines
}
