package serviceconf

// The sites that Traefik serves because of a container's labels, which is the usual way to
// use it with Docker:
//
//	traefik.http.routers.shop.rule = Host(`shop.example.com`) && PathPrefix(`/basket`)
//
// Labels hold no TLS settings, only the name of a set of options that is in a file, and
// those files are read elsewhere (traefikstart.go).

import (
	"regexp"
	"slices"
	"strings"
)

// TraefikProgram is the name of Traefik's program, whose ports the names are for.
const TraefikProgram = "traefik"

// traefikRuleLabel is a label with the rule of a router. Capitals do not matter to Traefik.
var traefikRuleLabel = regexp.MustCompile(`(?i)^traefik\.(?:http|tcp)\.routers\.[^.]+\.rule$`)

// traefikEnable is the label that takes a container out ("false") or in.
const traefikEnable = "traefik.enable"

// IsTraefikLabel says whether a label is one that TraefikLabelNames reads. No other should
// be kept: some of Traefik's hold passwords.
func IsTraefikLabel(name string) bool {
	return traefikRuleLabel.MatchString(name) || strings.EqualFold(name, traefikEnable)
}

// TraefikLabelNames gives the host names in the rules of these containers' labels, in
// order and once each.
//
// Whether Traefik is told to read labels, and which of several does, is not worked out. A
// name that it does not serve gets the default answer, and is left out of the report.
func TraefikLabelNames(containers []map[string]string) []string {
	names := []string{}
	for _, labels := range containers {
		rules, out := []string{}, false
		for name, value := range labels {
			switch {
			case strings.EqualFold(name, traefikEnable):
				out = strings.EqualFold(strings.TrimSpace(value), "false")
			case traefikRuleLabel.MatchString(name):
				rules = append(rules, value)
			}
		}
		if !out {
			for _, rule := range rules {
				names = append(names, namesInRule(rule)...)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// namesInRule gives the names in the rules in a text: Host(`a.example.com`) and
// HostSNI(`a.example.com`).
func namesInRule(text string) []string {
	names := []string{}
	for _, rule := range traefikRule.FindAllStringSubmatch(text, -1) {
		for _, name := range quoted.FindAllStringSubmatch(rule[1], -1) {
			// In a TOML string the quotes are themselves escaped (\").
			names = append(names, strings.TrimSuffix(name[1], `\`))
		}
	}
	return names
}
