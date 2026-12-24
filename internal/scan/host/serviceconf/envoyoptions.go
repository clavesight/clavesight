package serviceconf

// Envoy's TLS settings, which a listener has in a DownstreamTlsContext:
//
//	typed_config:
//	  "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
//	  common_tls_context:
//	    tls_params:
//	      ecdh_curves: [X25519MLKEM768, X25519]
//
// An UpstreamTlsContext is for the servers behind Envoy and is left out, and so is
// HTTP/3 (QuicDownstreamTransport). Envoy takes its names as tlsParams too.
//
// Not read: what comes from a control plane, or from other files that this one names.

import (
	"net"
	"slices"
	"strings"
)

// Envoy is what the settings are listed as.
var Envoy = Layout{Name: "Envoy", Programs: []string{"envoy"}}

// The names of the settings kept, as Envoy's manual writes them.
const (
	EnvoyCurves     = "ecdh_curves"
	EnvoyMinVersion = "tls_minimum_protocol_version"
	EnvoyMaxVersion = "tls_maximum_protocol_version"
	EnvoyCiphers    = "cipher_suites"
	EnvoyCompliance = "compliance_policies"
	// EnvoySwitch is a runtime setting: false takes ML-KEM out of the default curves
	// of Envoy 1.40 and later.
	EnvoySwitch = "envoy.reloadable_features.pqc_default_ecdh_curves"
)

var envoyNames = []string{EnvoyCurves, EnvoyMinVersion, EnvoyMaxVersion, EnvoyCiphers, EnvoyCompliance}

// EnvoyOption is one setting.
type EnvoyOption struct {
	Line   int
	Name   string
	Values []string
}

// EnvoyConfig is what one of Envoy's files says about TLS.
type EnvoyConfig struct {
	Path    string
	Options []EnvoyOption // of all its listeners' TLS contexts
	// DefaultCurves says that a context names no curves, so that Envoy's own list is
	// used there.
	DefaultCurves bool
	// Switch is EnvoySwitch, nil if it is not set.
	Switch *EnvoyOption
	// LocalOnly says that every listener takes connections from this machine only.
	LocalOnly bool
}

// EnvoyConfigs reads Envoy's files that have a TLS context for a listener.
func EnvoyConfigs(root string) []EnvoyConfig {
	found := []EnvoyConfig{}
	for _, file := range envoyFiles {
		if text, ok := proxyFile(root, file); ok {
			if config, hasTLS := envoyConfig(text); hasTLS {
				config.Path = file
				found = append(found, config)
			}
		}
	}
	return found
}

// envoyContext is one DownstreamTlsContext.
type envoyContext struct {
	options []EnvoyOption
	unsure  bool // part of it is written in a way that is not read
}

// envoyConfig reads one file. hasTLS is false if no listener in it uses TLS.
func envoyConfig(text string) (config EnvoyConfig, hasTLS bool) {
	settings := yamlSettings(text)
	contexts, order := map[int]*envoyContext{}, envoyContexts(settings)
	for _, id := range order {
		contexts[id] = &envoyContext{}
	}
	addresses, elsewhere := 0, false
	for _, s := range settings {
		if envoySwitch(s) {
			config.Switch = &EnvoyOption{Line: s.line, Name: EnvoySwitch, Values: s.values}
		}
		if keysEnd(s.keys, "address", "socket_address", "address") && slices.Contains(s.keys, "listeners") {
			addresses++
			elsewhere = elsewhere || s.unread || !loopback(s.values[0])
		}
		for _, id := range s.ids {
			if context := contexts[id]; context != nil {
				context.add(s)
			}
		}
	}
	config.LocalOnly = addresses > 0 && !elsewhere
	for _, id := range order {
		context := contexts[id]
		policy := slices.ContainsFunc(context.options, func(o EnvoyOption) bool { return o.Name == EnvoyCompliance })
		curves := false
		for _, option := range context.options {
			if option.Name == EnvoyCurves {
				curves = true
				if policy {
					continue // the policy takes the place of the list
				}
			}
			config.Options = append(config.Options, option)
		}
		config.DefaultCurves = config.DefaultCurves || !curves && !policy && !context.unsure
	}
	return config, len(order) > 0
}

// envoyContexts gives the numbers of the maps (keyedSetting.ids) that are a
// DownstreamTlsContext.
func envoyContexts(settings []keyedSetting) []int {
	ids := []int{}
	for _, s := range settings {
		if len(s.ids) > 0 && s.keys[len(s.keys)-1] == "@type" && len(s.values) == 1 && strings.HasSuffix(s.values[0], ".DownstreamTlsContext") {
			ids = append(ids, s.ids[len(s.ids)-1])
		}
	}
	return ids
}

// add keeps one of the settings that are in the context, if it is about TLS. A list
// with nothing in it is the same as none.
func (c *envoyContext) add(s keyedSetting) {
	last := s.keys[len(s.keys)-1]
	if s.unread {
		c.unsure = c.unsure || last == "<<" || keysEnd(s.keys, "common_tls_context") || keysEnd(s.keys, "tls_params") || keysEnd(s.keys, "tls_params", EnvoyCurves)
		return
	}
	for _, name := range envoyNames {
		if keysEnd(s.keys, "common_tls_context", "tls_params", name) && len(s.values) > 0 {
			c.options = append(c.options, EnvoyOption{Line: s.line, Name: name, Values: s.values})
		}
	}
}

// keysEnd says whether the last keys are these, in any capitals and with or without "_".
func keysEnd(keys []string, last ...string) bool {
	if len(keys) < len(last) {
		return false
	}
	return slices.EqualFunc(keys[len(keys)-len(last):], last, func(a, b string) bool { return bareKey(a) == bareKey(b) })
}

// bareKey makes "tls_params" and "tlsParams" the same.
func bareKey(key string) string { return strings.ToLower(strings.ReplaceAll(key, "_", "")) }

// envoySwitch says whether a setting is EnvoySwitch. Its name can be written whole, or
// as maps in each other.
func envoySwitch(s keyedSetting) bool {
	return len(s.values) == 1 && strings.HasSuffix("."+strings.Join(s.keys, "."), "."+EnvoySwitch)
}

// loopback says whether an address is one of this machine alone.
func loopback(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && ip.IsLoopback()
}
