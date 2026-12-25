package serviceconf

// Envoy's TLS settings, which a listener has in a DownstreamTlsContext:
//
//	typed_config:
//	  "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
//	  common_tls_context:
//	    tls_params:
//	      ecdh_curves: [X25519MLKEM768, X25519]
//
// For HTTP/3 the same common_tls_context is in the downstream_tls_context of a
// QuicDownstreamTransport. It is kept apart, as most releases of Envoy do not follow it.
// An UpstreamTlsContext is for the servers behind Envoy and is left out. Envoy takes its
// names as tlsParams too.
//
// Not read: what comes from a control plane, or from other files that this one names.

import (
	"net"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// Envoy is what the settings are listed as.
var Envoy = Layout{Name: servicereport.Envoy, Programs: []string{"envoy"}}

const envoyCiphers = "cipher_suites"

// envoyNames are the settings kept.
var envoyNames = []string{servicereport.EnvoyCurves, servicereport.EnvoyMinVersion, servicereport.EnvoyMaxVersion, envoyCiphers, servicereport.EnvoyCompliance}

// EnvoyOption is one setting.
type EnvoyOption struct {
	Line   int
	Name   string
	Values []string
}

// EnvoyTLS is what the TLS contexts of one kind say, those of all listeners together.
type EnvoyTLS struct {
	Used    bool // there is such a context
	Options []EnvoyOption
	// DefaultCurves says that a context names no curves, so that Envoy's own list is
	// used there.
	DefaultCurves bool
}

// EnvoyConfig is what one of Envoy's files says about TLS.
type EnvoyConfig struct {
	Path  string
	TCP   EnvoyTLS // ordinary TLS
	HTTP3 EnvoyTLS
	// Switch is EnvoySwitch, nil if it is not set.
	Switch *EnvoyOption
	// HTTP3Ignores says that the runtime setting is off by which Envoy 1.41 and later
	// follow the TLS parameters of HTTP/3.
	HTTP3Ignores bool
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

// envoyHTTP3Switch is the runtime setting that HTTP3Ignores is about.
const envoyHTTP3Switch = "envoy.reloadable_features." + EnvoyHTTP3Follows

// EnvoyHTTP3Follows is the end of its name, which is in every Envoy that has it.
const EnvoyHTTP3Follows = "quic_apply_tls_params"

// envoyContext is one DownstreamTlsContext or QuicDownstreamTransport.
type envoyContext struct {
	http3   bool
	options []EnvoyOption
	unsure  bool // part of it is written in a way that is not read
}

// envoyConfig reads one file. hasTLS is false if no listener in it uses TLS.
func envoyConfig(text string) (config EnvoyConfig, hasTLS bool) {
	settings := yamlSettings(text)
	contexts, order := envoyContexts(settings)
	addresses, elsewhere := 0, false
	for _, s := range settings {
		if envoySwitch(s, envoyHTTP3Switch) {
			config.HTTP3Ignores = strings.EqualFold(s.values[0], "false")
		}
		if envoySwitch(s, servicereport.EnvoySwitch) {
			config.Switch = &EnvoyOption{Line: s.line, Name: servicereport.EnvoySwitch, Values: s.values}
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
		context, kind := contexts[id], &config.TCP
		if context.http3 {
			kind = &config.HTTP3
		}
		kind.Used = true
		policy := slices.ContainsFunc(context.options, func(o EnvoyOption) bool { return o.Name == servicereport.EnvoyCompliance })
		curves := false
		for _, option := range context.options {
			if option.Name == servicereport.EnvoyCurves {
				curves = true
				if policy {
					continue // the policy takes the place of the list
				}
			}
			kind.Options = append(kind.Options, option)
		}
		kind.DefaultCurves = kind.DefaultCurves || !curves && !policy && !context.unsure
	}
	return config, len(order) > 0
}

// envoyContexts finds the maps that are a DownstreamTlsContext or a
// QuicDownstreamTransport, by their numbers (keyedSetting.ids), and gives those in the
// order of the file.
func envoyContexts(settings []keyedSetting) (contexts map[int]*envoyContext, order []int) {
	contexts = map[int]*envoyContext{}
	for _, s := range settings {
		if len(s.ids) == 0 || s.keys[len(s.keys)-1] != "@type" || len(s.values) != 1 {
			continue
		}
		http3 := strings.HasSuffix(s.values[0], ".QuicDownstreamTransport")
		if http3 || strings.HasSuffix(s.values[0], ".DownstreamTlsContext") {
			id := s.ids[len(s.ids)-1]
			contexts[id] = &envoyContext{http3: http3}
			order = append(order, id)
		}
	}
	return contexts, order
}

// add keeps one of the settings that are in the context, if it is about TLS. A list
// with nothing in it is the same as none.
func (c *envoyContext) add(s keyedSetting) {
	last := s.keys[len(s.keys)-1]
	if s.unread {
		c.unsure = c.unsure || last == "<<" || keysEnd(s.keys, "downstream_tls_context") || keysEnd(s.keys, "common_tls_context") || keysEnd(s.keys, "tls_params") || keysEnd(s.keys, "tls_params", servicereport.EnvoyCurves)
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

// envoySwitch says whether a setting is the runtime setting of this name. It can be
// written whole, or as maps in each other.
func envoySwitch(s keyedSetting, name string) bool {
	return len(s.values) == 1 && strings.HasSuffix("."+strings.Join(s.keys, "."), "."+name)
}

// loopback says whether an address is one of this machine alone.
func loopback(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && ip.IsLoopback()
}
