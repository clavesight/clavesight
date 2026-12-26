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
// An UpstreamTlsContext, which a cluster has, is the same for the connections to the
// servers behind Envoy. Envoy takes its names as tlsParams too.
//
// HTTP/3 to those servers has a QuicUpstreamTransport with an upstream_tls_context. If the
// cluster has an auto_config, Envoy chooses between HTTP/3 and ordinary TLS, and that context
// is for both.
//
// Not read: what comes from a control plane, or from other files that this one names.

import (
	"net"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// Envoy is what the settings are listed as.
var Envoy = Layout{
	Name: servicereport.Envoy, Programs: []string{"envoy"},
	// The bootstrap files.
	Files: []File{
		{Glob: "/etc/envoy/envoy.yaml"}, {Glob: "/etc/envoy/envoy.yml"}, {Glob: "/etc/envoy/envoy.json"},
		{Glob: "/usr/local/etc/envoy/envoy.yaml"}, {Glob: "/usr/local/etc/envoy/envoy.yml"},
	},
}

const envoyCiphers = "cipher_suites"

// envoyNames are the settings kept.
var envoyNames = []string{servicereport.EnvoyCurves, servicereport.EnvoyMinVersion, servicereport.EnvoyMaxVersion, envoyCiphers, servicereport.EnvoyCompliance}

// EnvoyOption is one setting.
type EnvoyOption struct {
	Path   string // the file it is in, "" for the configuration's own
	Line   int
	Name   string
	Values []string
}

// EnvoyTLS is what the TLS contexts of one kind say, those of all listeners or clusters
// together.
type EnvoyTLS struct {
	Used    bool // there is such a context
	Options []EnvoyOption
	// DefaultCurves says that a context names no curves, so that Envoy's own list is
	// used there.
	DefaultCurves bool
	// DefaultMaximum says that a context does not set the highest version.
	DefaultMaximum bool
}

// EnvoyConfig is what one of Envoy's files says about TLS.
type EnvoyConfig struct {
	Path  string
	TCP   EnvoyTLS // ordinary TLS
	HTTP3 EnvoyTLS
	// Upstream is for the servers behind Envoy.
	Upstream EnvoyTLS
	// UpstreamHTTP3 is for HTTP/3 to them.
	UpstreamHTTP3 EnvoyTLS
	// Switch is EnvoySwitch, nil if it is not set.
	Switch *EnvoyOption
	// HTTP3Ignores says that the runtime setting is off by which Envoy 1.41 and later
	// follow the TLS parameters of HTTP/3.
	HTTP3Ignores bool
	// UpstreamOldMaximum says that the runtime setting is off by which Envoy 1.41 and later
	// offer the servers behind it TLS 1.3 when no highest version is set.
	UpstreamOldMaximum bool
	// LocalOnly says that every listener takes connections from this machine only.
	LocalOnly bool
	// UpstreamLocal says that every server behind Envoy is on this machine.
	UpstreamLocal bool
}

// EnvoyConfigs reads Envoy's files that have a TLS context for a listener or a cluster.
// layout is Envoy, or one from Named.Layouts.
func EnvoyConfigs(root string, layout Layout) []EnvoyConfig {
	found := []EnvoyConfig{}
	mains := map[string]EnvoyConfig{}
	for _, file := range envoyTexts(root, layout) {
		config, hasTLS := envoyConfig(file.text)
		config.Path = file.path
		if file.path == file.main {
			mains[file.path] = config
		} else {
			// The runtime settings are the bootstrap file's.
			main := mains[file.main]
			config.HTTP3Ignores, config.UpstreamOldMaximum, config.Switch = main.HTTP3Ignores, main.UpstreamOldMaximum, nil
			if main.Switch != nil {
				config.Switch = &EnvoyOption{Path: file.main, Line: main.Switch.Line, Name: main.Switch.Name, Values: main.Switch.Values}
			}
		}
		if hasTLS {
			found = append(found, config)
		}
	}
	if layout.envoy != nil {
		found = append(found, *layout.envoy)
	}
	return found
}

// envoyHTTP3Switch is the runtime setting that HTTP3Ignores is about.
const envoyHTTP3Switch = "envoy.reloadable_features." + EnvoyHTTP3Follows

// EnvoyHTTP3Follows is the end of its name, which is in every Envoy that has it.
const EnvoyHTTP3Follows = "quic_apply_tls_params"

// EnvoyUpstreamTLS13 is the end of the name of the runtime setting that UpstreamOldMaximum is
// about, likewise.
const EnvoyUpstreamTLS13 = "default_client_tls_max_version_is_1_3"

// envoyContext is one of envoyKinds.
type envoyContext struct {
	kinds    []func(*EnvoyConfig) *EnvoyTLS // the parts of the result it goes in
	upstream bool                           // for the servers behind Envoy
	options  []EnvoyOption
	unsure   bool // part of it is written in a way that is not read
}

// envoyConfig reads one file. hasTLS is false if nothing in it uses TLS.
func envoyConfig(text string) (config EnvoyConfig, hasTLS bool) {
	settings := yamlSettings(text)
	contexts, order := envoyContexts(settings)
	addresses, elsewhere := 0, false
	servers, away := 0, false // the same for the servers behind it
	for _, s := range settings {
		if envoySwitch(s, envoyHTTP3Switch) {
			config.HTTP3Ignores = strings.EqualFold(s.values[0], "false")
		}
		if envoySwitch(s, "envoy.reloadable_features."+EnvoyUpstreamTLS13) {
			config.UpstreamOldMaximum = strings.EqualFold(s.values[0], "false")
		}
		if envoySwitch(s, servicereport.EnvoySwitch) {
			config.Switch = &EnvoyOption{Line: s.line, Name: servicereport.EnvoySwitch, Values: s.values}
		}
		if keysEnd(s.keys, "address", "socket_address", "address") && envoyResource(s.keys, "listeners") {
			addresses++
			elsewhere = elsewhere || s.unread || !loopback(s.values[0])
		}
		if envoyResource(s.keys, "clusters") {
			switch {
			case keysEnd(s.keys, "address", "socket_address", "address"):
				servers++
				away = away || s.unread || !loopback(s.values[0])
			case (keysEnd(s.keys, "clusters", "type") || keysEnd(s.keys, "resources", "type")) && len(s.values) == 1 && slices.Contains([]string{"EDS", "ORIGINAL_DST"}, s.values[0]):
				away = true // they are found when Envoy runs
			}
		}
		for _, id := range s.ids {
			if context := contexts[id]; context != nil {
				context.add(s)
			}
		}
	}
	config.LocalOnly = addresses > 0 && !elsewhere
	config.UpstreamLocal = servers > 0 && !away
	for _, id := range order {
		context := contexts[id]
		policy := slices.ContainsFunc(context.options, func(o EnvoyOption) bool { return o.Name == servicereport.EnvoyCompliance })
		curves, maximum, options := false, false, []EnvoyOption{}
		for _, option := range context.options {
			if option.Name == servicereport.EnvoyCurves {
				curves = true
				if policy {
					continue // the policy takes the place of the list
				}
			}
			if option.Name == servicereport.EnvoyMaxVersion {
				if option.Values[0] == "TLS_AUTO" {
					continue // the same as none
				}
				maximum = true
			}
			options = append(options, option)
		}
		for _, part := range context.kinds {
			kind := part(&config)
			kind.Used = true
			kind.Options = append(kind.Options, options...)
			kind.DefaultCurves = kind.DefaultCurves || !curves && !policy && !context.unsure
			kind.DefaultMaximum = kind.DefaultMaximum || !maximum && !context.unsure
		}
	}
	return config, len(order) > 0
}

// The ends of the "@type" of a context for the servers behind Envoy: ordinary TLS, and HTTP/3.
const (
	envoyUpstream     = ".UpstreamTlsContext"
	envoyUpstreamQUIC = ".QuicUpstreamTransport"
)

func upstreamTLS(c *EnvoyConfig) *EnvoyTLS { return &c.Upstream }

// envoyKinds are the kinds of TLS context, by the end of their "@type".
var envoyKinds = map[string]func(*EnvoyConfig) *EnvoyTLS{
	".DownstreamTlsContext":    func(c *EnvoyConfig) *EnvoyTLS { return &c.TCP },
	".QuicDownstreamTransport": func(c *EnvoyConfig) *EnvoyTLS { return &c.HTTP3 },
	envoyUpstream:              upstreamTLS,
	envoyUpstreamQUIC:          func(c *EnvoyConfig) *EnvoyTLS { return &c.UpstreamHTTP3 },
}

// envoyContexts finds the maps that are one of envoyKinds, by their numbers
// (keyedSetting.ids), and gives those in the order of the file.
func envoyContexts(settings []keyedSetting) (contexts map[int]*envoyContext, order []int) {
	contexts = map[int]*envoyContext{}
	choosing := envoyChoosing(settings)
	for _, s := range settings {
		if len(s.ids) == 0 || s.keys[len(s.keys)-1] != "@type" || len(s.values) != 1 {
			continue
		}
		dot := strings.LastIndex(s.values[0], ".")
		if dot < 0 {
			continue
		}
		of := s.values[0][dot:]
		if kind := envoyKinds[of]; kind != nil {
			id := s.ids[len(s.ids)-1]
			kinds := []func(*EnvoyConfig) *EnvoyTLS{kind}
			if of == envoyUpstreamQUIC && slices.ContainsFunc(s.ids, func(id int) bool { return choosing[id] }) {
				kinds = append(kinds, upstreamTLS)
			}
			contexts[id] = &envoyContext{kinds: kinds, upstream: of == envoyUpstream || of == envoyUpstreamQUIC}
			order = append(order, id)
		}
	}
	return contexts, order
}

// envoyChoosing gives the clusters, by the numbers of their maps, that have an auto_config:
// Envoy chooses there which version of HTTP it uses.
func envoyChoosing(settings []keyedSetting) map[int]bool {
	clusters, choosing := map[int]bool{}, map[int]bool{}
	for _, s := range settings {
		if len(s.ids) > 0 && len(s.keys) > 1 && (s.keys[len(s.keys)-2] == "clusters" || s.keys[len(s.keys)-2] == "resources") {
			clusters[s.ids[len(s.ids)-1]] = true // "name" and the like
		}
	}
	for _, s := range settings {
		if slices.ContainsFunc(s.keys, func(key string) bool { return bareKey(key) == "autoconfig" }) {
			for _, id := range s.ids {
				choosing[id] = choosing[id] || clusters[id]
			}
		}
	}
	return choosing
}

// add keeps one of the settings that are in the context, if it is about TLS. A list
// with nothing in it is the same as none.
func (c *envoyContext) add(s keyedSetting) {
	last := s.keys[len(s.keys)-1]
	if s.unread {
		c.unsure = c.unsure || last == "<<" || keysEnd(s.keys, "downstream_tls_context") || keysEnd(s.keys, "upstream_tls_context") || keysEnd(s.keys, "common_tls_context") || keysEnd(s.keys, "tls_params") || keysEnd(s.keys, "tls_params", servicereport.EnvoyCurves)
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
