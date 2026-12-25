package serviceconf

import (
	"fmt"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// envoyText is a file with one listener for each of the TLS parameters, as they stand
// below "common_tls_context:", and with more after it.
func envoyText(address, more string, params ...string) string {
	text := "static_resources:\n  listeners:\n"
	for _, p := range params {
		text += "  - address: { socket_address: { address: " + address + ", port_value: 443 } }\n    filter_chains:\n    - transport_socket:\n        typed_config:\n" +
			"          \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n          common_tls_context:\n"
		for _, line := range strings.Split(p, "\n") {
			text += "            " + line + "\n"
		}
		text += "            tls_certificates: []\n"
	}
	return text + more
}

// quic is a transport socket for HTTP/3 with this in its TLS context.
func quic(context string) string {
	return "quic:\n  typed_config:\n    \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicDownstreamTransport\n" +
		"    downstream_tls_context:\n      " + context + "\n"
}

// upstreamQUIC is a cluster with HTTP/3, or with a choice (auto), and with this in its TLS context.
func upstreamQUIC(auto bool, context string) string {
	choice := "explicit_http_config: { http3_protocol_options: {} }"
	if auto {
		choice = "auto_config: { http3_protocol_options: {}, alternate_protocols_cache_options: { name: c } }"
	}
	return "- name: q\n  typed_extension_protocol_options: { x: { " + choice + " } }\n  transport_socket:\n    typed_config:\n" +
		"      \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicUpstreamTransport\n" +
		"      upstream_tls_context: { " + context + " }\n"
}

// Tried with Envoy 1.40.2 and 1.31 to 1.39: see servicesettings/envoy.go.
func TestEnvoyConfig(t *testing.T) {
	const upstream = "  clusters:\n  - transport_socket:\n      typed_config:\n        \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext\n" +
		"        common_tls_context: { tls_params: { ecdh_curves: [P-256] } }\n"
	const all = "0.0.0.0"
	for name, test := range map[string]struct{ text, want string }{
		"nothing set":        {envoyText(all, upstream, "tls_params: {}"), "default, upstream 15 ecdh_curves=P-256, upstream any version"},
		"no parameters":      {envoyText(all, "", "alpn_protocols: h2"), "default"},
		"a list":             {envoyText(all, "", "tls_params:\n  ecdh_curves:\n  - X25519\n  - P-256"), "10 ecdh_curves=X25519|P-256"},
		"in braces":          {envoyText(all, "", "tls_params: { ecdh_curves: [X25519], tls_maximum_protocol_version: TLSv1_2 }"), "9 ecdh_curves=X25519, 9 tls_maximum_protocol_version=TLSv1_2"},
		"the other names":    {envoyText(all, "", "tlsParams:\n  ecdhCurves: [X25519]"), "10 ecdh_curves=X25519"},
		"an empty list":      {envoyText(all, "", "tls_params:\n  ecdh_curves: []"), "default"},
		"one of two":         {envoyText(all, "", "tls_params: { ecdh_curves: [X25519] }", "tls_params: {}"), "9 ecdh_curves=X25519, default"},
		"a policy":           {envoyText(all, "", "tls_params: { ecdh_curves: [X25519], compliance_policies: [FIPS_202205] }"), "9 compliance_policies=FIPS_202205"},
		"an alias":           {envoyText(all, "", "tls_params: *shared"), ""},
		"an alias merged in": {envoyText(all, "", "<<: *shared"), ""},
		"the switch":         {envoyText(all, "layered_runtime:\n  layers:\n  - static_layer:\n      "+servicereport.EnvoySwitch+": false\n", "tls_params: {}"), "default, switch 14=false"},
		"the switch in maps": {envoyText(all, "x: { envoy: { reloadable_features: { pqc_default_ecdh_curves: false } } }\n", "tls_params: {}"), "default, switch 11=false"},
		"this machine only":  {envoyText("127.0.0.1", "admin: { address: { socket_address: { address: 0.0.0.0 } } }\n", "tls_params: {}"), "default, local"},
		"servers behind it":  {upstream, "upstream 5 ecdh_curves=P-256, upstream any version"},
		"one is elsewhere":   {"clusters:\n- type: EDS\n- load_assignment: { address: { socket_address: { address: 127.0.0.1 } } }\n" + strings.TrimPrefix(upstream, "  clusters:\n"), "upstream 7 ecdh_curves=P-256, upstream any version"},
		"all are here":       {"clusters:\n- load_assignment: { address: { socket_address: { address: 127.0.0.1 } } }\n" + strings.TrimPrefix(upstream, "  clusters:\n"), "upstream 6 ecdh_curves=P-256, upstream any version, upstream local"},
		"HTTP/3 behind it": {"clusters:\n" + upstreamQUIC(false, "common_tls_context: { tls_params: { ecdh_curves: [X25519] } }"),
			"upstream HTTP/3 7 ecdh_curves=X25519"},
		"HTTP/3 or not": {"clusters:\n" + upstreamQUIC(true, "common_tls_context: { tls_params: { ecdh_curves: [X25519] } }"),
			"upstream 7 ecdh_curves=X25519, upstream HTTP/3 7 ecdh_curves=X25519, upstream any version"},
		"a choice in another cluster": {"clusters:\n" + upstreamQUIC(false, "common_tls_context: {}") + "- name: b\n  auto_config: { x: { name: c } }\n",
			"upstream HTTP/3 default"},
		"HTTP/3 behind it, an alias": {"clusters:\n" + upstreamQUIC(true, "<<: *shared"), ""},
		"TLS 1.2 for the servers": {"a: { envoy.reloadable_features.default_client_tls_max_version_is_1_3: false }\n" + "clusters:\n" + upstreamQUIC(false, "common_tls_context: {}"),
			"upstream HTTP/3 default, upstream TLS 1.2"},
		"no TLS":            {"listeners: []\n", "no TLS"},
		"HTTP/3":            {quic("common_tls_context: { tls_params: { ecdh_curves: [X25519] } }"), "HTTP/3 5 ecdh_curves=X25519"},
		"HTTP/3, no curves": {quic("common_tls_context: {}"), "HTTP/3 default"},
		"HTTP/3, an alias":  {quic("<<: *shared"), ""},
		"both kinds":        {envoyText(all, quic("common_tls_context: {}"), "tls_params: { ecdh_curves: [X25519] }"), "9 ecdh_curves=X25519, HTTP/3 default"},
		"HTTP/3 as before": {quic("common_tls_context: {}") + "r: { envoy.reloadable_features.quic_apply_tls_params: false }\n",
			"HTTP/3 default, HTTP/3 ignores them"},
		"HTTP/3 as it is": {quic("common_tls_context: {}") + "r: { envoy.reloadable_features.quic_apply_tls_params: true }\n", "HTTP/3 default"},
		"nothing":         {"", "no TLS"},
		"JSON": {`{"static_resources": {"listeners": [{"filter_chains": [{"transport_socket": {"typed_config": {
			"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
			"common_tls_context": {"tls_params": {"ecdh_curves": ["P-256"]}}}}}]}]}}`, "3 ecdh_curves=P-256"},
	} {
		config, hasTLS := envoyConfig(test.text)
		got := []string{}
		for _, kind := range []struct {
			name string
			EnvoyTLS
		}{{"", config.TCP}, {"HTTP/3 ", config.HTTP3}, {"upstream ", config.Upstream}, {"upstream HTTP/3 ", config.UpstreamHTTP3}} {
			for _, o := range kind.Options {
				got = append(got, fmt.Sprintf("%s%d %s=%s", kind.name, o.Line, o.Name, strings.Join(o.Values, "|")))
			}
			if kind.DefaultCurves {
				got = append(got, kind.name+"default")
			}
			if !kind.Used && (kind.DefaultCurves || len(kind.Options) > 0) {
				t.Errorf("%s: %snot marked as used", name, kind.name)
			}
		}
		if config.Upstream.DefaultMaximum {
			got = append(got, "upstream any version")
		}
		if config.UpstreamOldMaximum {
			got = append(got, "upstream TLS 1.2")
		}
		if config.UpstreamLocal {
			got = append(got, "upstream local")
		}
		if config.HTTP3Ignores {
			got = append(got, "HTTP/3 ignores them")
		}
		if config.Switch != nil {
			got = append(got, fmt.Sprintf("switch %d=%s", config.Switch.Line, config.Switch.Values[0]))
		}
		if config.LocalOnly {
			got = append(got, "local")
		}
		if !hasTLS {
			got = append(got, "no TLS")
		}
		if strings.Join(got, ", ") != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}
