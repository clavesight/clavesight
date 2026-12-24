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

// Tried with Envoy 1.40.2 and 1.31 to 1.39: see servicesettings/envoy.go.
func TestEnvoyConfig(t *testing.T) {
	const upstream = "  clusters:\n  - transport_socket:\n      typed_config:\n        \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext\n" +
		"        common_tls_context: { tls_params: { ecdh_curves: [P-256] } }\n"
	const all = "0.0.0.0"
	for name, test := range map[string]struct{ text, want string }{
		"nothing set":        {envoyText(all, upstream, "tls_params: {}"), "default"},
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
		"no TLS":             {upstream, "no TLS"},
		"nothing":            {"", "no TLS"},
		"JSON": {`{"static_resources": {"listeners": [{"filter_chains": [{"transport_socket": {"typed_config": {
			"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
			"common_tls_context": {"tls_params": {"ecdh_curves": ["P-256"]}}}}}]}]}}`, "3 ecdh_curves=P-256"},
	} {
		config, hasTLS := envoyConfig(test.text)
		got := []string{}
		for _, o := range config.Options {
			got = append(got, fmt.Sprintf("%d %s=%s", o.Line, o.Name, strings.Join(o.Values, "|")))
		}
		if config.DefaultCurves {
			got = append(got, "default")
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
