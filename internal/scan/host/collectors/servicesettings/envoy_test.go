package servicesettings

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// What each Envoy was seen to accept is in envoy.go.
func TestEnvoy(t *testing.T) {
	t.Parallel()
	const (
		old, current = "x ecdh_curves x", "ecdh_curves envoy_reloadable_features_pqc_default_ecdh_curves"
		head         = "static_resources: { listeners: [ { transport_socket: { typed_config: {\n\"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext,\ncommon_tls_context: {\n"
		tail         = "\n} } } } ] }\n"
		off          = "layered_runtime: { layers: [ { static_layer: { envoy.reloadable_features.pqc_default_ecdh_curves: false } } ] }\n"
	)
	for name, test := range map[string]struct {
		program, params, more string
		want                  []string // what is held against the machine
	}{
		"old, nothing set":    {old, "", "", []string{"ecdh_curves X25519 P-256 (default)"}},
		"old, with ML-KEM":    {old, "tls_params: { ecdh_curves: [X25519MLKEM768, X25519] }", "", nil},
		"old, with a switch":  {old, "", off, []string{"ecdh_curves X25519 P-256 (default)"}},
		"new, nothing set":    {current, "", "", nil},
		"new, a classical":    {current, "tls_params: { ecdh_curves: [X25519] }", off, []string{"ecdh_curves X25519"}},
		"new, switched off":   {current, "", off, []string{"envoy.reloadable_features.pqc_default_ecdh_curves false"}},
		"new, TLS 1.2":        {current, "tls_params: { tls_maximum_protocol_version: TLSv1_2 }", "", []string{"tls_maximum_protocol_version TLSv1_2"}},
		"new, TLS 1.3":        {current, "tls_params: { tls_maximum_protocol_version: TLSv1_3, tls_minimum_protocol_version: TLSv1_0 }", "", nil},
		"FIPS":                {current, "tls_params: { ecdh_curves: [X25519MLKEM768], compliance_policies: [FIPS_202205] }", "", []string{"compliance_policies FIPS_202205"}},
		"CNSA 2.0":            {current, "tls_params: { ecdh_curves: [X25519], compliance_policies: [CNSA2_202603] }", "", nil},
		"a script":            {"#!/bin/sh", "", "", nil},
		"a script, and a set": {"#!/bin/sh", "tls_params: { ecdh_curves: [P-256] }", "", []string{"ecdh_curves P-256"}},
	} {
		root := t.TempDir()
		write(t, root, "/usr/local/bin/envoy", test.program)
		write(t, root, "/etc/envoy/envoy.yaml", head+test.params+tail+test.more)
		got := []string{}
		for _, r := range servicesettings.Restrictions(&hostreport.Report{ServiceSettings: read(root)}) {
			text := r.Setting.Name + " " + r.Setting.Value
			if r.Setting.Default {
				text += " (default)"
			}
			got = append(got, text)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
	root := t.TempDir()
	write(t, root, "/etc/envoy/envoy.yaml", head+tail)
	if got := read(root); len(got) != 0 {
		t.Errorf("not installed: %+v", got)
	}
}

// What HTTP/3 does with its settings depends on the release alone (measured: see envoy.go
// in subject/servicesettings).
func TestEnvoyHTTP3(t *testing.T) {
	t.Parallel()
	const (
		before139 = "x ecdh_curves X25519Kyber768KeyShareE"
		v140      = "ecdh_curves pqc_default_ecdh_curves"
		v141      = v140 + " quic_apply_tls_params"
		off       = "a: { envoy.reloadable_features.pqc_default_ecdh_curves: false }\n"
		ignore    = "b: { envoy.reloadable_features.quic_apply_tls_params: false }\n"
		classical = "tls_params: { ecdh_curves: [X25519] }"
		own       = "Envoy's own HTTP/3 groups X25519 P-256 P-384 default restricts"
		switched  = "envoy.reloadable_features.pqc_default_ecdh_curves false restricts"
	)
	socket := func(kind, context string) string {
		return "{ typed_config: { \"@type\": type.googleapis.com/envoy.extensions.transport_sockets." + kind + ", " + context + " } }\n"
	}
	http3 := func(params string) string {
		return "quic: " + socket("quic.v3.QuicDownstreamTransport", "downstream_tls_context: { common_tls_context: { "+params+" } }")
	}
	tcp := "tcp: " + socket("tls.v3.DownstreamTlsContext", "common_tls_context: {}")
	for name, test := range map[string]struct {
		program, text string
		want          []string
	}{
		"old, nothing set":     {before139, http3(""), []string{own}},
		"old, with ML-KEM set": {before139, http3("tls_params: { ecdh_curves: [X25519MLKEM768] }"), []string{own}},
		"old, both kinds":      {before139, http3("") + tcp, []string{"ecdh_curves X25519 P-256 default restricts", own}},
		"1.40, nothing set":    {v140, http3("") + off, nil},
		"1.40, a classical":    {v140, http3(classical), nil},
		"1.41, nothing set":    {v141, http3(""), nil},
		"1.41, a classical":    {v141, http3(classical), []string{"ecdh_curves X25519 restricts"}},
		"1.41, with ML-KEM":    {v141, http3("tls_params: { ecdh_curves: [X25519MLKEM768] }"), []string{"ecdh_curves X25519MLKEM768"}},
		"1.41, FIPS":           {v141, http3("tls_params: { compliance_policies: [FIPS_202205] }"), []string{"compliance_policies FIPS_202205 restricts"}},
		"1.41, TLS 1.2":        {v141, http3("tls_params: { tls_maximum_protocol_version: TLSv1_2 }"), nil},
		"1.41, switched off":   {v141, http3("") + off, []string{switched}},
		"1.41, told to ignore": {v141, http3(classical) + ignore, nil},
		"1.41, both kinds off": {v141, http3("") + tcp + off, []string{switched}},
		"a script":             {"#!/bin/sh", http3(classical), nil},
	} {
		expect(t, name, map[string]string{"/usr/local/bin/envoy": test.program, "/etc/envoy/envoy.yaml": test.text}, test.want...)
	}
	expect(t, "two that differ", map[string]string{"/usr/local/bin/envoy": before139, "/usr/bin/envoy": v141, "/etc/envoy/envoy.yaml": http3("")})
}

// What Envoy was seen to offer the servers behind it is in envoy.go in subject/servicesettings.
func TestEnvoyUpstream(t *testing.T) {
	t.Parallel()
	const (
		old, v140 = "x ecdh_curves x", "ecdh_curves pqc_default_ecdh_curves"
		off       = "a: { envoy.reloadable_features.pqc_default_ecdh_curves: false }\n"
		noMaximum = "UpstreamTlsContext tls_maximum_protocol_version TLSv1_2 default restricts"
		maximum   = "UpstreamTlsContext tls_maximum_protocol_version TLSv1_3"
		switched  = "envoy.reloadable_features.pqc_default_ecdh_curves false"
		before139 = old + " X25519Kyber768KeyShare"
		v141      = v140 + " quic_apply_tls_params default_client_tls_max_version_is_1_3"
		tls12     = "a: { envoy.reloadable_features.default_client_tls_max_version_is_1_3: false }\n"
		own       = "Envoy's own HTTP/3 groups for the servers behind it X25519 P-256 P-384 default restricts"
		oldCurves = "UpstreamTlsContext ecdh_curves X25519 P-256 default restricts"
	)
	const only, auto = "explicit_http_config", "auto_config"
	cluster := func(address, params string) string {
		return "static_resources: { clusters: [ { load_assignment: { endpoints: [ { lb_endpoints: [ { endpoint: { address: { socket_address: { address: " + address +
			" } } } } ] } ] }, transport_socket: { typed_config: {\n\"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext, " +
			"common_tls_context: { tls_params: { " + params + " } } } } } ] }\n"
	}
	http3 := func(address, choice, params string) string {
		text := cluster(address, params)
		text = strings.Replace(text, "tls.v3.UpstreamTlsContext, ", "quic.v3.QuicUpstreamTransport, upstream_tls_context: { ", 1)
		return strings.Replace(text, "} } } } } ] }\n", "} } } } }, name: a, x: { "+choice+": { y: { name: c } } } } ] }\n", 1)
	}
	const away, here, tls13 = "192.0.2.1", "127.0.0.1", "tls_maximum_protocol_version: TLSv1_3"
	for name, test := range map[string]struct {
		program, text string
		want          []string
	}{
		"nothing set":        {v140, cluster(away, ""), []string{noMaximum}},
		"on this machine":    {v140, cluster(here, ""), []string{strings.Replace(noMaximum, "default", "default local", 1)}},
		"chosen by Envoy":    {v140, cluster(away, "tls_maximum_protocol_version: TLS_AUTO"), []string{noMaximum}},
		"TLS 1.3":            {v140, cluster(away, tls13), []string{maximum}},
		"TLS 1.3, old":       {old, cluster(away, tls13), []string{maximum, "UpstreamTlsContext ecdh_curves X25519 P-256 default restricts"}},
		"TLS 1.3, classical": {v140, cluster(away, tls13+", ecdh_curves: [X25519]"), []string{maximum, "UpstreamTlsContext ecdh_curves X25519 restricts"}},
		"TLS 1.3, ML-KEM":    {v140, cluster(away, tls13+", ecdh_curves: [X25519MLKEM768]"), []string{maximum, "UpstreamTlsContext ecdh_curves X25519MLKEM768"}},
		"TLS 1.3, FIPS":      {v140, cluster(away, tls13+", compliance_policies: [FIPS_202205]"), []string{maximum, "UpstreamTlsContext compliance_policies FIPS_202205 restricts"}},
		"switched off":       {v140, cluster(away, tls13) + off, []string{maximum, switched + " restricts"}},
		"1.41":               {v141, cluster(away, ""), nil},
		"1.41, as before":    {v141, cluster(away, "") + tls12, []string{noMaximum}},
		"1.41, TLS 1.2":      {v141, cluster(away, "tls_maximum_protocol_version: TLSv1_2"), []string{"UpstreamTlsContext tls_maximum_protocol_version TLSv1_2 restricts"}},
		"1.40, as before":    {v140, cluster(away, "") + tls12, []string{noMaximum}},

		"HTTP/3, old":              {before139, http3(away, only, ""), []string{own}},
		"HTTP/3, old, ML-KEM":      {before139, http3(away, only, "ecdh_curves: [X25519MLKEM768]"), []string{own}},
		"HTTP/3, old, here":        {before139, http3(here, only, ""), []string{strings.Replace(own, "default", "default local", 1)}},
		"HTTP/3":                   {v140, http3(away, only, "ecdh_curves: [X25519]") + off, nil},
		"HTTP/3, 1.41":             {v141, http3(away, only, "ecdh_curves: [X25519]") + off, nil},
		"HTTP/3, a script":         {"#!/bin/sh", http3(away, only, ""), nil},
		"HTTP/3 or not":            {v140, http3(away, auto, ""), []string{noMaximum}},
		"HTTP/3 or not, old":       {before139, http3(away, auto, tls13), []string{maximum, own, oldCurves}},
		"HTTP/3 or not, 1.41":      {v141, http3(away, auto, ""), nil},
		"HTTP/3 or not, classical": {v141, http3(away, auto, "ecdh_curves: [X25519]"), []string{"UpstreamTlsContext ecdh_curves X25519 restricts"}},
		"switched off, here":       {v140, cluster(here, tls13) + off, []string{maximum + " local", switched + " local restricts"}},
	} {
		got := map[string]string{"/usr/local/bin/envoy": test.program, "/etc/envoy/envoy.yaml": test.text}
		expect(t, name, got, test.want...)
	}
}

// A word is found wherever it lies in a large program, across two pieces too.
func TestProgramHas(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, before := range []int{0, 1<<20 - 3, 1 << 20, 1<<20 + 3, 2<<20 - 1, 2<<20 + 7} {
		write(t, root, "/p", strings.Repeat("x", before)+"needle"+strings.Repeat("y", 100))
		if has, err := programHas(root, "/p", "needle", "longer than that"); err != nil || !has[0] || has[1] {
			t.Errorf("after %d bytes: %v, %v", before, has, err)
		}
	}
	if _, err := programHas(root, "/none", "x"); err == nil {
		t.Error("a program that is not there was read")
	}
}

// Envoy's settings in files that its main one names, as they were tried with 1.40.
func TestEnvoyNamedFiles(t *testing.T) {
	const main, more = "/etc/envoy/envoy.yaml", "/etc/envoy/d/more.yaml"
	const kind = "\"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3."
	listener := func(address, params string) string {
		return "resources:\n- name: l\n  address: { socket_address: { address: " + address + ", port_value: 8443 } }\n  filter_chains:\n  - transport_socket:\n      typed_config:\n        " +
			kind + "DownstreamTlsContext\n        common_tls_context: { " + params + " }\n"
	}
	const cluster = "resources:\n- name: c\n  load_assignment: { endpoints: [ { lb_endpoints: [ { endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: 1 } } } } ] } ] }\n" +
		"  transport_socket:\n    typed_config:\n      " + kind + "UpstreamTlsContext\n      common_tls_context: { tls_params: { ecdh_curves: [P-256], tls_maximum_protocol_version: TLSv1_3 } }\n"
	const curves = "tls_params: { ecdh_curves: [P-384] }"
	names := func(of, file string) string {
		return "dynamic_resources:\n  " + of + ":\n    path_config_source: { path: " + file + " }\n"
	}
	const off = "layered_runtime: { layers: [ { static_layer: { envoy.reloadable_features.pqc_default_ecdh_curves: false } } ] }\n"
	for name, test := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"a listener":        {map[string]string{main: names("lds_config", more), more: listener("0.0.0.0", curves)}, []string{more + ":8 ecdh_curves P-384 false"}},
		"for this machine":  {map[string]string{main: names("lds_config", more), more: listener("127.0.0.1", curves)}, []string{more + ":8 ecdh_curves P-384 true"}},
		"the older form":    {map[string]string{main: "dynamic_resources: { lds_config: { path: " + more + " } }\n", more: listener("0.0.0.0", curves)}, []string{more + ":8 ecdh_curves P-384 false"}},
		"a cluster":         {map[string]string{main: names("cds_config", more), more: cluster}, []string{more + ":7 UpstreamTlsContext ecdh_curves P-256 true", more + ":7 UpstreamTlsContext tls_maximum_protocol_version TLSv1_3 true"}},
		"the main's switch": {map[string]string{main: off + names("lds_config", more) + "  cds_config: { path: /etc/envoy/two.yaml }\n", more: listener("127.0.0.1", ""), "/etc/envoy/two.yaml": listener("0.0.0.0", "")}, []string{main + ":1 envoy.reloadable_features.pqc_default_ecdh_curves false false"}},
		"a relative name":   {map[string]string{main: names("lds_config", "d/more.yaml"), more: listener("0.0.0.0", curves)}, nil},
		"itself":            {map[string]string{main: names("lds_config", main)}, nil},
		"another path":      {map[string]string{main: "admin: { access_log: { path: " + more + " } }\n", more: listener("0.0.0.0", curves)}, nil},
	} {
		root := t.TempDir()
		write(t, root, "/usr/local/bin/envoy", "ecdh_curves envoy_reloadable_features_pqc_default_ecdh_curves")
		for file, text := range test.files {
			write(t, root, file, text)
		}
		got := []string{}
		for _, s := range read(root) {
			got = append(got, fmt.Sprintf("%s:%d %s %s %t", s.File, s.Line, s.Name, s.Value, s.LocalOnly))
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}
