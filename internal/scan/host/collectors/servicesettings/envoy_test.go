package servicesettings

import (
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
