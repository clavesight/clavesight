package servicesettings

// Envoy: the TLS parameters of its listeners and clusters.
//
// Tried 2026-12-24 with the official images on Docker 29:
//
//   - 1.40.2 accepts X25519MLKEM768 with no curves set, or an empty list. The runtime
//     setting envoy.reloadable_features.pqc_default_ecdh_curves takes that away.
//   - 1.31, 1.32, 1.33 and 1.39 do not (the release notes give 1.40.0 as the first).
//   - 1.33 and later know the name; 1.31 and 1.32 do not start with it. None knows
//     SecP256r1MLKEM768, or a name in other capitals.
//   - compliance_policies FIPS_202205 leaves P-256 alone, whatever the curves say.
//     CNSA2_202603 leaves no classical group.
//
// HTTP/3, tried 2026-12-25 with every release from 1.31 to 1.40 and with a build of 1.41
// in development:
//
//   - Up to 1.38 it accepts X25519, P-256 and P-384, and in 1.39 and 1.40 X25519MLKEM768
//     too. The TLS parameters and the runtime setting change nothing.
//   - 1.41 follows ecdh_curves, compliance_policies and the runtime setting, unless
//     envoy.reloadable_features.quic_apply_tls_params is false.
//   - A highest version of TLS 1.2 changes nothing in any, as HTTP/3 has TLS 1.3 alone.
//
// The servers behind it (an UpstreamTlsContext), tried 2026-12-25 with 1.31, 1.33, 1.36, 1.39
// and 1.40: TLS 1.2 is the highest version unless one is set, so there is no ML-KEM in any
// release without tls_maximum_protocol_version TLSv1_3. The curves, the policies and
// the runtime setting then do what they do for a listener. The build of 1.41 has TLS 1.3 on
// unless envoy.reloadable_features.default_client_tls_max_version_is_1_3 is false.
//
// HTTP/3 to those servers (a QuicUpstreamTransport), tried 2026-12-25 with 1.31, 1.33, 1.38,
// 1.39, 1.40 and the build of 1.41: ML-KEM from 1.39 on, and no setting changes it, not even in
// 1.41. With auto_config Envoy can use ordinary TLS too, which follows the
// upstream_tls_context in it as it would an UpstreamTlsContext.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// envoyVersions are Envoy's names for the versions.
var envoyVersions = map[string]string{"TLSv1_0": "TLSv1.0", "TLSv1_1": "TLSv1.1", "TLSv1_2": "TLSv1.2", "TLSv1_3": "TLSv1.3"}

var envoy = service{
	names:           []string{servicereport.Envoy},
	ciphers:         listIn("cipher_suites", servicereport.EnvoyUpstream+"cipher_suites"),
	groups:          groupsIn(servicereport.EnvoyCurves, servicereport.EnvoyUpstream+servicereport.EnvoyCurves),
	suitesNeedGroup: true,
	builtIn: map[string]string{servicereport.EnvoyHTTP3Groups: "HTTP/3",
		servicereport.EnvoyUpstreamHTTP3Groups: "HTTP/3 to the servers behind it"},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		const name = "add `X25519MLKEM768` to it if Envoy is 1.33 or later (an older one does not start with that name)"
		switch strings.TrimPrefix(s.Name, servicereport.EnvoyUpstream) {
		case servicereport.EnvoyCurves:
			if s.Default {
				return noMLKEM, "upgrade to Envoy 1.40 or later, or set `ecdh_curves: [X25519MLKEM768, X25519, P-256]` in `tls_params` if Envoy is 1.33 or later (an older one does not start with that name)"
			}
			if !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, name + ", or upgrade to 1.40 or later and remove the setting"
			}
		case servicereport.EnvoyHTTP3Groups, servicereport.EnvoyUpstreamHTTP3Groups:
			return noMLKEM + ", and no setting changes it", "upgrade to Envoy 1.39 or later"
		case servicereport.EnvoyMaxVersion:
			if slices.Contains([]string{"TLSv1.0", "TLSv1.1", "TLSv1.2"}, envoyVersions[s.Value]) {
				if strings.HasPrefix(s.Name, servicereport.EnvoyUpstream) {
					return noTLS13, "set `tls_maximum_protocol_version: TLSv1_3` in the `tls_params` of the cluster's `UpstreamTlsContext`"
				}
				return noTLS13, "remove the setting"
			}
		case servicereport.EnvoyCompliance:
			if strings.HasPrefix(lastWord(s.Value), "FIPS_") { // the last one counts
				return "allows P-256 and P-384 only, whatever `ecdh_curves` says", "remove the policy, if your rules allow it"
			}
		case servicereport.EnvoySwitch:
			if strings.EqualFold(s.Value, "false") {
				return "takes ML-KEM out of Envoy's own list of groups", "remove the setting"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if strings.TrimPrefix(s.Name, servicereport.EnvoyUpstream) == servicereport.EnvoyMinVersion {
			return []string{envoyVersions[s.Value]}
		}
		return nil
	},
}

// lastWord is the last of a list's values.
func lastWord(value string) string { return value[strings.LastIndex(value, " ")+1:] }
