package servicesettings

// Envoy: the TLS parameters of its listeners.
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

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// envoyVersions are Envoy's names for the versions.
var envoyVersions = map[string]string{"TLSv1_0": "TLSv1.0", "TLSv1_1": "TLSv1.1", "TLSv1_2": "TLSv1.2", "TLSv1_3": "TLSv1.3"}

var envoy = service{
	names: []string{servicereport.Envoy},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		const name = "add `X25519MLKEM768` to it if Envoy is 1.33 or later (an older one does not start with that name)"
		switch s.Name {
		case servicereport.EnvoyCurves:
			if s.Default {
				return noMLKEM, "upgrade to Envoy 1.40 or later, or set `ecdh_curves: [X25519MLKEM768, X25519, P-256]` in `tls_params` if Envoy is 1.33 or later (an older one does not start with that name)"
			}
			if !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, name + ", or upgrade to 1.40 or later and remove the setting"
			}
		case servicereport.EnvoyMaxVersion:
			if slices.Contains([]string{"TLSv1.0", "TLSv1.1", "TLSv1.2"}, envoyVersions[s.Value]) {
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
		if s.Name == servicereport.EnvoyMinVersion {
			return []string{envoyVersions[s.Value]}
		}
		return nil
	},
}

// lastWord is the last of a list's values.
func lastWord(value string) string { return value[strings.LastIndex(value, " ")+1:] }
