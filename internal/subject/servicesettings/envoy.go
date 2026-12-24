package servicesettings

// Envoy: the TLS parameters of its listeners (see serviceconf/envoyoptions.go).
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
// Envoy has its version nowhere that can be told from other text. Whether ML-KEM is
// in its own list is told by the name of that runtime setting, which came with it.

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// envoyOldCurves are the curves used before 1.40 when none are set.
const envoyOldCurves = "X25519 P-256"

// envoyVersions are Envoy's names for the versions.
var envoyVersions = map[string]string{"TLSv1_0": "TLSv1.0", "TLSv1_1": "TLSv1.1", "TLSv1_2": "TLSv1.2", "TLSv1_3": "TLSv1.3"}

var envoy = service{
	names: []string{servicereport.Envoy},
	read:  readEnvoy,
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

// readEnvoy gives the TLS settings of Envoy's listeners, and what its own list of
// curves does where they set none.
func readEnvoy(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Envoy
	programs := programFiles(root, layout.Programs)
	if len(programs) == 0 {
		return found
	}
	for _, config := range serviceconf.EnvoyConfigs(root) {
		add := func(option serviceconf.EnvoyOption, isDefault bool) {
			found = append(found, servicereport.Setting{Service: layout.Name, Programs: layout.Programs, File: config.Path, Line: option.Line,
				Name: option.Name, Value: strings.Join(option.Values, " "), Default: isDefault, LocalOnly: config.LocalOnly})
		}
		for _, option := range config.Options {
			add(option, false)
		}
		if !config.DefaultCurves {
			continue
		}
		hybrid, known := envoyDefaultHybrid(root, programs)
		switch {
		case known && !hybrid:
			add(serviceconf.EnvoyOption{Name: servicereport.EnvoyCurves, Values: []string{envoyOldCurves}}, true)
		case config.Switch != nil:
			add(*config.Switch, false)
		}
	}
	return found
}

// envoyDefaultHybrid says whether Envoy's own list of curves has ML-KEM in it. It is
// not known if the program cannot be read, is not Envoy itself (a script that starts
// it), or if there are two that differ.
func envoyDefaultHybrid(root string, programs []string) (hybrid, known bool) {
	for _, program := range programs {
		// The first name is in every Envoy.
		has, err := programHas(root, program, servicereport.EnvoyCurves, "pqc_default_ecdh_curves")
		if err != nil || !has[0] || known && has[1] != hybrid {
			return false, false
		}
		hybrid, known = has[1], true
	}
	return hybrid, known
}

// maxEnvoy is the most of Envoy that is read (1.40 is 107 MB).
const maxEnvoy = 512 << 20

var errTooLarge = errors.New("the program is too large to read")

// programHas says which of these words are in a program. It reads a piece at a time,
// as the program may be too large to hold in memory.
func programHas(root, program string, words ...string) ([]bool, error) {
	file, err := regularfile.Open(rootfs.Locate(root, program))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	has, longest := make([]bool, len(words)), 0
	for _, word := range words {
		longest = max(longest, len(word))
	}
	const piece = 1 << 20
	buffer, kept := make([]byte, longest+piece), 0
	for read := 0; read <= maxEnvoy; {
		n, err := io.ReadFull(file, buffer[kept:kept+piece])
		read += n
		text := buffer[:kept+n]
		for i, word := range words {
			has[i] = has[i] || bytes.Contains(text, []byte(word))
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || !slices.Contains(has, false) {
			return has, nil
		}
		if err != nil {
			return nil, err
		}
		// A word may lie across two pieces.
		kept = copy(buffer, text[len(text)-longest:])
	}
	return nil, errTooLarge
}
