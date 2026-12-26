package servicesettings

// Envoy: the TLS parameters of its listeners, and of its clusters, which are the servers
// behind it (see serviceconf/envoyoptions.go).
//
// Envoy has its version nowhere that can be told from other text. What its own lists have
// is told by names in the program that came or went with a change: see envoyRelease.

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// envoyOldCurves are the curves used before 1.40 when none are set, and
// envoyOldHTTP3 those that HTTP/3 always uses before 1.39.
const (
	envoyOldCurves = "X25519 P-256"
	envoyOldHTTP3  = "X25519 P-256 P-384"
)

// envoyUpstreamMaximum is the highest version Envoy offers the servers behind it when none
// is set (tried with 1.31 to 1.40; from 1.41 it is TLS 1.3).
const envoyUpstreamMaximum = "TLSv1_2"

// readEnvoy gives the TLS settings of Envoy's listeners and clusters, and what its own lists of
// curves do where the settings name none, or are not followed.
func readEnvoy(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Envoy
	programs := programFiles(root, layout.Programs)
	if len(programs) == 0 {
		return found
	}
	configs := serviceconf.EnvoyConfigs(root)
	release := envoyAge{}
	// The program is large, and is read only if something depends on its release.
	if slices.ContainsFunc(configs, func(c serviceconf.EnvoyConfig) bool {
		return c.TCP.DefaultCurves || c.HTTP3.Used || c.Upstream.DefaultCurves || c.Upstream.DefaultMaximum || c.UpstreamHTTP3.Used
	}) {
		release = envoyRelease(root, programs)
	}
	for _, config := range configs {
		add := func(option serviceconf.EnvoyOption, isDefault bool) {
			found = append(found, servicereport.Setting{Service: layout.Name, Programs: layout.Programs, File: cmp.Or(option.Path, config.Path), Line: option.Line,
				Name: option.Name, Value: strings.Join(option.Values, " "), Default: isDefault, LocalOnly: config.LocalOnly})
		}
		for _, option := range config.TCP.Options {
			add(option, false)
		}
		switched := false // Envoy's own list, by the runtime setting
		if config.TCP.DefaultCurves {
			if release.known && !release.hybrid {
				add(serviceconf.EnvoyOption{Name: servicereport.EnvoyCurves, Values: []string{envoyOldCurves}}, true)
			} else {
				switched = true
			}
		}
		if config.HTTP3.Used && release.known {
			switch {
			case release.oldHTTP3:
				add(serviceconf.EnvoyOption{Name: servicereport.EnvoyHTTP3Groups, Values: []string{envoyOldHTTP3}}, true)
			case release.followsHTTP3 && !config.HTTP3Ignores:
				for _, option := range config.HTTP3.Options {
					// HTTP/3 has TLS 1.3 alone, with ciphers of its own.
					if option.Name == servicereport.EnvoyCurves || option.Name == servicereport.EnvoyCompliance {
						add(option, false)
					}
				}
				switched = switched || config.HTTP3.DefaultCurves
			}
		}
		upstream := func(option serviceconf.EnvoyOption, isDefault bool) {
			option.Name = servicereport.EnvoyUpstream + option.Name
			add(option, isDefault)
			found[len(found)-1].LocalOnly = config.UpstreamLocal
		}
		for _, option := range config.Upstream.Options {
			upstream(option, false)
		}
		if config.UpstreamHTTP3.Used && release.oldHTTP3 {
			add(serviceconf.EnvoyOption{Name: servicereport.EnvoyUpstreamHTTP3Groups, Values: []string{envoyOldHTTP3}}, true)
			found[len(found)-1].LocalOnly = config.UpstreamLocal
		}
		if config.Upstream.DefaultMaximum && (!release.upstreamTLS13 || config.UpstreamOldMaximum) {
			upstream(serviceconf.EnvoyOption{Name: servicereport.EnvoyMaxVersion, Values: []string{envoyUpstreamMaximum}}, true)
		}
		upstreamSwitched := false
		if config.Upstream.DefaultCurves {
			if release.known && !release.hybrid {
				upstream(serviceconf.EnvoyOption{Name: servicereport.EnvoyCurves, Values: []string{envoyOldCurves}}, true)
			} else {
				upstreamSwitched = true
			}
		}
		if (switched || upstreamSwitched) && config.Switch != nil {
			local := (!switched || config.LocalOnly) && (!upstreamSwitched || config.UpstreamLocal)
			// Several files can be under one switch, which is listed once.
			at := slices.IndexFunc(found, func(s servicereport.Setting) bool {
				return s.Name == servicereport.EnvoySwitch && s.File == cmp.Or(config.Switch.Path, config.Path)
			})
			if at < 0 {
				add(*config.Switch, false)
				found[len(found)-1].LocalOnly = local
			} else {
				found[at].LocalOnly = found[at].LocalOnly && local
			}
		}
	}
	return found
}

// envoyAge is what the words in the program tell of its release.
type envoyAge struct {
	known        bool // the rest is known
	hybrid       bool // ML-KEM is in its own list of curves (1.40 and later)
	oldHTTP3     bool // HTTP/3 never uses ML-KEM (before 1.39)
	followsHTTP3 bool // HTTP/3 from clients follows the TLS parameters (1.41 and later)
	// upstreamTLS13 says that TLS 1.3 is on for the servers behind it (1.41 and later).
	upstreamTLS13 bool
}

// envoyRelease gives the age of the Envoy installed. It is not known if the program
// cannot be read, is not Envoy itself (a script that starts it), or if there are two
// that differ.
func envoyRelease(root string, programs []string) envoyAge {
	all := []envoyAge{}
	for _, program := range programs {
		// The first name is in every Envoy. The third is of a key exchange that was
		// taken out of its TLS library in 1.39, with which ML-KEM came to HTTP/3.
		// HTTP/3 was tried with every release from 1.31 to 1.40: see envoy.go in
		// subject/servicesettings.
		has, err := programHas(root, program, servicereport.EnvoyCurves, "pqc_default_ecdh_curves", "X25519Kyber768KeyShare", serviceconf.EnvoyHTTP3Follows, serviceconf.EnvoyUpstreamTLS13)
		if err != nil || !has[0] {
			return envoyAge{}
		}
		all = append(all, envoyAge{known: true, hybrid: has[1], oldHTTP3: has[2], followsHTTP3: has[3], upstreamTLS13: has[4]})
	}
	if len(slices.Compact(slices.Clone(all))) != 1 {
		return envoyAge{}
	}
	return all[0]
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
