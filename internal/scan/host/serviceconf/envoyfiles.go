package serviceconf

// The files Envoy's settings are in: the bootstrap file, and those it names for listeners,
// clusters and certificates, which can name more:
//
//	dynamic_resources:
//	  lds_config:
//	    path_config_source: { path: /etc/envoy/listeners.yaml }
//
// "path" straight under "lds_config" is the older form of it (both tried with 1.40 on
// 2026-12-26). A relative name starts from the folder Envoy was started in, which no file
// says, and is not followed. What Envoy gets from a control plane is in no file.

import (
	"slices"
	"strings"
)

// envoySource is one of the files.
type envoySource struct {
	textFile
	// main is the bootstrap file that led to it, or its own path. Envoy takes its runtime
	// settings from there.
	main string
	// upstream says that it was named by the TLS settings for the servers behind Envoy: a
	// certificate in it is the one Envoy shows to them.
	upstream bool
}

// envoyTexts reads the bootstrap files that are there, each before the files it names.
func envoyTexts(root string, layout Layout) []envoySource {
	found := []envoySource{}
	seen := map[string]bool{}
	names := namesFrom{root, layout.started}
	var read func(file, main string, upstream bool)
	read = func(file, main string, upstream bool) {
		if seen[file] || len(found) >= maxFiles {
			return
		}
		seen[file] = true
		text, there := proxyFile(root, file)
		if !there {
			return
		}
		found = append(found, envoySource{textFile{file, text}, main, upstream})
		settings := yamlSettings(text)
		contexts, _ := envoyContexts(settings)
		for _, s := range settings {
			if s.unread || len(s.values) != 1 || !envoyNamesFile(s.keys) {
				continue
			}
			name := names.full(s.values[0])
			if name == "" {
				continue
			}
			inUpstream := slices.ContainsFunc(s.ids, func(id int) bool { return contexts[id] != nil && contexts[id].upstream })
			read(name, main, inUpstream)
		}
	}
	for _, config := range layout.Open(root) {
		read(config.Main, config.Main, false)
	}
	return found
}

// envoyNamesFile says whether a setting names a file of more settings.
func envoyNamesFile(keys []string) bool {
	if len(keys) < 2 || keys[len(keys)-1] != "path" {
		return false
	}
	in := bareKey(keys[len(keys)-2])
	return in == "pathconfigsource" || slices.Contains([]string{"ldsconfig", "cdsconfig", "sdsconfig"}, in)
}

// envoyResource says whether a setting is in a listener ("listeners") or in a cluster
// ("clusters"). In a file that the bootstrap file names, both are under "resources", and
// only a cluster has its addresses in a "load_assignment".
func envoyResource(keys []string, kind string) bool {
	if slices.Contains(keys, kind) {
		return true
	}
	if len(keys) == 0 || keys[0] != "resources" {
		return false
	}
	inCluster := slices.ContainsFunc(keys, func(key string) bool { return strings.EqualFold(bareKey(key), "loadassignment") }) || keysEnd(keys, "resources", "type")
	return inCluster == (kind == "clusters")
}
