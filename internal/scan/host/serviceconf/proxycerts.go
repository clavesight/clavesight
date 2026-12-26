package serviceconf

// The certificates named in Envoy's, Traefik's and Caddy's files. Only names in full
// are given: a relative one starts from the folder the program was started in, which
// its files do not say.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// NamedCertificate is a certificate file that a settings file names.
type NamedCertificate struct {
	Config      string // the settings file
	Certificate string
	Key         string // "" if no key file is named for it
}

// EnvoyCertificates gives those of Envoy's listeners ("tls_certificates"), HTTP/3's
// too, but not the one it shows to the servers behind it. Those it gets as secrets from a control plane, or that are written into the
// file, are not files.
func EnvoyCertificates(root string, layout Layout) []NamedCertificate {
	found := []NamedCertificate{}
	for _, file := range envoyTexts(root, layout) {
		settings := yamlSettings(file.text)
		contexts, order := envoyContexts(settings)
		listeners := slices.DeleteFunc(order, func(id int) bool { return contexts[id].upstream })
		ours := slices.DeleteFunc(slices.Clone(settings), func(s keyedSetting) bool {
			return !slices.ContainsFunc(s.ids, func(id int) bool { return slices.Contains(listeners, id) })
		})
		found = append(found, pairs(file.path, ours, []string{"tls_certificates", "certificate_chain", "filename"}, []string{"tls_certificates", "private_key", "filename"})...)
		if !file.upstream { // a file of secrets
			found = append(found, pairs(file.path, settings, []string{"resources", "tls_certificate", "certificate_chain", "filename"}, []string{"resources", "tls_certificate", "private_key", "filename"})...)
		}
	}
	return found
}

// TraefikCertificates gives those of Traefik's dynamic files: a list of them, and the
// default of each store.
func TraefikCertificates(root string) []NamedCertificate {
	static, dynamic := traefikTexts(root)
	return traefikCertificatesIn(append(static, dynamic...))
}

// Certificates is TraefikCertificates for what a running Traefik uses.
func (r TraefikRead) Certificates() []NamedCertificate {
	return traefikCertificatesIn(append(slices.Clone(r.static), r.dynamic...))
}

func traefikCertificatesIn(files []textFile) []NamedCertificate {
	found := []NamedCertificate{}
	for _, file := range files {
		settings := []keyedSetting{}
		switch strings.ToLower(path.Ext(file.path)) {
		case ".toml":
			settings = tomlSettings(file.text)
		case ".yml", ".yaml":
			settings = yamlSettings(file.text)
		}
		for _, of := range []string{"certificates", "defaultCertificate"} {
			found = append(found, pairs(file.path, settings, []string{of, "certFile"}, []string{of, "keyFile"})...)
		}
	}
	return found
}

// pairs gives the certificates and keys named by the settings whose last keys are
// these. They are matched in order, if there are as many of each.
func pairs(file string, settings []keyedSetting, certificate, key []string) []NamedCertificate {
	certificates, keys := []string{}, []string{}
	for _, s := range settings {
		switch {
		case s.unread || len(s.values) != 1:
		case keysEnd(s.keys, certificate...):
			certificates = append(certificates, s.values[0])
		case keysEnd(s.keys, key...):
			keys = append(keys, s.values[0])
		}
	}
	found := []NamedCertificate{}
	for i, name := range certificates {
		if !path.IsAbs(name) || strings.Contains(name, "{{") {
			continue // relative, a template, or the certificate itself
		}
		one := NamedCertificate{Config: file, Certificate: name}
		if len(keys) == len(certificates) && path.IsAbs(keys[i]) {
			one.Key = keys[i]
		}
		found = append(found, one)
	}
	return found
}

// caddyStores are where Caddy keeps the certificates it gets by itself: the packages'
// place on Linux, FreeBSD's, and the official container image's.
var caddyStores = []string{"/var/lib/caddy/.local/share/caddy", "/var/db/caddy/data/caddy", "/data/caddy"}

// CaddyCertificates gives those that a "tls" line names, and those that Caddy got by
// itself for the names of its sites. A site that was taken away can leave one of its
// own behind, so the others in that folder are not given.
func CaddyCertificates(root string, layout Layout) []NamedCertificate {
	found := []NamedCertificate{}
	for _, config := range layout.Open(root) {
		for _, line := range ReadCaddy(config).Lines {
			if line.Word == "tls" && len(line.Values) >= 2 && path.IsAbs(line.Values[0]) && path.IsAbs(line.Values[1]) &&
				!strings.ContainsAny(line.Values[0]+line.Values[1], "{}") {
				one := NamedCertificate{Config: line.Path, Certificate: line.Values[0], Key: line.Values[1]}
				if !slices.Contains(found, one) { // sites can share a file with the line
					found = append(found, one)
				}
			}
		}
		// Read again: a Config can be gone through once.
		found = append(found, caddyOwn(root, config.Main, caddySites(Caddy.File(root, config.Main)))...)
	}
	if file := layout.caddyJSON(root); file != nil {
		found = append(found, pairs(file.path, file.settings, []string{"load_files", "certificate"}, []string{"load_files", "key"})...)
		found = append(found, caddyOwn(root, file.path, file.sites())...)
	}
	return found
}

// caddyOwn gives the certificates that Caddy got by itself for these sites.
func caddyOwn(root, config string, sites []site) []NamedCertificate {
	found := []NamedCertificate{}
	for _, site := range sites {
		for _, name := range site.names {
			// Caddy's name for "*.example.com" in files.
			name = strings.ReplaceAll(strings.ToLower(name), "*", "wildcard_")
			if strings.ContainsAny(name, `/\?[]`) {
				continue
			}
			for _, store := range caddyStores {
				for _, file := range rootfs.Glob(root, store+"/certificates/*/"+name+"/"+name+".crt") {
					found = append(found, NamedCertificate{Config: config, Certificate: file, Key: strings.TrimSuffix(file, ".crt") + ".key"})
				}
			}
		}
	}
	return found
}
