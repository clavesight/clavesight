package serviceconf

// The certificates named in Envoy's, Traefik's and Caddy's files. A name that is not full
// starts from the folder the program was started in, and not from the file's (tried
// 2026-12-26 with Envoy 1.36, Traefik 3.8.3 and Caddy 2.11.9). It is followed for a program that
// is running, and left out otherwise.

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

// namesFrom makes full names of those in a settings file.
type namesFrom struct {
	root    string
	started string // the folder the program was started in, "" if not known
}

// full gives the name in full, "" if that is not known, or if it is not a name: Traefik takes
// the certificate itself in its place. What a relative name leads to has to be there.
func (n namesFrom) full(name string) string {
	switch {
	case name == "" || strings.Contains(name, "{{") || strings.Contains(name, "-----BEGIN") || strings.ContainsAny(name, "\r\n"):
		return ""
	case path.IsAbs(name):
		return path.Clean(name)
	case !path.IsAbs(n.started):
		return ""
	}
	name = path.Join(n.started, name)
	if _, err := rootfs.Stat(n.root, name); err != nil {
		return ""
	}
	return name
}

// EnvoyCertificates gives those of Envoy's listeners ("tls_certificates"), HTTP/3's
// too, but not the one it shows to the servers behind it. Those it gets as secrets from a control plane, or that are written into the
// file, are not files.
func EnvoyCertificates(root string, layout Layout) []NamedCertificate {
	found, names := []NamedCertificate{}, namesFrom{root, layout.started}
	for _, file := range envoyTexts(root, layout) {
		settings := yamlSettings(file.text)
		contexts, order := envoyContexts(settings)
		listeners := slices.DeleteFunc(order, func(id int) bool { return contexts[id].upstream })
		ours := slices.DeleteFunc(slices.Clone(settings), func(s keyedSetting) bool {
			return !slices.ContainsFunc(s.ids, func(id int) bool { return slices.Contains(listeners, id) })
		})
		found = append(found, names.pairs(file.path, ours, []string{"tls_certificates", "certificate_chain", "filename"}, []string{"tls_certificates", "private_key", "filename"})...)
		if !file.upstream { // a file of secrets
			found = append(found, names.pairs(file.path, settings, []string{"resources", "tls_certificate", "certificate_chain", "filename"}, []string{"resources", "tls_certificate", "private_key", "filename"})...)
		}
	}
	return found
}

// TraefikCertificates gives those of Traefik's dynamic files: a list of them, and the
// default of each store.
func TraefikCertificates(root string) []NamedCertificate {
	static, dynamic := traefikTexts(root)
	return traefikCertificatesIn(append(static, dynamic...), namesFrom{root: root})
}

// Certificates is TraefikCertificates for what a running Traefik uses.
func (r TraefikRead) Certificates() []NamedCertificate {
	return traefikCertificatesIn(append(slices.Clone(r.static), r.dynamic...), r.names)
}

func traefikCertificatesIn(files []textFile, names namesFrom) []NamedCertificate {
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
			found = append(found, names.pairs(file.path, settings, []string{of, "certFile"}, []string{of, "keyFile"})...)
		}
	}
	return found
}

// pairs gives the certificates and keys named by the settings whose last keys are
// these. They are matched in order, if there are as many of each.
func (n namesFrom) pairs(file string, settings []keyedSetting, certificate, key []string) []NamedCertificate {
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
		if name = n.full(name); name == "" {
			continue
		}
		one := NamedCertificate{Config: file, Certificate: name}
		if len(keys) == len(certificates) {
			one.Key = n.full(keys[i])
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
	found, names := []NamedCertificate{}, namesFrom{root, layout.started}
	for _, config := range layout.Open(root) {
		for _, line := range ReadCaddy(config).Lines {
			if line.Word == "tls" && len(line.Values) >= 2 && !strings.ContainsAny(line.Values[0]+line.Values[1], "{}") {
				one := NamedCertificate{Config: line.Path, Certificate: names.full(line.Values[0]), Key: names.full(line.Values[1])}
				if one.Certificate != "" && one.Key != "" && !slices.Contains(found, one) { // sites can share a file with the line
					found = append(found, one)
				}
			}
		}
		// Read again: a Config can be gone through once.
		found = append(found, caddyOwn(root, config.Main, caddySites(Caddy.File(root, config.Main)))...)
	}
	if file := layout.caddyJSON(root); file != nil {
		found = append(found, names.pairs(file.path, file.settings, []string{"load_files", "certificate"}, []string{"load_files", "key"})...)
		found = append(found, file.inFolders(names)...)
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
