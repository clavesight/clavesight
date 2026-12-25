package serviceconf

import "testing"

// Traefik's static file can name the other files, and its addresses, in YAML's short form.
func TestTraefikShortForm(t *testing.T) {
	for _, test := range []struct {
		what, static string
		found, local bool
	}{
		{"the usual form", "entryPoints:\n  w:\n    address: \"127.0.0.1:443\"\nproviders:\n  file:\n    filename: /srv/dyn.yml\n", true, true},
		{"short", "entryPoints:\n  w: {address: \"127.0.0.1:443\"}\nproviders:\n  file: {filename: /srv/dyn.yml}\n", true, true},
		{"with more in it", "entryPoints: {a: {address: \"127.0.0.1:1\"}, w: {address: \":443\"}}\nproviders:\n  file: {watch: true, filename: \"/srv/dyn.yml\"}\n", true, false},
		{"a folder, closed at once", "entryPoints:\n  w:\n    address: :443\nproviders: {file: {directory: /srv}}\n", true, false},
		{"a comment", "providers:\n  # filename: /srv/dyn.yml\n", false, false},
	} {
		root := t.TempDir()
		write(t, root, "/etc/traefik/traefik.yml", test.static)
		write(t, root, "/srv/dyn.yml", "tls:\n  options:\n    default:\n      maxVersion: VersionTLS12\n")
		options, local := TraefikOptions(root)
		if (len(options) == 1) != test.found || local != test.local {
			t.Errorf("%s: %+v, local %v", test.what, options, local)
		}
	}
}
