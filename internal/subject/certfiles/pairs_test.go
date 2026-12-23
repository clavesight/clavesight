package certfiles

import "testing"

func TestKeyPairs(t *testing.T) {
	paths := []string{"/a/server.crt", "/a/server.key", "/b/web-cert.pem", "/b/web-key.pem",
		"/c/fullchain.pem", "/c/privkey.pem", "/d/lonely.key", "/e/x.pem"}
	pairs := keyPairs(paths)
	for _, key := range []string{"/a/server.key", "/b/web-key.pem", "/c/privkey.pem"} {
		if !pairs.keyHasCertificate[key] {
			t.Errorf("%s: no certificate found", key)
		}
	}
	if pairs.keyHasCertificate["/d/lonely.key"] || pairs.keyHasCertificate["/e/x.pem"] {
		t.Error("paired a key that has no certificate")
	}
	if pairs.certificateKey["/a/server.crt"] != "/a/server.key" {
		t.Errorf("server.crt: %q", pairs.certificateKey["/a/server.crt"])
	}

	// Files that look alike but are no pair: another folder, a keystore, and a
	// "-key" file that is not .pem. Two certificates of one name share the key.
	pairs = keyPairs([]string{"/a/one.crt", "/b/one.key", "/c/store.p12", "/c/store.key", "/d/x.crt", "/d/x-key.txt",
		"/e/two.crt", "/e/two.pem", "/e/two.key", "/f/cert.pem", "/f/privkey.pem", "/g/y.crt.pem", "/g/y_key.pem"})
	if len(pairs.keyHasCertificate) != 3 || !pairs.keyHasCertificate["/e/two.key"] || !pairs.keyHasCertificate["/f/privkey.pem"] ||
		!pairs.keyHasCertificate["/g/y_key.pem"] {
		t.Errorf("keys with a certificate: %v", pairs.keyHasCertificate)
	}
	for certificate, key := range map[string]string{"/a/one.crt": "", "/d/x.crt": "", "/e/two.crt": "/e/two.key", "/e/two.pem": "/e/two.key",
		"/f/cert.pem": "/f/privkey.pem", "/g/y.crt.pem": "/g/y_key.pem"} {
		if pairs.certificateKey[certificate] != key {
			t.Errorf("%s: key %q, want %q", certificate, pairs.certificateKey[certificate], key)
		}
	}
}
