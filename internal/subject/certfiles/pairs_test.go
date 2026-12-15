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
}
