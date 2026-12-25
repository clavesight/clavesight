package sshkey

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The public key was made by OpenSSH 10.6p2 ("ssh-keygen -t
// mldsa44-ed25519"); its fingerprint is what "ssh-keygen -l" printed.
const testKey = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAIRAF3APFOLQf0/8aZJ7TVuJuW2BVZak4p7WlAq8PDO7aWowB4dc9D4/RM1Y0FGOiZarF+SNEW4zXpo4AZRZ00vIIg9F65PWpc2+6LnH0GpzwFUIOss30E2PRa6CoDFAEAfPmYKGD55BJtYW66zeImOPodu3xfO4YHlNtYRiVcahC4pq5lBg8lW9syw6BEtSh2607sm36a1ryyzm0EbbNdkh/FZzqJD6LRbLN2jyDct6oWqxH+MnMh6TbsJxnDN7jn/nxRjqJftfE2j5oZsgY3wjfQfT26s5qpRJT8LMh1ON/iqCn0GNJDdJ+pUiLphj+0NmHLuHWpw3LNyK1QliWGxG853JOhFoxeIn7Grjb3miiJYxwqJ9Db16X5UQ94ii6+A0vpgy3F5xPHn3WLYsr6PFvcSTztugqZ4YJuyaTnscDDY6CeFgC2HvBRZ7tAywuRRcpAhgwkZueQ/B6tCu18aBQb1f7fgoflQIw/aaHemkteN8kVhVlXNlVlaXQ0ujp6R+mvmGwJPiZ+ccGZMWw1o270Ax6guvpSy+Bb64mRK3SYw12j8GjdjMyGUcNMWeufd8HEsbP3QulJ08F7zkGR4IJ8H1ZEs+1xk/KpfieHt/PHdvcy2mrSAjJi6E/PQWbYeFixBf82mKtBMGuswj4rewNWiTOo38AlCExBK2jjmKPnItfW6gpRI3UlS4TKxwnmOHGEwaehAcHb7ly902sK1+aBpH45HSxPMplMVwt3YDP01aDOWsBGPDBibTnV/m8z/6Hg2Am6ZZQSjpRrqKxybDM4ixRwJUD+NkJ04qOUGMT0GcTYLZwCcqY3JVHLsnD0HxQ3t7w4mBzrGxIfxVaiusprWky/IyzA9NwQeQ0YCy+cLerpxx/JLpbZv3iz7WsfjVG4mG+Aput0TCRLX+00Kc92d9zHSRBu21M7CPsFv2nsAQpwQgos/f0F0BcB8E4tMk8ikm7CVsFO6CYGtv6y/vxkreCkQ2h6YxuWHCyBo6dazU/SbD7RzDQQZ/5l7iwMKnixjr6xeQgfu73O5/fZIjkhh3MPfBu3RBbCe8lzzFTof6TEmcHlFhVB+/hVi++eH+gl+XO02QLIieqjsvfSfW+rDQM7V+Uu3gz5/5u9Vk7xp1uQORk7pkm22/Lr3KI2CDA/2eMt2rbusZ+VQtsrVnh+ntGvtjkeMrbPatLtKgjRoYD4v+c7WxS8jiuXhv+gcryb/qXVpSI6NRevU6Ob5j2FlwcpfWHEht+AJiPLqX3K0Dus+B9xFaSSjR9PnYzq+YaGKZiw2ENBFNFofb9bP6+8pVfwf8q9owHZ121TiXqDWOlSZ3OW5qFzQ6WTs9LPd+p4vhZZYKRn5nrmIABvbDdUwe8wVDazcN6xBj9OVF/N+RU/L5yBYxt5Kjm7jVm8NTv6M9faDF63pdt6we7rLMCiA69b+Uvkw2vB5GpA8nD7T7+h8qkBa6Vop6w/uJFfdRNf26+lbIfBdLdCeIvHEE4B7Khz5yj5cAFsQHOZ9FC/POUek0D3p1qNL3el/0jLmPm6k4eNMBd7h2B8LBwbiEBXM5GIVxpcEAprk8Z3XE/QinnXVB3ekmxsWKjBtp3xOY6QcaRj+ePrk7wIyjow4pfSEt7Tz64WTTeUnAHO6bmWhpRP0+qYlwYd5pcDH37cb9GWsimKgEamkfrizBmAhnF4oFBBlVRYABM+7u0ah6tXp9IxG43/aeVQwESjFMm+AUkJTZbPP5YYiawPj4faBD9riRE0Moc9+04LsP9ki68JuNP4ZU1ePF5gHsTy9Ex clavesight-test\n"

const testFingerprint = "SHA256:1GkFe3IgefhuoAFP2i3n6xLsL8rgRULyc259gu/H+RY"

func TestParseFileDescribesTheMLDSAKey(t *testing.T) {
	report, ok := ParseFile([]byte(testKey))
	if !ok {
		t.Fatal("the key was not read")
	}
	if report.KeyType != MLDSA44Ed25519 || report.Algorithm != CompositeName || report.SHA256Fingerprint != testFingerprint {
		t.Errorf("described as %+v", report)
	}
}

// TestMLDSACertificates reads certificates that OpenSSH 10.6p2 made, with
// post-quantum keys, post-quantum authorities and both (testdata). The fingerprints are
// those that "ssh-keygen -L" printed.
func TestMLDSACertificates(t *testing.T) {
	const host, authority = "SHA256:bk3IBycFfzGsaJQsg4uwtHkFoBGxxW/TdS9HPqp04NA", "SHA256:mSH/AA84cW3hb0a8bzIQMetdJiphkfaWjmAlABRJwx8"
	const ecdsaHost = "SHA256:vX8BTlAKQNWxUwHt/a80b0yZ1/Uq0JGcOb+HN/FBFik"
	for file, want := range map[string]struct{ keyType, algorithm, fingerprint, id, signedBy, authority string }{
		"mldsa-host.pub":               {MLDSA44Ed25519, CompositeName, host, "", "", ""},
		"mldsa-host-cert.pub":          {MLDSA44Ed25519 + "-cert", CompositeName, host, "web", CompositeName, authority},
		"mldsa-host-ecdsa-ca-cert.pub": {MLDSA44Ed25519 + "-cert", CompositeName, host, "mixed", "ECDSA", ""},
		"ecdsa-host-mldsa-ca-cert.pub": {"ecdsa-sha2-nistp256-cert-v01@openssh.com", "ECDSA", ecdsaHost, "pqca", CompositeName, authority},
	} {
		data, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := ParseFile(data)
		if !ok || got.KeyType != want.keyType || got.Algorithm != want.algorithm || got.SHA256Fingerprint != want.fingerprint {
			t.Errorf("%s: %+v (%v)", file, got, ok)
		}
		switch c := got.Certificate; {
		case (c == nil) != (want.id == ""):
			t.Errorf("%s: certificate %+v", file, c)
		case c != nil && (c.KeyID != want.id || c.SigningKeyAlgorithm != want.signedBy || want.authority != "" && c.SigningKeySHA256 != want.authority):
			t.Errorf("%s: certificate %+v", file, c)
		}
	}
}

// TestParseBlobRejectsBadKeys: wrong size, wrong name, short or lying lengths.
func TestParseBlobRejectsBadKeys(t *testing.T) {
	good, found := wireForm(testKey)
	if !found {
		t.Fatal("no blob")
	}
	for name, blob := range map[string][]byte{
		"empty":     nil,
		"truncated": good[:len(good)-1],
		"extra":     append(append([]byte{}, good...), 0),
		"lying":     {0xff, 0xff, 0xff, 0xff, 1},
	} {
		if _, ok := ParseBlob(blob); ok {
			t.Errorf("%s: read as a key", name)
		}
	}
}

// FuzzParseBlob: no bytes may make the reader panic.
func FuzzParseBlob(f *testing.F) {
	if blob, ok := wireForm(testKey); ok {
		f.Add(blob)
	}
	f.Add([]byte{0, 0, 0, 19})
	f.Fuzz(func(t *testing.T, blob []byte) { ParseBlob(blob) })
}

// wireForm gives the binary form of the key on a line.
func wireForm(line string) ([]byte, bool) {
	fields := strings.Fields(line)
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	return blob, err == nil
}
