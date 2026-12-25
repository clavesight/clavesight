package sysconfig

import "testing"

// TestPubkeyAuthentication: the answers are those of "sshd -T" and "sshd -T -C" (OpenSSH
// 10.2, 2026-12-25), but for includes in a Match block, which are not read.
func TestPubkeyAuthentication(t *testing.T) {
	const main, extra = "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/a.conf"
	for name, test := range map[string]struct {
		text, included string
		value, file    string
		forSome        bool
	}{
		"not set":             {text: "Port 22\n"},
		"no":                  {text: "PubkeyAuthentication no\n", value: "no", file: main},
		"other spelling":      {text: "pubkeyauthentication=\"NO\" # x\n", value: "NO", file: main},
		"the first wins":      {text: "PubkeyAuthentication yes\nPubkeyAuthentication no\n", value: "yes", file: main},
		"the old name":        {text: "DSAAuthentication no\n", value: "no", file: main},
		"included":            {text: "Include sshd_config.d/*.conf\nPubkeyAuthentication yes\n", included: "PubkeyAuthentication no\n", value: "no", file: extra},
		"yes for some":        {text: "PubkeyAuthentication no\nMatch User a\nPubkeyAuthentication yes\n", value: "no", file: main, forSome: true},
		"no for some":         {text: "PubkeyAuthentication no\nMatch User a\nPubkeyAuthentication no\n", value: "no", file: main},
		"only no for some":    {text: "Match User a\nPubkeyAuthentication no\n"},
		"an include in one":   {text: "PubkeyAuthentication no\nMatch User a\nInclude other\n", value: "no", file: main, forSome: true},
		"block in an include": {text: "PubkeyAuthentication no\nInclude sshd_config.d/*.conf\n", included: "Match User a\nPubkeyAuthentication yes\n", value: "no", file: main, forSome: true},
	} {
		root := t.TempDir()
		write(t, root, main, test.text)
		write(t, root, extra, test.included)
		c := ReadSSHDConfig(root, main)
		if c.PubkeyAuthentication != test.value || c.PubkeyAuthenticationFile != test.file || c.PubkeyAuthenticationForSome != test.forSome {
			t.Errorf("%s: %q in %q, for some %v", name, c.PubkeyAuthentication, c.PubkeyAuthenticationFile, c.PubkeyAuthenticationForSome)
		}
	}
}

// TestAuthenticationMethods: as "sshd -T" and "sshd -T -C" answer (OpenSSH 10.2).
func TestAuthenticationMethods(t *testing.T) {
	const main = "/etc/ssh/sshd_config"
	for text, want := range map[string]struct {
		value   string
		forSome bool
	}{
		"Port 22\n": {"", false},
		"AuthenticationMethods password # publickey":                                      {"password", false},
		"authenticationmethods=password\nAuthenticationMethods publickey\n":               {"password", false},
		"AuthenticationMethods any\nAuthenticationMethods password\n":                     {"any", false},
		"AuthenticationMethods password\nMatch User a\nAuthenticationMethods publickey\n": {"password", true},
		"AuthenticationMethods password\nMatch User a\nAuthenticationMethods any\n":       {"password", true},
		"AuthenticationMethods password\nMatch User a\nAuthenticationMethods hostbased\n": {"password", false},
		"AuthenticationMethods password\nMatch User a\nInclude other\n":                   {"password", true},
	} {
		root := t.TempDir()
		write(t, root, main, text)
		c := ReadSSHDConfig(root, main)
		file := ""
		if want.value != "" {
			file = main
		}
		if c.AuthenticationMethods != want.value || c.AuthenticationMethodsForSome != want.forSome || c.AuthenticationMethodsFile != file {
			t.Errorf("%q: %q in %q, for some %v", text, c.AuthenticationMethods, c.AuthenticationMethodsFile, c.AuthenticationMethodsForSome)
		}
	}
}
