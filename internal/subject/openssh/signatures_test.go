package openssh

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
)

// Each case is one a server of OpenSSH 10.6 was tried with, by logging in, or
// what "sshd -T" of the release says of its own list.
func TestLeavesOut(t *testing.T) {
	const pq = sshkey.CompositeName
	for _, test := range []struct {
		setting, version, kind, curve string
		want                          bool
	}{
		{"ssh-ed25519,rsa-sha2-512", "10.6", pq, "", true},
		{"ssh-ed25519,rsa-sha2-512", "10.6", "Ed25519", "", false},
		{"ssh-ed25519,rsa-sha2-512", "10.6", "RSA", "", false},
		{"ssh-mldsa44-ed25519", "10.6", pq, "", false},
		{"ssh-mldsa44-ed25519", "10.6", "Ed25519", "", true},
		{"-ssh-mldsa*", "10.6", pq, "", true},
		{"-ssh-mldsa*", "10.6", "Ed25519", "", false},
		{"+ssh-rsa", "10.6", pq, "", false},
		{"+ssh-rsa", "10.5", pq, "", true}, // not yet in its own list
		{"^ssh-rsa", "", pq, "", false},
		{"ssh-*", "10.6", pq, "", false},
		{"rsa-sha2-512", "10.6", "ECDSA", "P-256", true},
		{"ecdsa-sha2-nistp256", "10.6", "ECDSA", "P-256", false},
		{"ecdsa-sha2-nistp256", "10.6", "ECDSA", "P-384", true},
		{"ecdsa-sha2-nistp256", "10.6", "ECDSA", "P-521", true},
		{"sk-ssh-ed25519@openssh.com", "10.6", "Ed25519", "", false}, // it may be a security key's
		{"-ssh-rsa", "10.6", "DSA", "", true},
		{"ssh-ed25519", "10.6", "ssh-new", "", false}, // not a kind we know
		{"ssh-ed25519", "10.6", "ECDSA", "P-1", false},
		{"", "10.6", pq, "", false},
	} {
		settings := []opensshreport.SignatureSetting{{Name: pubkeyList, Setting: test.setting}}
		if got := leavesOut(settings, pubkeyList, test.version, test.kind, test.curve); got != test.want {
			t.Errorf("%q of %q, %s %s: %v", test.setting, test.version, test.kind, test.curve, got)
		}
		settings[0].ForSome = true
		if leavesOut(settings, pubkeyList, test.version, test.kind, test.curve) || leavesOut(settings, authorityList, test.version, test.kind, test.curve) {
			t.Errorf("%q: left out although a block may allow it, or by a setting that is not there", test.setting)
		}
	}
}

func TestPostQuantumKeys(t *testing.T) {
	list := func(name, setting string) opensshreport.SignatureSetting {
		return opensshreport.SignatureSetting{Name: name, Setting: setting}
	}
	for name, test := range map[string]struct {
		version    string
		windows    bool
		unreadable string
		settings   []opensshreport.SignatureSetting
		want       string
	}{
		"by default":     {version: "10.6", settings: []opensshreport.SignatureSetting{}, want: "accepted"},
		"later":          {version: "11.0", settings: []opensshreport.SignatureSetting{}, want: "accepted"},
		"too old":        {version: "10.5", settings: []opensshreport.SignatureSetting{list(pubkeyList, "ssh-mldsa44-ed25519")}, want: "need OpenSSH 10.6"},
		"not known":      {version: "", want: ""},
		"saved before":   {version: "10.6", want: ""},
		"for some":       {version: "10.6", settings: []opensshreport.SignatureSetting{{Name: pubkeyList, Setting: "ssh-ed25519", ForSome: true}}, want: ""},
		"Windows":        {version: "10.6", windows: true, settings: []opensshreport.SignatureSetting{}, want: ""},
		"Windows, old":   {version: "9.5", windows: true, want: "need OpenSSH 10.6"},
		"not read":       {version: "10.6", unreadable: "/etc/ssh/sshd_config", want: ""},
		"one setting":    {version: "10.6", settings: []opensshreport.SignatureSetting{list(pubkeyList, "ssh-ed25519")}, want: "left out by `PubkeyAcceptedAlgorithms`:"},
		"two of three":   {version: "10.6", settings: []opensshreport.SignatureSetting{list(hostKeyList, "ssh-*"), list(pubkeyList, "ssh-ed25519"), list(authorityList, "-ssh-m*")}, want: "`PubkeyAcceptedAlgorithms` and `CASignatureAlgorithms`:"},
		"all allow them": {version: "10.6", settings: []opensshreport.SignatureSetting{list(hostKeyList, "ssh-*"), list(pubkeyList, "+ssh-rsa")}, want: "accepted"},
	} {
		got := postQuantumKeys(test.version, test.windows, test.unreadable, test.settings, signatureLists)
		if !strings.Contains(got, test.want) || (got == "") != (test.want == "") {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// As OpenSSH 10.2 did with each size: whether the key was offered, or let somebody in.
func TestTooShort(t *testing.T) {
	for _, test := range []struct {
		setting, kind  string
		bits           int
		forSome        bool
		login, hostKey bool
	}{
		{"3072", "RSA", 2048, false, true, true},
		{"3072", "RSA", 3072, false, false, false},
		{"3072", "Ed25519", 256, false, false, false},
		{"3072", "ECDSA", 256, false, false, false},
		{"0", "RSA", 1024, false, false, false},
		{"512", "RSA", 1024, false, false, false},
		{"512", "RSA", 768, false, true, true},
		{"4096", "RSA", 2048, true, false, true}, // a block may allow it, but not for a host key
		{"2k", "RSA", 1024, false, false, false}, // sshd does not start
		{"", "RSA", 1024, true, false, false},
		{"3072", "RSA", 0, false, false, false}, // the size is not known
	} {
		settings := []opensshreport.SignatureSetting{{Name: rsaSize, Setting: test.setting, ForSome: test.forSome}}
		if login, hostKey := tooShort(settings, test.kind, test.bits, false), tooShort(settings, test.kind, test.bits, true); login != test.login || hostKey != test.hostKey {
			t.Errorf("%+v: login %v, host key %v", test, login, hostKey)
		}
	}
	if tooShort(nil, "RSA", 1024, true) {
		t.Error("too short with no setting")
	}
}
