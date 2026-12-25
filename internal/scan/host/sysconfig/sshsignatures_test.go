package sysconfig

import (
	"reflect"
	"testing"
)

// The answers are those of OpenSSH 10.6's "sshd -T": the first value wins, by
// either name, and one in a Match block is for some connections.
func TestServerSignatures(t *testing.T) {
	const main = "/etc/ssh/sshd_config"
	for name, test := range map[string]struct {
		config string
		want   SSHSignatures
	}{
		"nothing set": {"KexAlgorithms a\n", nil},
		"both": {"PubkeyAcceptedAlgorithms ssh-ed25519\nCASignatureAlgorithms=-ssh-rsa # old\n",
			SSHSignatures{PubkeyAccepted: {Value: "ssh-ed25519", File: main}, CASignature: {Value: "-ssh-rsa", File: main}}},
		"the older name first": {"PubkeyAcceptedKeyTypes ssh-ed25519\nPubkeyAcceptedAlgorithms rsa-sha2-512\n",
			SSHSignatures{PubkeyAccepted: {Value: "ssh-ed25519", File: main}}},
		"empty first": {"PubkeyAcceptedAlgorithms\nPubkeyAcceptedAlgorithms rsa-sha2-512\n",
			SSHSignatures{PubkeyAccepted: {Value: "rsa-sha2-512", File: main}}},
		"for some too": {"PubkeyAcceptedAlgorithms ssh-ed25519\nMatch User bob\n PubkeyAcceptedAlgorithms rsa-sha2-512\n CASignatureAlgorithms\n",
			SSHSignatures{PubkeyAccepted: {Value: "ssh-ed25519", File: main, ForSome: true}}},
		"for some only": {"Match User bob\n KexAlgorithms a\nMatch User al\n CASignatureAlgorithms rsa-sha2-512\n",
			SSHSignatures{CASignature: {ForSome: true}}},
		"a block ends with its file": {"Include more.conf\nCASignatureAlgorithms ssh-ed25519\n",
			SSHSignatures{PubkeyAccepted: {ForSome: true}, CASignature: {Value: "ssh-ed25519", File: main}}},
		"the size of RSA keys": {"RequiredRSASize 3072\nRSAMinSize 4096\nMatch User al\n RequiredRSASize 2048\n",
			SSHSignatures{RequiredRSASize: {Value: "3072", File: main, ForSome: true}}},
		"a machine's key": {"HostbasedAuthentication yes\nHostbasedAcceptedKeyTypes a\nHostbasedAcceptedAlgorithms b\n",
			SSHSignatures{HostbasedAuthentication: {Value: "yes", File: main}, HostbasedAccepted: {Value: "a", File: main}}},
		"a machine's key, off for some": {"Match User al\n HostbasedAuthentication no\n", nil},
		"after a part not read": {"PubkeyAcceptedAlgorithms ssh-ed25519\nInclude folder\nCASignatureAlgorithms ssh-ed25519\n",
			SSHSignatures{PubkeyAccepted: {Value: "ssh-ed25519", File: main}}},
	} {
		root := t.TempDir()
		write(t, root, main, test.config)
		write(t, root, "/etc/ssh/more.conf", "Match User al\n PubkeyAcceptedKeyTypes rsa-sha2-512\n")
		write(t, root, "/etc/ssh/folder/file", "")
		if got := ReadSSHDConfig(root, main).Signatures; !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, test.want)
		}
	}
}

// A client reads "Match final" blocks last, and a value for every connection
// makes what follows for some of them useless.
func TestClientSignatures(t *testing.T) {
	const main = "/etc/ssh/ssh_config"
	for name, test := range map[string]struct {
		config string
		want   SSHSignatures
	}{
		"nothing set": {"KexAlgorithms a\n", nil},
		"all three": {"HostKeyAlgorithms a\nPubkeyAcceptedKeyTypes b\nHost *\n CASignatureAlgorithms c\n",
			SSHSignatures{hostKeyList: {Value: "a", File: main}, PubkeyAccepted: {Value: "b", File: main}, CASignature: {Value: "c", File: main}}},
		"some hosts first": {"Host old\n HostKeyAlgorithms +ssh-rsa\nHost *\n HostKeyAlgorithms ssh-ed25519\n",
			SSHSignatures{hostKeyList: {Value: "ssh-ed25519", File: main, ForSome: true}}},
		"some hosts last": {"HostKeyAlgorithms ssh-ed25519\nHost old\n HostKeyAlgorithms +ssh-rsa\n",
			SSHSignatures{hostKeyList: {Value: "ssh-ed25519", File: main}}},
		"some hosts only": {"Host old\n HostKeyAlgorithms +ssh-rsa\n", SSHSignatures{hostKeyList: {ForSome: true}}},
		"final alone":     {"Match final all\n HostKeyAlgorithms a\n", SSHSignatures{hostKeyList: {Value: "a", File: main}}},
		"final gives way": {"Match final all\n HostKeyAlgorithms a\nHost *\n HostKeyAlgorithms b\n", SSHSignatures{hostKeyList: {Value: "b", File: main}}},
		"final for some": {"Match final host old\n HostKeyAlgorithms a\nMatch final all\n HostKeyAlgorithms b\n",
			SSHSignatures{hostKeyList: {Value: "b", File: main, ForSome: true}}},
		"final for some gives way": {"Match final host old\n HostKeyAlgorithms a\nHost *\n HostKeyAlgorithms b\n",
			SSHSignatures{hostKeyList: {Value: "b", File: main}}},
		"empty": {"HostKeyAlgorithms\n", nil},
		"the others": {"HostbasedKeyTypes a\nRequiredRSASize 3072\nHost old\n HostbasedAuthentication yes\n RequiredRSASize 1024\nHost new\n HostbasedAuthentication no\n",
			SSHSignatures{HostbasedAccepted: {Value: "a", File: main}, RequiredRSASize: {Value: "3072", File: main}, HostbasedAuthentication: {ForSome: true}}},
		"after a part not read": {"Include folder\nHostKeyAlgorithms a\n", nil},
	} {
		root := t.TempDir()
		write(t, root, main, test.config)
		write(t, root, "/etc/ssh/folder/file", "")
		if got := ReadSSHClientConfig(root, main).Signatures; !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, test.want)
		}
	}
}

func TestHostbasedOn(t *testing.T) {
	for _, test := range []struct {
		set  SSHList
		want bool
	}{{SSHList{}, false}, {SSHList{Value: "no"}, false}, {SSHList{Value: "Yes"}, true}, {SSHList{ForSome: true}, true}, {SSHList{Value: "no", ForSome: true}, true}} {
		if got := (SSHSignatures{HostbasedAuthentication: test.set}).HostbasedOn(); got != test.want {
			t.Errorf("%+v: %v", test.set, got)
		}
	}
}
