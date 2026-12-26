package sysconfig

import (
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
)

const (
	classicalKex = "curve25519-sha256"
	pqKex        = "mlkem768x25519-sha256"
	policyKex    = "ecdh-sha2-nistp256"
)

// TestSSHClientOrder: which value ssh uses for every connection. Each answer
// was checked with "ssh -G" of OpenSSH 10.0 (December 2026).
func TestSSHClientOrder(t *testing.T) {
	for name, c := range map[string]struct {
		main  string // ssh_config; the crypto policy is in 50-policy.conf
		kex   string
		hosts string // the condition of the first setting for some hosts
	}{
		"the policy alone":                  {"Include /etc/ssh/50-policy.conf\n", policyKex, ""},
		"Host * after Match final":          {"Include /etc/ssh/50-policy.conf\nHost *\n KexAlgorithms " + pqKex + "\n", pqKex, ""},
		"Match final in the file itself":    {"Match final all\n KexAlgorithms " + policyKex + "\nMatch all\n KexAlgorithms " + pqKex + "\n", pqKex, ""},
		"the first of two in final":         {"Match final all\n KexAlgorithms " + policyKex + "\n KexAlgorithms " + pqKex + "\n", policyKex, ""},
		"Host * in a file for final":        {"Match final all\nInclude /etc/ssh/star.conf\nHost *\n KexAlgorithms " + classicalKex + "\n", classicalKex, ""},
		"canonical alone":                   {"Match canonical all\n KexAlgorithms " + pqKex + "\n", "", "Match canonical all"},
		"Include in another host's block":   {"Host *.example.com\nInclude /etc/ssh/50-policy.conf\n", "", "Host *.example.com"},
		"Host * in a file for another host": {"Host foo\nInclude /etc/ssh/star.conf\n", "", "Host foo"},
		"a host in a file for another":      {"Host foo\nInclude /etc/ssh/bar.conf\n", "", "Host foo, Host bar"},
		"the block carries on afterwards":   {"Host foo\nInclude /etc/ssh/star.conf\nHost *\n KexAlgorithms " + classicalKex + "\n", classicalKex, "Host foo"},
	} {
		root := t.TempDir()
		write(t, root, "/etc/ssh/ssh_config", c.main)
		write(t, root, "/etc/ssh/50-policy.conf", "Match final all\n Include /etc/policy/openssh.config\n")
		write(t, root, "/etc/policy/openssh.config", "KexAlgorithms "+policyKex+"\n")
		write(t, root, "/etc/ssh/star.conf", "Host *\n KexAlgorithms "+pqKex+"\n")
		write(t, root, "/etc/ssh/bar.conf", "Host bar\n KexAlgorithms "+pqKex+"\n")
		config := ReadSSHClientConfig(root, "/etc/ssh/ssh_config")
		if config.KexAlgorithms != c.kex || (config.KexFile == "") != (c.kex == "") {
			t.Errorf("%s: %q from %q, want %q", name, config.KexAlgorithms, config.KexFile, c.kex)
		}
		got := ""
		if len(config.HostSettings) > 0 {
			got = config.HostSettings[0].Condition
		}
		if got != c.hosts {
			t.Errorf("%s: for %q, want %q", name, got, c.hosts)
		}
	}
}

// TestSSHClientLists: the other lists follow the same rules, but are kept only
// for every connection.
func TestSSHClientLists(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ssh/ssh_config", `Match final all
 Ciphers aes128-cbc
 MACs hmac-md5
Host foo
 Ciphers 3des-cbc
 MACs hmac-sha1
Host *
 KexAlgorithms
 Ciphers "aes256-ctr"	# ours
 Ciphers aes192-ctr
Include more/*.conf ~/.ssh/mine "/etc/ssh/quoted.conf"
`)
	write(t, root, "/etc/ssh/more/b.conf", "MACs hmac-sha2-512\n")
	write(t, root, "/etc/ssh/more/a.conf", "MACs=hmac-sha2-256\n")
	write(t, root, "/etc/ssh/more/not.txt", "KexAlgorithms "+pqKex+"\n")
	write(t, root, "/etc/ssh/quoted.conf", "KexAlgorithms "+classicalKex+"\n")
	config := ReadSSHClientConfig(root, "/etc/ssh/ssh_config")
	want := &SSHClientConfig{Path: "/etc/ssh/ssh_config", Files: []string{"/etc/ssh/ssh_config", "/etc/ssh/more/a.conf", "/etc/ssh/more/b.conf", "/etc/ssh/quoted.conf"},
		KexAlgorithms: classicalKex, KexFile: "/etc/ssh/quoted.conf", Ciphers: "aes256-ctr", CiphersFile: "/etc/ssh/ssh_config",
		MACs: "hmac-sha2-256", MACsFile: "/etc/ssh/more/a.conf", UserIncludes: []string{"~/.ssh/mine"}, final: config.final}
	if !reflect.DeepEqual(config, want) {
		t.Errorf("got  %+v\nwant %+v", config, want)
	}

	// Without those, the second pass gives them.
	write(t, root, "/etc/ssh/ssh_config", "Match final all\n Ciphers aes128-cbc\n MACs hmac-md5\n")
	if config := ReadSSHClientConfig(root, "/etc/ssh/ssh_config"); config.Ciphers != "aes128-cbc" || config.MACs != "hmac-md5" || config.MACsFile == "" || config.CiphersFile == "" {
		t.Errorf("final alone: %+v", config)
	}
}

// TestSSHDSettings: the first value wins, HostKey lines add up, and nothing
// after a Match line counts, though what follows an included file does.
func TestSSHDSettings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ssh/sshd_config", `# KexAlgorithms none
Include sshd_config.d/*.conf
kexalgorithms `+classicalKex+`
HostKeyAlgorithms = ssh-ed25519	# a comment after a tab
HostKeyAlgorithms ssh-rsa
Ciphers aes256-ctr # and after a space
Ciphers aes128-ctr
MACs hmac-sha2-256
MACs hmac-sha1
HostKey /etc/ssh/a
HostKey
HostKey "/etc/ssh/b"
HostCertificate /etc/ssh/a-cert.pub
HostCertificate
TrustedUserCAKeys /etc/ssh/ca
TrustedUserCAKeys /etc/ssh/other
AuthorizedKeysFile .ssh/authorized_keys /etc/keys/%u
AuthorizedKeysFile none
AuthorizedKeysCommand /usr/bin/keys
AuthorizedKeysCommand none
Match User backup
 HostKey /etc/ssh/c
 Ciphers 3des-cbc
`)
	write(t, root, "/etc/ssh/sshd_config.d/10-a.conf", "Match all\n KexAlgorithms none\n")
	write(t, root, "/etc/ssh/sshd_config.d/20-b.conf", "KexAlgorithms\nKexAlgorithms "+pqKex+"\n")
	const main = "/etc/ssh/sshd_config"
	want := &SSHDConfig{folder: filepath.Dir("/etc/ssh/x"), Path: main, Files: []string{main, "/etc/ssh/sshd_config.d/10-a.conf", "/etc/ssh/sshd_config.d/20-b.conf"},
		KexAlgorithms: pqKex, KexFile: "/etc/ssh/sshd_config.d/20-b.conf", HostKeyAlgorithms: "ssh-ed25519", HostKeyAlgorithmsFile: main,
		Ciphers: "aes256-ctr", CiphersFile: main, MACs: "hmac-sha2-256", MACsFile: main, TrustedUserCAKeys: "/etc/ssh/ca",
		AuthorizedKeysFile: ".ssh/authorized_keys /etc/keys/%u", AuthorizedKeysCommand: "/usr/bin/keys",
		HostKeys: []string{"/etc/ssh/a", "/etc/ssh/b"}, HostCertificates: []string{"/etc/ssh/a-cert.pub"}}
	if got := ReadSSHDConfig(root, main); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if ReadSSHDConfig(root, "/etc/none") != nil {
		t.Error("a missing file gave settings")
	}
}

// TestSSHUnreadable: what comes after a file that could not be read may be
// overruled by it, so it is not taken; what came before stands. (A folder in
// the file's place cannot be read, whoever runs the test.)
func TestSSHUnreadable(t *testing.T) {
	const hidden = "/etc/ssh/hidden"
	every := "KexAlgorithms " + pqKex + "\nCiphers aes256-ctr\nMACs hmac-sha2-256\nHostKeyAlgorithms ssh-ed25519\nTrustedUserCAKeys /ca\nAuthorizedKeysFile /keys\nAuthorizedKeysCommand /command\n"
	root := t.TempDir()
	write(t, root, hidden+"/file", "")
	write(t, root, "/etc/ssh/after", "Include "+hidden+"\nInclude /etc/ssh/missing\n"+every)
	write(t, root, "/etc/ssh/before", every+"Include "+hidden+"\n")
	write(t, root, "/etc/ssh/final", "Match final all\n"+every+"Match all\nInclude "+hidden+"\n")

	server := ReadSSHDConfig(root, "/etc/ssh/after")
	if want := (&SSHDConfig{folder: filepath.Dir("/etc/ssh/x"), Path: "/etc/ssh/after", Files: []string{"/etc/ssh/after"}, Unreadable: hidden, HostKeysUnreadable: hidden}); !reflect.DeepEqual(server, want) {
		t.Errorf("server, after: %+v", server)
	}
	if server = ReadSSHDConfig(root, "/etc/ssh/before"); server.KexAlgorithms != pqKex || server.Unreadable != "" || server.HostKeysUnreadable != hidden {
		t.Errorf("server, before: %+v", server)
	}
	client := ReadSSHClientConfig(root, "/etc/ssh/after")
	if client.KexAlgorithms+client.Ciphers+client.MACs != "" || client.Unreadable != hidden {
		t.Errorf("client, after: %+v", client)
	}
	if client = ReadSSHClientConfig(root, "/etc/ssh/before"); client.KexAlgorithms != pqKex || client.Unreadable != "" {
		t.Errorf("client, before: %+v", client)
	}
	// The hidden file is read before the second pass.
	if client = ReadSSHClientConfig(root, "/etc/ssh/final"); client.KexAlgorithms+client.Ciphers+client.MACs != "" || client.Unreadable != hidden {
		t.Errorf("client, final: %+v", client)
	}

	if runtime.GOOS == "windows" {
		return // it calls a file in a folder's place "not found"
	}
	write(t, root, "/etc/ssh/a-file", "")
	write(t, root, "/etc/ssh/folder", "Include /etc/ssh/a-file/*.conf\n"+every)
	if server := ReadSSHDConfig(root, "/etc/ssh/folder"); server.Unreadable != "/etc/ssh/a-file" || server.KexAlgorithms != "" {
		t.Errorf("server, folder: %+v", server)
	}
	if client := ReadSSHClientConfig(root, "/etc/ssh/folder"); client.Unreadable != "/etc/ssh/a-file" || client.KexAlgorithms != "" {
		t.Errorf("client, folder: %+v", client)
	}
}

// TestSSHIncludeLoop: files that include themselves come to an end.
func TestSSHIncludeLoop(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ssh/loop", "Include /etc/ssh/loop\nKexAlgorithms "+pqKex+"\n")
	if got := len(ReadSSHDConfig(root, "/etc/ssh/loop").Files); got != maxIncludes+1 {
		t.Errorf("server: read %d times", got)
	}
	if got := len(ReadSSHClientConfig(root, "/etc/ssh/loop").Files); got != maxIncludes+1 {
		t.Errorf("client: read %d times", got)
	}
}

// TestSSHWindowsFolder: Windows' own files write their folder as
// __PROGRAMDATA__, which is the folder above the "ssh" one. (Full paths, as in a
// real scan: Windows' have a drive letter.)
func TestSSHWindowsFolder(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/data/ssh/config", "Include __PROGRAMDATA__/ssh/extra\n")
	write(t, root, "/data/ssh/extra", "KexAlgorithms "+pqKex+"\n")
	config := filepath.Join(root, "data", "ssh", "config")
	if got := ReadSSHDConfig("", config); got.KexAlgorithms != pqKex {
		t.Errorf("server: %+v", got)
	}
	if got := ReadSSHClientConfig("", config); got.KexAlgorithms != pqKex {
		t.Errorf("client: %+v", got)
	}
}

func TestSSHCryptoPolicyOptOut(t *testing.T) {
	root := t.TempDir()
	if SSHCryptoPolicyOptOut(root) {
		t.Error("no file")
	}
	for text, want := range map[string]bool{"# CRYPTO_POLICY=\nOPTIONS=-4\n": false, "OPTIONS=\n CRYPTO_POLICY=\n": true} {
		write(t, root, "/etc/sysconfig/sshd", text)
		if got := SSHCryptoPolicyOptOut(root); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestSSHDVersion(t *testing.T) {
	root := t.TempDir()
	for i, c := range []struct {
		text, version string
		windows       bool
	}{
		{"\x00OpenSSH_7.4*\x00OpenSSH_10.2p1\x00", "10.2", false},
		{"OpenSSH_for_Windows_9.5\x00", "9.5", true},
		{"OpenSSH_7.4*", "", false},
	} {
		path := fmt.Sprintf("/usr/sbin/sshd%d", i)
		write(t, root, path, c.text)
		if version, windows, found := SSHDVersion(root, path); version != c.version || windows != c.windows || !found {
			t.Errorf("%q: %q, Windows' %v, found %v", c.text, version, windows, found)
		}
	}
	for _, path := range []string{"/usr/sbin/none", "/usr/sbin"} {
		if _, _, found := SSHDVersion(root, path); found {
			t.Errorf("%s: found", path)
		}
	}
}

// TestOpenSSLNames: settings are known by any capitals and after any prefix,
// and Protocol can switch TLS 1.3 off. Each was tried with a real server of
// OpenSSL 3.5.10 (December 2026).
func TestOpenSSLNames(t *testing.T) {
	for setting, off := range map[string]string{
		"groups = X25519":          "allows no ML-KEM group",
		"x.Curves = P-256":         "allows no ML-KEM group",
		`Groups = "X25519"`:        "allows no ML-KEM group",
		"x.MaxProtocol = TLSv1.2":  "switches TLS 1.3 off",
		"maxprotocol = tlsv1.1":    "switches TLS 1.3 off",
		"MaxProtocol = TLSv1.3":    "",
		"MinProtocol = TLSv1.2":    "",
		"Protocol = -TLSv1.3":      "switches TLS 1.3 off",
		"protocol = ALL, -TLSv1.3": "switches TLS 1.3 off",
		"Protocol = -ALL,TLSv1.2":  "switches TLS 1.3 off",
		"Protocol = -ALL,+TLSv1.3": "",
		"Protocol = TLSv1.2":       "",
		"Protocol = -SSLv3":        "",
		"Nonsense = X25519":        "",
	} {
		// "openssl_conf" may also stand in the section called "default".
		for _, start := range []string{"", "[default]\n"} {
			root := t.TempDir()
			write(t, root, "/ssl/openssl.cnf", start+"openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"+setting+"\n")
			config, err := ReadOpenSSLConfig(root, "/ssl")
			if err != nil {
				t.Fatal(err)
			}
			got, found := opensslrules.Restricts(SettingTexts(config.Defaults))
			if found != (off != "") || !strings.Contains(got.Why, off) {
				t.Errorf("%q: %+v", start+setting, got)
			}
			if nonsense := strings.HasPrefix(setting, "Nonsense"); (len(config.Settings) == 0) != nonsense || (len(SettingTexts(config.Defaults)) == 0) != nonsense {
				t.Errorf("%q: listed as %q", setting, config.Settings)
			}
		}
	}
}

// TestOpenSSLProviders: a provider is on if its own section says so, in any
// of the words OpenSSL takes.
func TestOpenSSLProviders(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/ssl/openssl.cnf", `[list]
a = a_sect
b = b_sect
c = c_sect
d = d_sect
e = e_sect
f = f_sect
[main]
providers = list
alone
[f_sect]
module = 1
[e_sect]
activate = 0
[d_sect]
activate = ON
[c_sect]
activate = true # yes
[b_sect]
activate = Yes
[a_sect]
activate = 1
[g_sect]
activate = 1
`)
	config, err := ReadOpenSSLConfig(root, "/ssl")
	if err != nil || strings.Join(config.Providers, ",") != "a,b,c,d" || config.UsesCryptoPolicy {
		t.Errorf("%+v, %v", config, err)
	}
	write(t, root, "/folder/openssl.cnf/file", "")
	if config, err := ReadOpenSSLConfig(root, "/folder"); config != nil || err == nil {
		t.Errorf("one that cannot be read: %+v, %v", config, err)
	}
}
