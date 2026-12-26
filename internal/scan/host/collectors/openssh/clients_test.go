package openssh

// What a scan collects about the SSH clients, from files as they are on a
// machine, and about the users whose keys can log in.

import (
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/subject/openssh"
)

const (
	clientConfig  = "/etc/ssh/ssh_config"
	clientProgram = "/usr/bin/ssh"
)

// clientsIn collects the SSH clients of a machine with these files.
func clientsIn(t *testing.T, files map[string]string) *hostreport.Report {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the places looked in are those of Linux and FreeBSD")
	}
	root := t.TempDir()
	for name, text := range files {
		write(t, filepath.Join(root, name), text)
	}
	report := &hostreport.Report{}
	Client{}.Collect(report, root, nil)
	return report
}

func TestCollectClient(t *testing.T) {
	report := clientsIn(t, map[string]string{
		clientProgram: "OpenSSH_10.0p2",
		clientConfig: "Host old\n  KexAlgorithms ecdh-sha2-nistp256\nHost *\n  KexAlgorithms mlkem768x25519-sha256\n  Ciphers aes256-ctr\n  MACs hmac-sha2-256\n  HostKeyAlgorithms ^ssh-ed25519\n" +
			"Host late\n  KexAlgorithms ecdh-sha2-nistp384\nMatch final host last\n  KexAlgorithms ecdh-sha2-nistp521\n",
		"/etc/ssh/ssh_known_hosts":            "@cert-authority *.one.example " + ed25519Key + "\n",
		"/etc/ssh/ssh_known_hosts2":           "@cert-authority *.two.example " + ed25519Key + "\n",
		"/usr/local/etc/ssh/ssh_config":       "KexAlgorithms ecdh-sha2-nistp256\n", // left behind: no program
		"/usr/local/etc/ssh/ssh_known_hosts2": "@cert-authority * " + ed25519Key + "\n",
	})
	if len(report.SSHClients) != 1 || len(report.Notes) != 0 {
		t.Fatalf("clients %+v, notes %v", report.SSHClients, report.Notes)
	}
	c := report.SSHClients[0]
	if c.Path != clientConfig || c.Program != clientProgram || c.Version != "10.0" || c.WindowsBuild || strings.Join(c.Files, " ") != clientConfig {
		t.Errorf("client %+v", c)
	}
	for what, got := range map[string][2]string{
		"key exchange": {algorithmNames(c.KeyExchange) + " in " + c.KexSetIn, "mlkem768x25519-sha256 in " + clientConfig},
		"ciphers":      {algorithmNames(c.Ciphers) + " in " + c.CiphersSetIn, "aes256-ctr in " + clientConfig},
		"MACs":         {algorithmNames(c.MACs) + " in " + c.MACsSetIn, "hmac-sha2-256 in " + clientConfig},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %s, want %s", what, got[0], got[1])
		}
	}
	if s := c.SignatureSettings; len(s) != 1 || s[0].Name != "HostKeyAlgorithms" || s[0].Setting != "^ssh-ed25519" || s[0].SetIn != clientConfig || s[0].ForSome ||
		algorithmNames(s[0].Algorithms) != "ssh-ed25519" || len(s[0].Algorithms[0].Primitives) == 0 {
		t.Errorf("signature algorithms %+v", s)
	}
	// ssh takes the first value, so what follows the one for every host does
	// nothing.
	if want := []opensshreport.ClientOverride{{File: clientConfig, Condition: "Host old", Value: "ecdh-sha2-nistp256"}}; !reflect.DeepEqual(c.Overrides, want) {
		t.Errorf("for some hosts: %+v", c.Overrides)
	}
	if len(c.HostAuthorities) != 2 || c.HostAuthorities[0].Hosts != "*.one.example" || c.HostAuthorities[1].Hosts != "*.two.example" {
		t.Errorf("authorities %+v", c.HostAuthorities)
	}
}

// GlobalKnownHostsFile takes the place of the usual files, if it is for every host, and is added to them if it is for some.
func TestGlobalKnownHostsFile(t *testing.T) {
	for config, want := range map[string]string{
		"": "usual",
		"GlobalKnownHostsFile \"/srv/known hosts\" /srv/more # note\n":                           "spaced more",
		"Host a\n GlobalKnownHostsFile /srv/more\n":                                              "usual more",
		"Host a\n GlobalKnownHostsFile /srv/more\nHost b\n GlobalKnownHostsFile /srv/more\n":     "usual more",
		"GlobalKnownHostsFile none\nHost a\n GlobalKnownHostsFile /srv/more\n":                   "",
		"Host a\n GlobalKnownHostsFile /srv/more\nHost *\n GlobalKnownHostsFile none\n":          "more",
		"Match final all\n GlobalKnownHostsFile /srv/more\nHost *\n GlobalKnownHostsFile none\n": "",
		"Match final all\n GlobalKnownHostsFile /srv/more ~/mine\n":                              "more",
	} {
		files := map[string]string{clientProgram: "OpenSSH_10.0p2", clientConfig: config}
		for name, host := range map[string]string{"/etc/ssh/ssh_known_hosts": "usual", "/srv/known hosts": "spaced", "/srv/more": "more"} {
			files[name] = "@cert-authority " + host + " " + ed25519Key + "\n"
		}
		got := []string{}
		for _, authority := range clientsIn(t, files).SSHClients[0].HostAuthorities {
			got = append(got, authority.Hosts)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %q, want %q", config, got, want)
		}
	}
}

// TestCollectClientFinal: "Match final" blocks for some hosts count when nothing
// before them is for every host.
func TestCollectClientFinal(t *testing.T) {
	const late, all = "Match final host last\n  KexAlgorithms ecdh-sha2-nistp521\n", "Match final all\n  KexAlgorithms ecdh-sha2-nistp256\n"
	for config, want := range map[string]int{late: 1, late + all: 1, all + late: 0, late + "Host *\n  KexAlgorithms ecdh-sha2-nistp256\n": 0} {
		c := clientsIn(t, map[string]string{clientProgram: "OpenSSH_10.0p2", clientConfig: config}).SSHClients[0]
		if len(c.Overrides) != want {
			t.Errorf("%q: for some hosts: %+v", config, c.Overrides)
		}
	}
}

// TestCollectClientWithoutSettings: a client without a settings file has its
// defaults, and one whose file could not be read has no answer and says so.
func TestCollectClientWithoutSettings(t *testing.T) {
	c := clientsIn(t, map[string]string{clientProgram: "OpenSSH_10.0p2"}).SSHClients
	if len(c) != 1 || c[0].Path != clientConfig || c[0].KexSetting != "" || c[0].Unreadable != "" || len(c[0].HostAuthorities) != 0 {
		t.Errorf("without a file: %+v", c)
	}
	// A folder in the file's place cannot be read as a file, even by root.
	report := clientsIn(t, map[string]string{clientProgram: "OpenSSH_10.0p2", clientConfig + "/file": ""})
	if len(report.SSHClients) != 1 || report.SSHClients[0].Unreadable != clientConfig ||
		len(report.Notes) != 1 || !strings.Contains(report.Notes[0], "Could not read "+clientConfig) {
		t.Errorf("unreadable: %+v, notes %v", report.SSHClients, report.Notes)
	}
}

// TestMachineUsers: every account is listed, whoever shares its home folder.
func TestMachineUsers(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/passwd"), "# a comment:x:1:1::/no:/bin/sh\nroot:*:0:0:Charlie &:/root:/bin/sh\ntoor:*:0:0::/root:\nshort:x:1\nnobody:x:9:9::/:\nnone:x:8:8:::\n")
	want := []userHome{{"root", "/root", "0"}, {"toor", "/root", "0"}, {"nobody", "/", "9"}, {"none", "/", "8"}}
	if got := passwdUsers(root); !reflect.DeepEqual(got, want) {
		t.Errorf("users %+v", got)
	}
	if got := passwdUsers(t.TempDir()); len(got) != 0 {
		t.Errorf("without the file: %+v", got)
	}
	// A Mac's people, and Windows', are known by their home folders.
	for _, name := range []string{"ann/file", "Shared/file", "Public/file", ".localized"} {
		write(t, filepath.Join(root, "Users", name), "")
	}
	if got := homeFolders(root, "/Users"); len(got) != 1 || got[0].name != "ann" || filepath.ToSlash(got[0].home) != "/Users/ann" {
		t.Errorf("home folders %+v", got)
	}
}

// TestAuthorizedKeysByName: keys kept by user name or number are found for each
// account, and a file that accounts share is read once.
func TestAuthorizedKeysByName(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/passwd"), "root:*:0:0::/root:/bin/sh\ntoor:*:7:0::/root:/bin/sh\nftp:*:14:5::/:/bin/sh\n")
	for _, name := range []string{"root/.ssh/authorized_keys", "keys/toor", "keys/14", ".ssh/authorized_keys", "root/none"} {
		write(t, filepath.Join(root, name), ed25519Key+"\n")
	}
	for setting, want := range map[string][2]int{ // users and keys
		".ssh/authorized_keys":             {2, 2},
		"/keys/%u":                         {1, 1},
		"/keys/%U %h/.ssh/authorized_keys": {2, 3},
		"none":                             {0, 0},
		"none /keys/%u":                    {1, 1},
	} {
		a, _ := readAuthorizedKeys(root, setting, "none")
		if a.Users != want[0] || a.Keys != want[1] || a.NotRead != 0 || a.Command != "" {
			t.Errorf("%s: %+v, want users and keys %v", setting, a, want)
		}
	}
	// A folder where a file should be cannot be read, which is counted.
	write(t, filepath.Join(root, "dir/toor/file"), "")
	if a, _ := readAuthorizedKeys(root, "/dir/%u", "/usr/bin/keys"); a.NotRead != 1 || a.Command != "/usr/bin/keys" {
		t.Errorf("unreadable: %+v", a)
	}
}

func TestKeyTypeWord(t *testing.T) {
	for line, want := range map[string]string{
		"ssh-dss AAAA": "DSA", "no-pty ssh-new AAAA": "ssh-new", "ecdsa-sha2-new AAAA": "ecdsa-sha2-new",
		"sk-ssh-new AAAA": "sk-ssh-new", "some words": "not understood",
	} {
		if got := keyTypeWord(line); got != want {
			t.Errorf("%s: %s", line, got)
		}
	}
}

// TestKindsOf: the commonest kind first, and kinds as common in the order met.
func TestKindsOf(t *testing.T) {
	kinds := kindsOf([]authorizedKey{{algorithm: "A"}, {algorithm: "B"}, {algorithm: "C"}, {algorithm: "C"}},
		func(algorithm string, _ int, _ string) string { return algorithm })
	got := ""
	for _, k := range kinds {
		got += k.Key
	}
	if got != "CAB" || kinds[0].Count != 2 {
		t.Errorf("kinds %+v", kinds)
	}
}

// TestCollectServerKeys: a scan of a server counts the keys that can log in,
// reads the host certificate it names, and says where its findings are.
func TestCollectServerKeys(t *testing.T) {
	report := serversIn(t, map[string]string{
		etcConfig:                       "HostCertificate /etc/ssh/lost-cert.pub\nAuthorizedKeysFile /keys/%u\n",
		"/etc/passwd":                   "ann:x:7:7::/home/ann:/bin/sh\n",
		"/keys/ann":                     ed25519Key + "\n" + `command="x,cert-authority" ` + strings.Replace(ed25519Key, "ssh-ed25519", "ssh-new", 1) + "\ncert-authority " + ed25519Key + "\n",
		"/etc/ssh/ssh_host_ed25519_key": "",
	})
	if len(report.SSHServers) != 1 {
		t.Fatalf("servers %+v", report.SSHServers)
	}
	s := report.SSHServers[0]
	if a := s.AuthorizedKeys; a == nil || a.Keys != 3 || len(a.UserKeys) != 2 || len(a.Kinds) != 2 || len(a.Authorities) != 1 || a.Authorities[0].Line != 3 {
		t.Errorf("authorized keys %+v", s.AuthorizedKeys)
	}
	if len(s.HostCertificates) != 1 || s.HostCertificates[0].Note == "" {
		t.Errorf("host certificates %+v", s.HostCertificates)
	}
	report.SSHClients = []opensshreport.Client{{Path: clientConfig}}
	if got := append(openssh.Server{}.Paths(report), openssh.Client{}.Paths(report)...); strings.Join(got, " ") != etcConfig+" "+clientConfig {
		t.Errorf("paths %v", got)
	}
}
