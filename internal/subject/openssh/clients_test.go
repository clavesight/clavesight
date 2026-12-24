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
		clientConfig: "Host old\n  KexAlgorithms ecdh-sha2-nistp256\nHost *\n  KexAlgorithms mlkem768x25519-sha256\n  Ciphers aes256-ctr\n  MACs hmac-sha2-256\n" +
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
	// ssh takes the first value, so what follows the one for every host does
	// nothing.
	if want := []opensshreport.ClientOverride{{File: clientConfig, Condition: "Host old", Value: "ecdh-sha2-nistp256"}}; !reflect.DeepEqual(c.Overrides, want) {
		t.Errorf("for some hosts: %+v", c.Overrides)
	}
	if len(c.HostAuthorities) != 2 || c.HostAuthorities[0].Hosts != "*.one.example" || c.HostAuthorities[1].Hosts != "*.two.example" {
		t.Errorf("authorities %+v", c.HostAuthorities)
	}
}

// GlobalKnownHostsFile takes the place of the usual files, if it is for every host.
func TestGlobalKnownHostsFile(t *testing.T) {
	for config, want := range map[string]string{
		"": "usual",
		"GlobalKnownHostsFile \"/srv/known hosts\" /srv/more # note\n":                           "spaced more",
		"Host a\n GlobalKnownHostsFile /srv/more\n":                                              "usual",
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

// TestClientPartsWording: the reason speaks of ssh, not sshd, and says where the
// setting is and how many others are for some hosts only.
func TestClientPartsWording(t *testing.T) {
	two := []opensshreport.ClientOverride{{Value: "a"}, {Value: "b"}}
	report := &hostreport.Report{SSHClients: []opensshreport.Client{
		{Version: "10.0", Overrides: two},
		{Version: "10.0", KexSetting: "ecdh-sha2-nistp256", KexSetIn: clientConfig},
		{Version: "9.5", WindowsBuild: true}}}
	parts := clientParts(report)
	if len(parts) != 3 {
		t.Fatalf("parts %+v", parts)
	}
	if why := parts[0].Why; !strings.HasPrefix(why, "ssh's default") || !strings.Contains(why, "2 other settings apply only to some hosts") || strings.Contains(why, "set in") {
		t.Errorf("why %q", why)
	}
	if why := parts[1].Why; !strings.HasSuffix(why, " (set in "+clientConfig+")") {
		t.Errorf("why %q", why)
	}
	if parts[0].Name != "OpenSSH client" || parts[2].Name != "Windows OpenSSH client" || parts[2].PostQuantum != hostreport.ReadyNo {
		t.Errorf("parts %+v", parts)
	}
}

// TestOverrideAnswer: what the hosts of a block get, which with "+", "-" and "^"
// depends on ssh's own list.
func TestOverrideAnswer(t *testing.T) {
	const offered, none, unknown = "post-quantum key exchange offered", "no post-quantum key exchange", "not known, as ssh's version is not"
	for _, test := range []struct {
		client        opensshreport.Client
		setting, want string
	}{
		{opensshreport.Client{Version: "10.0"}, "-mlkem*,sntrup*", none},
		{opensshreport.Client{Version: "10.0"}, "-mlkem768x25519-sha256", offered},
		{opensshreport.Client{Version: "10.0"}, "+ecdh-sha2-nistp256", offered},
		{opensshreport.Client{Version: "8.0"}, "+ecdh-sha2-nistp256", none},
		{opensshreport.Client{Version: "9.5", WindowsBuild: true}, "+ecdh-sha2-nistp256", none},
		{opensshreport.Client{}, "+ecdh-sha2-nistp256", unknown},
		{opensshreport.Client{}, "mlkem*", offered},
	} {
		if got := overrideAnswer(test.client, test.setting); got != test.want {
			t.Errorf("%s with %q: %s, want %s", test.client.Version, test.setting, got, test.want)
		}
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
	if got := append(Server{}.Paths(report), Client{}.Paths(report)...); strings.Join(got, " ") != etcConfig+" "+clientConfig {
		t.Errorf("paths %v", got)
	}
}

// TestPrimitivesOf: a program is judged by its own SSH answer, and by the key
// exchanges themselves when the policy file does not trust those.
func TestPrimitivesOf(t *testing.T) {
	report := &hostreport.Report{PQReadiness: &hostreport.PQReadiness{Parts: []hostreport.PQPart{
		{Protocol: hostreport.AnswerTLS, Path: "/a", PostQuantum: hostreport.ReadyNo},
		{Protocol: hostreport.AnswerSSH, Path: "/b", PostQuantum: hostreport.ReadyNo},
		{Protocol: hostreport.AnswerSSH, Path: "/a", PostQuantum: hostreport.ReadyYes},
		{Protocol: hostreport.AnswerSSH, Path: "/c", PostQuantum: hostreport.ReadyYes, NotTrusted: true, RestsOn: []string{"sntrup761"}},
		{Protocol: hostreport.AnswerSSH, Path: "/d", PostQuantum: hostreport.ReadyUnknown}}}}
	for path, want := range map[string]string{"/a": "pq", "/b": "none", "/c": "sntrup761", "/d": "", "/e": ""} {
		if got := strings.Join(primitivesOf(report, path, "pq", "none"), ","); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	if got := primitivesOf(&hostreport.Report{}, "/a", "pq", "none"); got != nil {
		t.Errorf("without answers: %v", got)
	}
}
