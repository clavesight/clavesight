package openssh

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
)

const (
	etcConfig   = "/etc/ssh/sshd_config"
	portConfig  = "/usr/local/etc/ssh/sshd_config"
	policyFile  = "/etc/crypto-policies/back-ends/opensshserver.config"
	policyState = "/etc/crypto-policies/state/current"
	ed25519Key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
)

// serversIn collects the SSH servers of a machine with these files.
func serversIn(t *testing.T, files map[string]string) *hostreport.Report {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the places looked in are those of Linux and FreeBSD")
	}
	root := t.TempDir()
	for name, text := range files {
		write(t, filepath.Join(root, name), text)
	}
	report := &hostreport.Report{}
	Server{}.Collect(report, root, nil)
	return report
}

func algorithmNames(list []settingreport.Algorithm) string {
	names := []string{}
	for _, a := range list {
		names = append(names, a.Name)
	}
	return strings.Join(names, ",")
}

// Everything sshd_config says reaches the report, with the file it is in.
func TestCollectServer(t *testing.T) {
	report := serversIn(t, map[string]string{
		"/usr/sbin/sshd": "x\x00OpenSSH_9.9p1\x00",
		etcConfig: "Include /etc/ssh/more.conf\nKexAlgorithms +mlkem768x25519-sha256,, curve25519-sha256\nMACs hmac-sha2-256\nHostKeyAlgorithms ^rsa-sha2-512\n" +
			"HostKey /etc/ssh/a\nHostKey none\nHostCertificate none\nTrustedUserCAKeys /etc/ssh/ca\nAuthorizedKeysFile none\n",
		"/etc/ssh/more.conf": "Ciphers aes256-ctr\n",
		"/etc/ssh/a.pub":     ed25519Key, "/etc/ssh/ca": ed25519Key,
		portConfig: "KexAlgorithms -mlkem*\nHostKeyAlgorithms -ssh-ed25519*\nHostKey /etc/ssh/a\nTrustedUserCAKeys None\nCiphers -aes*\n",
	})
	if len(report.SSHServers) != 2 || len(report.Notes) != 0 {
		t.Fatalf("%+v, notes %q", report.SSHServers, report.Notes)
	}
	s := report.SSHServers[0]
	if s.Path != etcConfig || s.Program != "/usr/sbin/sshd" || s.Version != "9.9" || s.WindowsBuild || s.KexSetIn != etcConfig ||
		algorithmNames(s.KeyExchange) != "mlkem768x25519-sha256,curve25519-sha256" || len(s.KeyExchange[0].Primitives) == 0 ||
		algorithmNames(s.HostKeyAlgorithms) != "rsa-sha2-512" || s.HostKeyAlgorithmsSetIn != etcConfig {
		t.Errorf("the first server: %+v", s)
	}
	if algorithmNames(s.Ciphers) != "aes256-ctr" || s.CiphersSetIn != "/etc/ssh/more.conf" || s.CiphersSetting != "aes256-ctr" ||
		algorithmNames(s.MACs) != "hmac-sha2-256" || s.MACsSetIn != etcConfig || len(s.Files) != 2 {
		t.Errorf("ciphers and MACs: %+v", s)
	}
	if len(s.HostKeys) != 1 || s.HostKeys[0].NotOffered || len(s.HostCertificates) != 0 || len(s.UserCAKeys) != 1 || s.UserCAKeys[0].Kind != "Ed25519" || s.AuthorizedKeys == nil {
		t.Errorf("keys: %+v", s)
	}
	port := report.SSHServers[1]
	if port.Path != portConfig || port.Program != "" || port.KexSetting != "-mlkem*" || len(port.KeyExchange)+len(port.HostKeyAlgorithms)+len(port.Ciphers) != 0 ||
		len(port.HostKeys) != 1 || !port.HostKeys[0].NotOffered || len(port.UserCAKeys) != 0 {
		t.Errorf("the second server: %+v", port)
	}
	if report := serversIn(t, map[string]string{"/usr/sbin/sshd": "OpenSSH_9.9"}); len(report.SSHServers) != 0 {
		t.Errorf("a server without settings: %+v", report.SSHServers)
	}
}

// RHEL 8 gives sshd the crypto policy on its command line, where it wins over
// sshd_config, unless it is told not to. Later releases include a file.
func TestCollectServerWithPolicy(t *testing.T) {
	const own = "KexAlgorithms own-kex\nHostKeyAlgorithms own-key\nCiphers own-cipher\nMACs own-mac\n"
	const all = "CRYPTO_POLICY='-oKexAlgorithms=curve25519-sha256 -oHostKeyAlgorithms=ssh-rsa -oCiphers=aes256-ctr -oMACs=hmac-sha1'"
	for name, test := range map[string]struct {
		policy, optOut string
		want           string // the four settings
		listed         string // the key exchanges listed with the server
	}{
		"on the command line":      {policy: all, want: "curve25519-sha256 ssh-rsa aes256-ctr hmac-sha1"},
		"without ciphers and MACs": {policy: "CRYPTO_POLICY='-oKexAlgorithms=curve25519-sha256 -oHostKeyAlgorithms=ssh-rsa'", want: "curve25519-sha256 ssh-rsa own-cipher own-mac"},
		"not on the command line":  {policy: "KexAlgorithms curve25519-sha256\nCiphers aes256-ctr\n", want: "own-kex own-key own-cipher own-mac", listed: "own-kex"},
		"opted out":                {policy: all, optOut: "CRYPTO_POLICY=\n", want: "own-kex own-key own-cipher own-mac", listed: "own-kex"},
	} {
		files := map[string]string{"/usr/sbin/sshd": "OpenSSH_8.0", etcConfig: own, policyState: "DEFAULT", policyFile: test.policy, portConfig: own}
		if test.optOut != "" {
			files["/etc/sysconfig/sshd"] = test.optOut
		}
		report := serversIn(t, files)
		s := report.SSHServers[0]
		if got := strings.Join([]string{s.KexSetting, s.HostKeyAlgorithmsSetting, s.CiphersSetting, s.MACsSetting}, " "); got != test.want {
			t.Errorf("%s: %s, want %s", name, got, test.want)
		}
		setIn := etcConfig
		if test.listed == "" {
			setIn = policyFile
		}
		if algorithmNames(s.KeyExchange) != test.listed || s.KexSetIn != setIn || s.HostKeyAlgorithmsSetIn != setIn {
			t.Errorf("%s: listed %q, set in %s and %s", name, algorithmNames(s.KeyExchange), s.KexSetIn, s.HostKeyAlgorithmsSetIn)
		}
		if other := report.SSHServers[1]; other.KexSetting != "own-kex" || other.CiphersSetting != "own-cipher" || other.MACsSetting != "own-mac" {
			t.Errorf("%s: the policy reached another server: %+v", name, other)
		}
	}
}

// A part of the settings that cannot be read makes what it could hold unknown.
func TestCollectServerUnreadable(t *testing.T) {
	// A folder in a file's place cannot be read, even by root.
	report := serversIn(t, map[string]string{etcConfig: "Include /etc/ssh/more\nKexAlgorithms curve25519-sha256\n", "/etc/ssh/more/file": ""})
	if len(report.SSHServers) != 1 {
		t.Fatalf("%+v", report.SSHServers)
	}
	s := report.SSHServers[0]
	if s.Unreadable != "/etc/ssh/more" || s.HostKeysUnreadable != "/etc/ssh/more" || s.KexSetting != "" ||
		len(report.Notes) != 1 || !strings.Contains(report.Notes[0], "/etc/ssh/more") || !strings.Contains(s.AuthorizedKeys.Files, "assumed") {
		t.Errorf("%+v, notes %q", s, report.Notes)
	}
	report = serversIn(t, map[string]string{etcConfig: "KexAlgorithms curve25519-sha256\nAuthorizedKeysFile none\nInclude /etc/ssh/more\n", "/etc/ssh/more/file": ""})
	if s := report.SSHServers[0]; s.Unreadable != "" || s.HostKeysUnreadable == "" || len(report.Notes) != 0 || strings.Contains(s.AuthorizedKeys.Files, "assumed") {
		t.Errorf("found before the unreadable part: %+v, notes %q", s, report.Notes)
	}
}

// OpenSSH 10.0 accepts all of these for HostKeyAlgorithms.
func TestHostKeyOfferedOldAndExcepted(t *testing.T) {
	for _, test := range []struct {
		keyType, setting, version string
		want                      bool
	}{
		{"ssh-dss", "", "6.9", true},
		{"ssh-dss", "", "7.0", false}, // dropped from the default
		{"ssh-dss", "+ssh-rsa", "9.0", false},
		{"ssh-dss", "+ssh-dss", "9.0", true},
		{"ssh-dss", "^ssh-dss", "9.0", true},
		{"ssh-dss", "-ssh-rsa", "9.0", false},
		{"ssh-dss", "ssh-dss", "9.0", true},
		{"ssh-rsa", "", "9.9", true}, // with SHA-2
		{"ssh-ed25519", "-*,!ssh-ed25519", "10.0", true},
		{"ecdsa-sha2-nistp256", "-*,!ssh-ed25519", "10.0", false},
	} {
		if got := hostKeyOffered(test.keyType, test.setting, test.version, false); got != test.want {
			t.Errorf("%s in %q (version %s): %v", test.keyType, test.setting, test.version, got)
		}
	}
}

// A HostKey line can name the public half, when an agent has the private one.
func TestPublicHostKey(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "k.pub"), ed25519Key)
	write(t, filepath.Join(root, "bad.pub"), "nothing")
	keys := readSSHHostKeys(root, "/", []string{"/k.pub", "/k", "/bad"})
	if len(keys) != 3 || keys[0].Kind != "Ed25519" || keys[1].Kind != "Ed25519" || keys[2].Type != "" || !strings.HasPrefix(keys[2].Note, "/bad.pub holds no key") {
		t.Errorf("%+v", keys)
	}
}

// The answer for each server that is there: by its own version or its
// package's, and by the settings it was given.
func TestServerPartsByServer(t *testing.T) {
	server := func(path, program, version, kex string) opensshreport.Server {
		return opensshreport.Server{Path: path, Program: program, Version: version, KexSetting: kex}
	}
	pack := func(name, version string) softwarereport.Package {
		return softwarereport.Package{Name: name, Version: version}
	}
	windows := server("C:/sshd_config", "sshd.exe", "9.5", "")
	windows.WindowsBuild = true
	set := server(etcConfig, "/usr/sbin/sshd", "9.9", "curve25519-sha256")
	set.KexSetIn = etcConfig
	unread := server(etcConfig, "/usr/sbin/sshd", "9.9", "")
	unread.Unreadable = etcConfig
	for name, test := range map[string]struct {
		manager  string
		packages []softwarereport.Package
		server   opensshreport.Server
		want     string // the answer, "" for none
		version  string
		why      string
	}{
		"its own version":              {"rpm", []softwarereport.Package{pack("openssh-server", "8.7p1")}, server(etcConfig, "/usr/sbin/sshd", "9.9", ""), hostreport.ReadyYes, "9.9", "default"},
		"its package's":                {"rpm", []softwarereport.Package{pack("other", "1"), pack("openssh-server", "1:8.7p1")}, server(etcConfig, "", "", ""), hostreport.ReadyNo, "8.7", "9.0"},
		"the port's package":           {"pkg", []softwarereport.Package{pack("openssh-server", "8.0"), pack("openssh-portable", "10.0.p2")}, server(portConfig, "", "", ""), hostreport.ReadyYes, "10.0", "default"},
		"removed":                      {"rpm", []softwarereport.Package{pack("openssh-portable", "10.0")}, server(etcConfig, "", "", ""), "", "", ""},
		"no list of packages":          {"", nil, server(etcConfig, "", "", ""), hostreport.ReadyUnknown, "", "not known"},
		"set to classical only":        {"rpm", nil, set, hostreport.ReadyNo, "9.9", "(set in " + etcConfig + ")"},
		"Microsoft's":                  {"", nil, windows, hostreport.ReadyNo, "9.5", "Microsoft's OpenSSH"},
		"settings that cannot be read": {"rpm", nil, unread, "", "", ""},
	} {
		parts, ok := serverParts(&hostreport.Report{PackageManager: test.manager, Packages: test.packages, SSHServers: []opensshreport.Server{test.server}})
		if test.want == "" {
			if ok || len(parts) != 0 {
				t.Errorf("%s: %+v", name, parts)
			}
			continue
		}
		if !ok || len(parts) != 1 || parts[0].PostQuantum != test.want || parts[0].Version != test.version || !strings.Contains(parts[0].Why, test.why) ||
			(test.server.KexSetIn == "") == strings.Contains(parts[0].Why, "set in") || strings.HasPrefix(parts[0].Name, "Windows") != test.server.WindowsBuild {
			t.Errorf("%s: %+v", name, parts)
		}
	}
}

// Without settings to go on: the crypto policy, if the server is there, or
// else the package's version.
func TestFallbackServerParts(t *testing.T) {
	policy := func(names ...string) *cryptopolicyreport.Policy {
		p := &cryptopolicyreport.Policy{Name: "SITE"}
		for _, name := range names {
			p.SSHServerKeyExchange = append(p.SSHServerKeyExchange, allowedNames(name, "", sshreport.KeyExchangePrimitives)...)
		}
		return p
	}
	pack := func(name, version string) []softwarereport.Package {
		return []softwarereport.Package{{Name: "bash", Version: "5"}, {Name: name, Version: version}}
	}
	for name, test := range map[string]struct {
		report hostreport.Report
		want   string
		why    string
	}{
		"a policy that allows it":     {hostreport.Report{CryptoPolicy: policy("curve25519-sha256", "mlkem768x25519-sha256")}, hostreport.ReadyYes, "SITE allows mlkem768x25519-sha256"},
		"a policy that does not":      {hostreport.Report{CryptoPolicy: policy("curve25519-sha256"), PackageManager: "rpm", Packages: pack("openssh-server", "9.9")}, hostreport.ReadyNo, "allows no post-quantum"},
		"a policy and no server":      {hostreport.Report{CryptoPolicy: policy("mlkem768x25519-sha256"), PackageManager: "rpm", Packages: pack("openssh", "9.9")}, "", ""},
		"a policy that sets no list":  {hostreport.Report{CryptoPolicy: policy(), PackageManager: "rpm", Packages: pack("openssh-server", "8.0p1")}, hostreport.ReadyNo, "only from OpenSSH 9.0"},
		"a new package":               {hostreport.Report{PackageManager: "dpkg", Packages: pack("openssh-server", "1:9.0p1")}, hostreport.ReadyYes, "by default from OpenSSH 9.0"},
		"FreeBSD's port":              {hostreport.Report{PackageManager: "pkg", Packages: pack("openssh-portable", "10.0.p2,1")}, hostreport.ReadyYes, "by default"},
		"a version that says nothing": {hostreport.Report{PackageManager: "dpkg", Packages: pack("openssh-server", "git")}, hostreport.ReadyUnknown, "not known"},
	} {
		parts := fallbackServerParts(&test.report)
		if test.want == "" {
			if len(parts) != 0 {
				t.Errorf("%s: %+v", name, parts)
			}
			continue
		}
		if len(parts) != 1 || parts[0].PostQuantum != test.want || !strings.Contains(parts[0].Why, test.why) || !strings.Contains(parts[0].Why+parts[0].What, "OpenSSH") {
			t.Errorf("%s: %+v", name, parts)
			continue
		}
		if ready := test.want == hostreport.ReadyYes; ready && test.report.CryptoPolicy != nil && !slices.Contains(parts[0].RestsOn, "ML-KEM-768") {
			t.Errorf("%s rests on %q", name, parts[0].RestsOn)
		}
	}
}

// The machine's properties in the CBOM say what each server and client is set to.
func TestMachineProperties(t *testing.T) {
	report := &hostreport.Report{
		SSHServers: []opensshreport.Server{
			{Path: "a", Version: "9.9", KexSetting: "k", KexSetIn: "f1", HostKeyAlgorithmsSetting: "h", HostKeyAlgorithmsSetIn: "f2",
				CiphersSetting: "c", CiphersSetIn: "f3", MACsSetting: "m", MACsSetIn: "f4"},
			{Path: "b"}, {Path: "c", Unreadable: "f5"}},
		SSHClients: []opensshreport.Client{
			{Path: "a", Version: "9.9", KexSetting: "k", KexSetIn: "f1", CiphersSetting: "c", CiphersSetIn: "f3", MACsSetting: "m", MACsSetIn: "f4",
				Overrides: make([]opensshreport.ClientOverride, 2)},
			{Path: "b"}, {Path: "c", Unreadable: "f5"}},
	}
	got := []string{}
	for _, p := range append(Server{}.MachineProperties(report), Client{}.MachineProperties(report)...) {
		got = append(got, strings.TrimPrefix(p.Name, "clavesight:ssh-")+" "+p.Value)
	}
	want := []string{
		"server-config a: KexAlgorithms k (set in f1); OpenSSH 9.9; HostKeyAlgorithms h (set in f2); Ciphers c (set in f3); MACs m (set in f4)",
		"server-config b: KexAlgorithms not set (sshd's default)", "server-config c: not known, could not read f5",
		"client-config a: KexAlgorithms k (set in f1); OpenSSH 9.9; Ciphers c (set in f3); MACs m (set in f4); 2 settings for some hosts",
		"client-config b: KexAlgorithms not set (ssh's default)", "client-config c: not known, could not read f5",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The wording and what an answer rests on, for each way it is come to.
func TestKexAnswerSaysWhy(t *testing.T) {
	for _, test := range []struct{ setting, version, why, restsOn string }{
		{"curve25519-sha256,mlkem768x25519-sha256", "", "`KexAlgorithms` allows mlkem768x25519-sha256", "ML-KEM-768"},
		{"mlkem768x25519-sha256,mlkem768nistp256-sha256", "", "`KexAlgorithms` allows mlkem768x25519-sha256, mlkem768nistp256-sha256", "ML-KEM-768"},
		{"curve25519-sha256", "", "`KexAlgorithms` lists no post-quantum key exchange", ""},
		{"-*", "9.9", "`KexAlgorithms` removes every post-quantum key exchange", ""},
		{"-*", "8.0", "post-quantum key exchange on by default only from OpenSSH 9.0", ""},
		{"+curve25519-sha256", "8.0", "post-quantum key exchange on by default only from OpenSSH 9.0", ""},
		{"-*,!mlkem768x25519-sha256", "10.0", "sshd's default key exchanges include mlkem768x25519-sha256", "ML-KEM-768"},
	} {
		if _, why, restsOn := kexAnswer(test.setting, test.version); why != test.why || strings.Join(restsOn, ",") != test.restsOn {
			t.Errorf("%q, version %q: %q, resting on %q", test.setting, test.version, why, restsOn)
		}
	}
}
