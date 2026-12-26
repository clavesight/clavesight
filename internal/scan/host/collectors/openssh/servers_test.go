package openssh

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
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

// A second sshd that was told of its settings file is a server of its own. What the file
// includes and the host keys, if it names none, are in the usual folder.
func TestCollectNamedServer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the names are read on Linux and FreeBSD")
	}
	root := t.TempDir()
	for name, text := range map[string]string{
		"/usr/sbin/sshd": "x\x00OpenSSH_9.9p1\x00", "/usr/local/sbin/sshd": "x\x00OpenSSH_10.0p2\x00",
		etcConfig: "KexAlgorithms mlkem768x25519-sha256\n",
		"/s/two":  "Include sshd.d/*.conf\nKexAlgorithms curve25519-sha256\n", "/s/port": "Port 23\n",
		"/s/sshd.d/a.conf": "Ciphers aes128-ctr\n", "/etc/ssh/sshd.d/a.conf": "Ciphers aes256-ctr\n",
		"/etc/ssh/ssh_host_ed25519_key.pub": ed25519Key, "/s/ssh_host_rsa_key.pub": ed25519Key,
	} {
		write(t, filepath.Join(root, name), text)
	}
	start := func(program, file string) serviceconf.NamedStart {
		return serviceconf.NamedStart{Program: program, Files: []string{file}}
	}
	report := &hostreport.Report{}
	collectServers(report, root, []serviceconf.NamedStart{start("/usr/sbin/sshd", etcConfig), start("/usr/sbin/sshd", "/s/two"),
		start("/usr/sbin/sshd", "/s/gone"), start("/usr/local/sbin/sshd", "/s/port"), start("/usr/local/sbin/sshd", "/s/two")})
	got := []string{}
	for _, s := range report.SSHServers {
		keys := []string{}
		for _, key := range s.HostKeys {
			keys = append(keys, key.Path)
		}
		got = append(got, strings.Join([]string{s.Path, s.Program, s.Version, s.KexSetting, s.CiphersSetting, strings.Join(keys, ",")}, " "))
	}
	want := []string{
		"/etc/ssh/sshd_config /usr/sbin/sshd 9.9 mlkem768x25519-sha256  /etc/ssh/ssh_host_ed25519_key",
		"/s/two /usr/sbin/sshd 9.9 curve25519-sha256 aes256-ctr /etc/ssh/ssh_host_ed25519_key",
		"/s/port /usr/local/sbin/sshd 10.0   ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for _, s := range report.SSHServers[1:] {
		if s.Starts != "" {
			t.Errorf("%s: how the machine starts sshd is for the usual file: %q", s.Path, s.Starts)
		}
	}
}

// What sshd was given on its command line comes before what its file says.
func TestCollectServerWithOptions(t *testing.T) {
	const cryptoPolicy = "CRYPTO_POLICY='-oKexAlgorithms=curve25519-sha256 -oHostKeyAlgorithms=ssh-rsa -oCiphers=aes256-ctr -oMACs=hmac-sha1'"
	type options = []serviceconf.Given
	kex := options{{Name: "kexalgorithms", Value: "own-kex"}, {Name: "ciphers", Value: "own-cipher"}, {Name: "hostkey", Value: "/k"}}
	for name, test := range map[string]struct {
		policy string
		starts []options
		want   string
		notes  int
	}{
		"options":          {"", []options{kex}, "own-kex the command line, own-cipher the command line, file-mac /etc/ssh/sshd_config, /k /f", 0},
		"two that agree":   {"", []options{kex, kex}, "own-kex the command line, own-cipher the command line, file-mac /etc/ssh/sshd_config, /k /f", 0},
		"two that do not":  {"", []options{kex, {}}, "file-kex /etc/ssh/sshd_config, file-cipher /etc/ssh/sshd_config, file-mac /etc/ssh/sshd_config, /f", 1},
		"none":             {"", []options{{}}, "file-kex /etc/ssh/sshd_config, file-cipher /etc/ssh/sshd_config, file-mac /etc/ssh/sshd_config, /f", 0},
		"RHEL 8":           {cryptoPolicy, []options{{{Name: "kexalgorithms", Value: "curve25519-sha256"}, {Name: "ciphers", Value: "aes256-ctr"}}}, "curve25519-sha256 " + policyFile + ", aes256-ctr " + policyFile + ", hmac-sha1 " + policyFile + ", /f", 0},
		"RHEL 8 with more": {cryptoPolicy, []options{append(slices.Clone(kex), serviceconf.Given{Name: "ciphers", Value: "aes256-ctr"})}, "own-kex the command line, own-cipher the command line, hmac-sha1 " + policyFile + ", /k /f", 0},
	} {
		if runtime.GOOS == "windows" {
			t.Skip("the options are read on Linux and FreeBSD")
		}
		root := t.TempDir()
		write(t, filepath.Join(root, "/usr/sbin/sshd"), "OpenSSH_8.0p1")
		write(t, filepath.Join(root, etcConfig), "KexAlgorithms file-kex\nCiphers file-cipher\nMACs file-mac\nHostKey /f\n")
		if test.policy != "" {
			write(t, filepath.Join(root, policyFile), test.policy)
			write(t, filepath.Join(root, policyState), "DEFAULT\n")
		}
		write(t, filepath.Join(root, "/k.pub"), ed25519Key)
		write(t, filepath.Join(root, "/f.pub"), ed25519Key)
		starts := []serviceconf.NamedStart{}
		for _, given := range test.starts {
			starts = append(starts, serviceconf.NamedStart{Program: "/usr/sbin/sshd", Given: given})
		}
		report := &hostreport.Report{}
		collectServers(report, root, starts)
		s := report.SSHServers[0]
		got := s.KexSetting + " " + s.KexSetIn + ", " + s.CiphersSetting + " " + s.CiphersSetIn + ", " + s.MACsSetting + " " + s.MACsSetIn + ","
		for _, key := range s.HostKeys {
			got += " " + key.Path
		}
		if got != test.want || len(report.Notes) != test.notes || !slices.Equal(s.Files, []string{etcConfig}) {
			t.Errorf("%s: got  %s, notes %q, files %q\nwant %s", name, got, report.Notes, s.Files, test.want)
		}
	}
}

// RHEL 8 gives sshd the crypto policy on its command line, where it wins over
// sshd_config, unless it is told not to. Later releases include a file.
func TestCollectServerWithPolicy(t *testing.T) {
	const own = "KexAlgorithms own-kex\nHostKeyAlgorithms own-key\nCiphers own-cipher\nMACs own-mac\nCASignatureAlgorithms own-ca\n"
	const all = "CRYPTO_POLICY='-oKexAlgorithms=curve25519-sha256 -oHostKeyAlgorithms=ssh-rsa -oCiphers=aes256-ctr -oMACs=hmac-sha1 " +
		"-oPubkeyAcceptedKeyTypes=ssh-ed25519,rsa-sha2-256 -oCASignatureAlgorithms=ssh-ed25519'"
	for name, test := range map[string]struct {
		policy, optOut string
		want           string // the four settings
		listed         string // the key exchanges listed with the server
		signatures     string // the lists of signature algorithms
	}{
		"on the command line": {policy: all, want: "curve25519-sha256 ssh-rsa aes256-ctr hmac-sha1",
			signatures: "PubkeyAcceptedAlgorithms=ssh-ed25519,rsa-sha2-256 CASignatureAlgorithms=ssh-ed25519"},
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
		signatures := []string{}
		for _, setting := range s.SignatureSettings {
			signatures = append(signatures, setting.Name+"="+algorithmNames(setting.Algorithms))
		}
		if test.signatures == "" {
			test.signatures = "CASignatureAlgorithms=own-ca"
		}
		if got := strings.Join(signatures, " "); got != test.signatures {
			t.Errorf("%s: signatures %s, want %s", name, got, test.signatures)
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
	report = serversIn(t, map[string]string{etcConfig: "KexAlgorithms curve25519-sha256\nAuthorizedKeysFile none\nPubkeyAuthentication no\nAuthenticationMethods password\nInclude /etc/ssh/more\n", "/etc/ssh/more/file": ""})
	if s := report.SSHServers[0]; s.Unreadable != "" || s.HostKeysUnreadable == "" || len(report.Notes) != 0 || strings.Contains(s.AuthorizedKeys.Files, "assumed") {
		t.Errorf("found before the unreadable part: %+v, notes %q", s, report.Notes)
	}
	// What is not read could let some people log in with a key.
	if s := report.SSHServers[0]; s.PubkeyAuthentication != "" || s.AuthenticationMethods != "" || s.LoginKeysRefusedBy() != "" {
		t.Errorf("login keys refused, though not every file was read: %+v", s)
	}
	report = serversIn(t, map[string]string{etcConfig: "PubkeyAuthentication no\n"})
	if s := report.SSHServers[0]; s.LoginKeysRefusedBy() != "`PubkeyAuthentication`" || s.PubkeyAuthenticationSetIn != etcConfig {
		t.Errorf("login keys not refused: %+v", s)
	}
	report = serversIn(t, map[string]string{etcConfig: "AuthenticationMethods password\nMatch User a\nAuthenticationMethods publickey\n"})
	if s := report.SSHServers[0]; s.AuthenticationMethods != "password" || s.AuthenticationMethodsSetIn != etcConfig || !s.AuthenticationMethodsForSome || s.LoginKeysRefusedBy() != "" {
		t.Errorf("login keys for some: %+v", s)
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
		{"ssh-mldsa44-ed25519", "", "10.5", false},
		{"ssh-mldsa44-ed25519", "", "10.6", true},
		{"ssh-mldsa44-ed25519", "", "", true},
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
