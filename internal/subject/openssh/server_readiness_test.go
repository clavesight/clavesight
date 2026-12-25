package openssh

import (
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
			p.SSHServerKeyExchange = append(p.SSHServerKeyExchange, settingreport.Algorithm{Name: name, Primitives: sshreport.KeyExchangePrimitives(name)})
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
				SignatureSettings: []opensshreport.SignatureSetting{{Name: "PubkeyAcceptedAlgorithms", Setting: "p", SetIn: "f6"}, {Name: "CASignatureAlgorithms", ForSome: true}},
				CiphersSetting:    "c", CiphersSetIn: "f3", MACsSetting: "m", MACsSetIn: "f4"},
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
		"server-config a: KexAlgorithms k (set in f1); OpenSSH 9.9; HostKeyAlgorithms h (set in f2); PubkeyAcceptedAlgorithms p (set in f6); Ciphers c (set in f3); MACs m (set in f4)",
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
