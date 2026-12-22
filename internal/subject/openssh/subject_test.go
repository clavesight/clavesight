package openssh_test

// Tests of the OpenSSH client as a subject, in an outside test package
// because they use the policy, which uses the list of subjects, which
// holds this subject.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// sample is a client set to use only a classical key exchange, trusting one
// host certificate authority.
func sample() *hostreport.Report {
	return &hostreport.Report{SSHClients: []opensshreport.Client{{
		Path: "/etc/ssh/ssh_config", Program: "/usr/bin/ssh", Version: "8.7",
		KexSetting: "ecdh-sha2-nistp256", KexSetIn: "/etc/ssh/ssh_config",
		KeyExchange:  []settingreport.Algorithm{{Name: "ecdh-sha2-nistp256", Primitives: []string{"ECDH", "P-256"}}},
		CiphersSetIn: "/etc/ssh/ssh_config", CiphersSetting: "aes256-ctr",
		Ciphers: []settingreport.Algorithm{{Name: "aes256-ctr", Primitives: []string{"AES-256", "CTR"}}},
		HostAuthorities: []opensshreport.AuthorityKey{{File: "/etc/ssh/ssh_known_hosts", Hosts: "*", Kind: "RSA", Bits: 2048,
			Algorithm: settingreport.Algorithm{Name: "ssh-rsa", Primitives: []string{"RSA-2048"}}}},
		Overrides: []opensshreport.ClientOverride{},
	}}}
}

// TestJudge checks the key exchange, cipher and authority key are judged,
// OpenSSH itself is judged from its readiness part, and the summary lines
// read as they always have. (The package spells out the policy's names for
// the protocols, since it cannot import the policy: this fails if they
// stop matching.)
func TestJudge(t *testing.T) {
	report := sample()
	report.PQReadiness = readiness.Assess(list.All(), report)
	verdicts := policy.Default(list.All()).JudgeHost(report)

	if verdicts.Of(opensshreport.PartSSHClientKex, "ecdh-sha2-nistp256").Classification == "" {
		t.Errorf("the key exchange was not judged")
	}
	if verdicts.Of(opensshreport.PartSSHCipher, "aes256-ctr").Classification == "" {
		t.Errorf("the cipher was not judged")
	}
	if verdicts.Of(opensshreport.PartOpenSSHClient, "/etc/ssh/ssh_config").Classification == "" {
		t.Errorf("OpenSSH itself was not judged")
	}
	if verdicts.Of(opensshreport.PartHostCA, opensshreport.AuthorityItem("/etc/ssh/ssh_known_hosts", certinfo.KeyText("RSA", 2048, ""))).Classification == "" {
		t.Errorf("the authority key was not judged")
	}
	lines := strings.Join(append(append([]string{}, verdicts.NonCompliant...), verdicts.NotCovered...), "\n")
	for _, want := range []string{"/etc/ssh/ssh_config allows SSH client key exchange: ecdh-sha2-nistp256", "OpenSSH client 8.7 (/etc/ssh/ssh_config)"} {
		if !strings.Contains(lines, want) {
			t.Errorf("no summary line %q in:\n%s", want, lines)
		}
	}
}

// TestCountsTowardsSSH checks the client's part is in the machine's SSH
// answer, which is worked out with the libraries'.
func TestCountsTowardsSSH(t *testing.T) {
	if got := readiness.Assess(list.All(), sample()).Answer(hostreport.AnswerSSH); got != hostreport.ReadyNo {
		t.Errorf("SSH answer = %q, want %q", got, hostreport.ReadyNo)
	}
}

// TestServerParts checks the server's part, from its settings and its
// package, counts towards the SSH answer, and that settings left behind by
// a removed server do not count.
func TestServerParts(t *testing.T) {
	report := &hostreport.Report{PackageManager: "dpkg",
		Packages:   []softwarereport.Package{{Name: "openssh-server", Version: "1:10.0p1-7"}},
		SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", KexSetting: "curve25519-sha256", KexSetIn: "/etc/ssh/sshd_config"}}}
	report.PQReadiness = readiness.Assess(list.All(), report)
	if r := report.PQReadiness; r.Answer(hostreport.AnswerSSH) != hostreport.ReadyNo {
		t.Errorf("SSH %s: %+v", r.Answer(hostreport.AnswerSSH), r.Parts)
	}
	report.Packages = nil
	report.PQReadiness = readiness.Assess(list.All(), report)
	if r := report.PQReadiness; r.Answer(hostreport.AnswerSSH) != hostreport.ReadyNone {
		t.Errorf("without the package: %s", r.Answer(hostreport.AnswerSSH))
	}
}

// TestServerJudge checks sshd_config's key exchange, host key algorithm,
// cipher and host key, and OpenSSH itself, are judged with the summary
// lines the report has always had.
func TestServerJudge(t *testing.T) {
	report := &hostreport.Report{SSHServers: []opensshreport.Server{{
		Path: "/etc/ssh/sshd_config", Program: "/usr/sbin/sshd", Version: "8.7",
		KexSetting: "ecdh-sha2-nistp256", KexSetIn: "/etc/ssh/sshd_config",
		KeyExchange:       []settingreport.Algorithm{{Name: "ecdh-sha2-nistp256", Primitives: []string{"ECDH", "P-256"}}},
		HostKeyAlgorithms: []settingreport.Algorithm{{Name: "ssh-rsa", Primitives: []string{"RSA-2048"}}}, HostKeyAlgorithmsSetIn: "/etc/ssh/sshd_config",
		CiphersSetIn: "/etc/ssh/sshd_config", Ciphers: []settingreport.Algorithm{{Name: "aes256-ctr", Primitives: []string{"AES-256", "CTR"}}},
		HostKeys: []opensshreport.HostKey{{Path: "/etc/ssh/ssh_host_rsa_key", Type: "ssh-rsa", Kind: "RSA", Bits: 2048,
			Algorithm: settingreport.Algorithm{Name: "ssh-rsa", Primitives: []string{"RSA-2048"}}}},
	}}}
	report.PQReadiness = readiness.Assess(list.All(), report)
	verdicts := policy.BuiltIn(policy.Strict, list.All()).JudgeHost(report)

	for part, item := range map[string]string{
		opensshreport.PartSSHDKex: "ecdh-sha2-nistp256", opensshreport.PartSSHDHostAlgo: "ssh-rsa", opensshreport.PartSSHDCipher: "aes256-ctr",
		opensshreport.PartSSHDHostKey: "/etc/ssh/ssh_host_rsa_key", opensshreport.PartOpenSSHServer: "/etc/ssh/sshd_config",
	} {
		if verdicts.Of(part, item).Classification == "" {
			t.Errorf("%s %q was not judged", part, item)
		}
	}
	lines := strings.Join(append(append([]string{}, verdicts.NonCompliant...), verdicts.NotCovered...), "\n")
	for _, want := range []string{"/etc/ssh/sshd_config allows SSH server key exchange: ecdh-sha2-nistp256", "SSH server host key /etc/ssh/ssh_host_rsa_key: RSA 2048"} {
		if !strings.Contains(lines, want) {
			t.Errorf("no summary line %q in:\n%s", want, lines)
		}
	}
}
