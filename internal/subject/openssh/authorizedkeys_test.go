package openssh_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/subject/openssh"
)

// authorizedLine writes a key as an authorized_keys line.
func authorizedLine(t *testing.T, key any, options, comment string) string {
	t.Helper()
	public, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))) + " " + comment
	if options != "" {
		line = options + " " + line
	}
	return line + "\n"
}

func TestAuthorizedKeys(t *testing.T) {
	root := t.TempDir()
	put := func(path, content string) {
		os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755)
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n"+
		"alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\ncarol:x:1002:1002::/home/carol:/bin/bash\n")

	rsa1, _ := rsa.GenerateKey(rand.Reader, 1024)
	rsa2, _ := rsa.GenerateKey(rand.Reader, 1024)
	edPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	put("home/alice/.ssh/authorized_keys", authorizedLine(t, &rsa1.PublicKey, "", "alice@old-laptop")+
		"# a comment line\n"+
		authorizedLine(t, edPublic, `command="/usr/bin/backup",no-pty`, "alice@new-laptop")+
		authorizedLine(t, &rsa2.PublicKey, "", "alice@older-laptop"))
	// DSA, written by hand (Go's ssh package no longer makes DSA keys):
	// "ssh-dss" and the numbers p, q, g and y, which need not be real.
	blob := ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{"ssh-dss", big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(8)})
	put("etc/ssh/keys/bob", "ssh-dss "+base64.StdEncoding.EncodeToString(blob)+" bob@1999\n")
	caPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	put("home/carol/.ssh/authorized_keys", authorizedLine(t, caPublic, `cert-authority,principals="carol"`, "company CA")+
		"not a key at all\n")

	a := openssh.ReadAuthorizedKeys(root, ".ssh/authorized_keys /etc/ssh/keys/%u", "", true)
	report := &hostreport.Report{SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", AuthorizedKeys: a}}}
	report.Verdicts = policy.BuiltIn(policy.Strict, list.All()).JudgeHost(report)

	if a.Users != 3 || a.Keys != 6 {
		t.Errorf("users %d, keys %d", a.Users, a.Keys)
	}
	got := []string{}
	for _, p := range a.PoorKeys(report.Verdicts) {
		got = append(got, fmt.Sprint(p.User, "|", p.Key, "|", filepath.ToSlash(p.File), "|", p.Lines))
	}
	want := []string{
		"alice|RSA 1024 bits|/home/alice/.ssh/authorized_keys|[1 4]",
		"bob|DSA|/etc/ssh/keys/bob|[1]",
		"carol|not understood|/home/carol/.ssh/authorized_keys|[2]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("poor keys:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Every key is recorded, so that another policy can find its own poor
	// ones; the report no longer writes "poor".
	if len(a.UserKeys) <= len(a.PoorKeys(report.Verdicts)) || a.Poor != nil {
		t.Errorf("user keys %+v, poor %+v", a.UserKeys, a.Poor)
	}
	// A result saved by an earlier version has only the poor ones.
	old := &opensshreport.AuthorizedKeys{Poor: a.PoorKeys(report.Verdicts)}
	if got := old.PoorKeys(report.Verdicts); len(got) != len(old.Poor) {
		t.Errorf("poor keys of an earlier result: %+v", got)
	}
	if len(a.Authorities) != 1 || a.Authorities[0].User != "carol" || a.Authorities[0].Key != "Ed25519" ||
		class(report, opensshreport.PartAuthorizedAuthority, a.Authorities[0].Key) != policy.NonCompliant {
		t.Errorf("authorities: %+v", a.Authorities)
	}
	kinds := map[string]int{}
	for _, k := range a.Kinds {
		kinds[k.Key] = k.Count
	}
	if kinds["RSA 1024 bits"] != 2 || kinds["Ed25519"] != 1 || kinds["DSA"] != 1 || len(a.Kinds) != 4 {
		t.Errorf("kinds: %+v", a.Kinds)
	}
	// The Ed25519 key is quantum-vulnerable only: not a finding.
	for _, line := range report.Verdicts.NonCompliant {
		if strings.Contains(line, "alice") && strings.Contains(line, "Ed25519") {
			t.Errorf("an Ed25519 key should not be a finding: %s", line)
		}
	}

	// A user's file that cannot be read is counted (not as root, which
	// can read anything, nor on Windows, where Chmod cannot take the right
	// to read away).
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		os.Chmod(filepath.Join(root, "home/alice/.ssh/authorized_keys"), 0)
		if a := openssh.ReadAuthorizedKeys(root, "", "", false); a.NotRead != 1 {
			t.Errorf("not read: %d", a.NotRead)
		}
	}
	if a := openssh.ReadAuthorizedKeys(root, "none", "/usr/bin/fetch-keys %u", false); a.Keys != 0 || a.Command != "/usr/bin/fetch-keys %u" {
		t.Errorf("AuthorizedKeysFile none: %+v", a)
	}
}

// A name with a space in it is written in quotes.
func TestAuthorizedKeysFileInQuotes(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{"etc/passwd": "bob:x:1000:1000::/home/bob:/bin/sh\n", "srv/key files/bob": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"} {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if a := openssh.ReadAuthorizedKeys(root, `"/srv/key files/%u" .ssh/none`, "", false); a.Keys != 1 || a.Users != 1 {
		t.Errorf("got %+v", a)
	}
}

func TestIsPoorKey(t *testing.T) {
	p := policy.Default(list.All())
	for _, c := range []struct {
		algorithm string
		bits      int
		poor      bool
	}{{"RSA", 1024, true}, {"RSA", 2048, false}, {"RSA", 4096, false}, {"Ed25519", 256, false}, {"DSA", 1024, true}, {"unknown", 0, true}} {
		verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseEndEntity, "key", certinfo.KeyPrimitives(c.algorithm, c.bits, ""))
		if got := openssh.IsPoorKey(verdict); got != c.poor {
			t.Errorf("%s %d: poor %v (%s: %s)", c.algorithm, c.bits, got, verdict.Classification, verdict.Reason())
		}
	}
}

// class is the classification the policy gave an item.
func class(report *hostreport.Report, part, item string) string {
	return report.Verdicts.Of(part, item).Classification
}
