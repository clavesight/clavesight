package openssh_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/subject/openssh"
)

// mldsaKey is a public key made by OpenSSH 10.6p2 (ssh-keygen -t
// mldsa44-ed25519): Go's ssh package does not read this type.
const mldsaKey = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAIRAF3APFOLQf0/8aZJ7TVuJuW2BVZak4p7WlAq8PDO7aWowB4dc9D4/RM1Y0FGOiZarF+SNEW4zXpo4AZRZ00vIIg9F65PWpc2+6LnH0GpzwFUIOss30E2PRa6CoDFAEAfPmYKGD55BJtYW66zeImOPodu3xfO4YHlNtYRiVcahC4pq5lBg8lW9syw6BEtSh2607sm36a1ryyzm0EbbNdkh/FZzqJD6LRbLN2jyDct6oWqxH+MnMh6TbsJxnDN7jn/nxRjqJftfE2j5oZsgY3wjfQfT26s5qpRJT8LMh1ON/iqCn0GNJDdJ+pUiLphj+0NmHLuHWpw3LNyK1QliWGxG853JOhFoxeIn7Grjb3miiJYxwqJ9Db16X5UQ94ii6+A0vpgy3F5xPHn3WLYsr6PFvcSTztugqZ4YJuyaTnscDDY6CeFgC2HvBRZ7tAywuRRcpAhgwkZueQ/B6tCu18aBQb1f7fgoflQIw/aaHemkteN8kVhVlXNlVlaXQ0ujp6R+mvmGwJPiZ+ccGZMWw1o270Ax6guvpSy+Bb64mRK3SYw12j8GjdjMyGUcNMWeufd8HEsbP3QulJ08F7zkGR4IJ8H1ZEs+1xk/KpfieHt/PHdvcy2mrSAjJi6E/PQWbYeFixBf82mKtBMGuswj4rewNWiTOo38AlCExBK2jjmKPnItfW6gpRI3UlS4TKxwnmOHGEwaehAcHb7ly902sK1+aBpH45HSxPMplMVwt3YDP01aDOWsBGPDBibTnV/m8z/6Hg2Am6ZZQSjpRrqKxybDM4ixRwJUD+NkJ04qOUGMT0GcTYLZwCcqY3JVHLsnD0HxQ3t7w4mBzrGxIfxVaiusprWky/IyzA9NwQeQ0YCy+cLerpxx/JLpbZv3iz7WsfjVG4mG+Aput0TCRLX+00Kc92d9zHSRBu21M7CPsFv2nsAQpwQgos/f0F0BcB8E4tMk8ikm7CVsFO6CYGtv6y/vxkreCkQ2h6YxuWHCyBo6dazU/SbD7RzDQQZ/5l7iwMKnixjr6xeQgfu73O5/fZIjkhh3MPfBu3RBbCe8lzzFTof6TEmcHlFhVB+/hVi++eH+gl+XO02QLIieqjsvfSfW+rDQM7V+Uu3gz5/5u9Vk7xp1uQORk7pkm22/Lr3KI2CDA/2eMt2rbusZ+VQtsrVnh+ntGvtjkeMrbPatLtKgjRoYD4v+c7WxS8jiuXhv+gcryb/qXVpSI6NRevU6Ob5j2FlwcpfWHEht+AJiPLqX3K0Dus+B9xFaSSjR9PnYzq+YaGKZiw2ENBFNFofb9bP6+8pVfwf8q9owHZ121TiXqDWOlSZ3OW5qFzQ6WTs9LPd+p4vhZZYKRn5nrmIABvbDdUwe8wVDazcN6xBj9OVF/N+RU/L5yBYxt5Kjm7jVm8NTv6M9faDF63pdt6we7rLMCiA69b+Uvkw2vB5GpA8nD7T7+h8qkBa6Vop6w/uJFfdRNf26+lbIfBdLdCeIvHEE4B7Khz5yj5cAFsQHOZ9FC/POUek0D3p1qNL3el/0jLmPm6k4eNMBd7h2B8LBwbiEBXM5GIVxpcEAprk8Z3XE/QinnXVB3ekmxsWKjBtp3xOY6QcaRj+ePrk7wIyjow4pfSEt7Tz64WTTeUnAHO6bmWhpRP0+qYlwYd5pcDH37cb9GWsimKgEamkfrizBmAhnF4oFBBlVRYABM+7u0ah6tXp9IxG43/aeVQwESjFMm+AUkJTZbPP5YYiawPj4faBD9riRE0Moc9+04LsP9ki68JuNP4ZU1ePF5gHsTy9Ex clavesight-test\n"

// TestAuthorizedMLDSAKey: the post-quantum key type is counted by its own
// name, is not a poor key, and as a cert-authority line is an authority.
func TestAuthorizedMLDSAKey(t *testing.T) {
	root := t.TempDir()
	write := func(path, content string) {
		os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755)
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/passwd", "dave:x:1000:1000::/home/dave:/bin/bash\n")
	write("home/dave/.ssh/authorized_keys", strings.TrimSpace(mldsaKey)+"\n"+
		"cert-authority,principals=\"dave\" "+strings.TrimSpace(mldsaKey)+"\n")

	a := openssh.ReadAuthorizedKeys(root, ".ssh/authorized_keys", "", true)
	report := &hostreport.Report{SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config", AuthorizedKeys: a}}}
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)

	if a.Keys != 2 || len(a.Kinds) != 1 || a.Kinds[0].Key != "ML-DSA-44+Ed25519" || a.Kinds[0].Count != 1 {
		t.Errorf("keys %d, kinds %+v", a.Keys, a.Kinds)
	}
	if got := a.PoorKeys(report.Verdicts); len(got) != 0 {
		t.Errorf("a post-quantum key is not poor: %+v", got)
	}
	if len(a.Authorities) != 1 || a.Authorities[0].Key != "ML-DSA-44+Ed25519" {
		t.Errorf("authorities: %+v", a.Authorities)
	}
}

// TestUsersByKind: a user with several keys of a kind counts once.
func TestUsersByKind(t *testing.T) {
	a := &opensshreport.AuthorizedKeys{UserKeys: []opensshreport.UserKey{{User: "a", Key: "Ed25519"}, {User: "a", Key: "Ed25519"},
		{User: "b", Key: "Ed25519"}, {User: "b", Key: "DSA"}}}
	got := openssh.UsersByKind(a)
	if got["Ed25519"] != 2 || got["DSA"] != 1 || len(got) != 2 {
		t.Errorf("users by kind: %v", got)
	}
}

// TestPartTitleNamesTheServerOnlyWhenThereAreSeveral.
func TestPartTitleNamesTheServerOnlyWhenThereAreSeveral(t *testing.T) {
	one := &hostreport.Report{SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config"}}}
	if got := openssh.PartTitle(one, one.SSHServers[0], "Host keys"); got != "Host keys" {
		t.Errorf("one server: %q", got)
	}
	two := &hostreport.Report{SSHServers: []opensshreport.Server{{Path: "/etc/ssh/sshd_config"}, {Path: "/opt/ssh/sshd_config"}}}
	if got := openssh.PartTitle(two, two.SSHServers[1], "Host keys"); got != "Host keys (/opt/ssh/sshd_config)" {
		t.Errorf("two servers: %q", got)
	}
}
