package openssh

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
)

func hostKeyOf(kind, keyType string) opensshreport.HostKey {
	return opensshreport.HostKey{Path: "/etc/ssh/key", Kind: kind, Type: keyType,
		Algorithm: settingreport.Algorithm{Name: keyType, Primitives: sshreport.HostKeyAlgorithmPrimitives(keyType)}}
}

// TestHostKeysAnswer: one post-quantum key that is offered is enough, whatever
// classical ones are beside it.
func TestHostKeysAnswer(t *testing.T) {
	pq, classical := hostKeyOf(sshkey.CompositeName, sshkey.MLDSA44Ed25519), hostKeyOf("Ed25519", "ssh-ed25519")
	held, unread := pq, opensshreport.HostKey{Path: "/etc/ssh/key", Note: "no .pub file"}
	held.NotOffered = true
	distrust := judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-DSA", Reason: "a test"}})
	for name, test := range map[string]struct {
		trust      judgement.Trust
		keys       []opensshreport.HostKey
		unreadable string
		want, why  string
	}{
		"post-quantum alone":        {keys: []opensshreport.HostKey{pq}, want: hostreport.ReadyYes, why: sshkey.CompositeName},
		"both":                      {keys: []opensshreport.HostKey{classical, pq}, want: hostreport.ReadyYes, why: sshkey.CompositeName},
		"both, and one not read":    {keys: []opensshreport.HostKey{unread, pq}, unreadable: "/x", want: hostreport.ReadyYes, why: sshkey.CompositeName},
		"classical, each kind once": {keys: []opensshreport.HostKey{classical, classical}, want: hostreport.ReadyNo, why: "only classical: Ed25519"},
		"not offered":               {keys: []opensshreport.HostKey{held, classical}, want: hostreport.ReadyNo, why: "`HostKeyAlgorithms` leaves out"},
		"one not read":              {keys: []opensshreport.HostKey{classical, unread}, want: hostreport.ReadyUnknown, why: "/etc/ssh/key.pub"},
		"settings not read":         {unreadable: "/etc/ssh/more", want: hostreport.ReadyUnknown, why: "/etc/ssh/more"},
		"not trusted":               {trust: distrust, keys: []opensshreport.HostKey{pq, classical}, want: hostreport.ReadyNo, why: "not trusted"},
	} {
		answer, why := hostKeysAnswer(test.trust, opensshreport.Server{HostKeys: test.keys, HostKeysUnreadable: test.unreadable})
		if answer != test.want || !strings.Contains(why, test.why) {
			t.Errorf("%s: %s (%s), want %s (%s)", name, answer, why, test.want, test.why)
		}
	}
}

// TestLoginKeysAnswer: what the server accepts decides, and not the keys that
// people have.
func TestLoginKeysAnswer(t *testing.T) {
	list := func(name, setting string, forSome bool) []opensshreport.SignatureSetting {
		return []opensshreport.SignatureSetting{{Name: name, Setting: setting, ForSome: forSome}}
	}
	none := []opensshreport.SignatureSetting{}
	for name, test := range map[string]struct {
		version    string
		windows    bool
		unreadable string
		settings   []opensshreport.SignatureSetting
		want, why  string
	}{
		"by default":                {version: "10.6", settings: none, want: hostreport.ReadyYes, why: "accepts"},
		"too old":                   {version: "10.5", settings: none, want: hostreport.ReadyNo, why: "10.6"},
		"too old, from before":      {version: "9.9", want: hostreport.ReadyNo, why: "10.6"},
		"saved before":              {version: "10.6", want: hostreport.ReadyUnknown, why: "did not read"},
		"left out":                  {version: "10.6", settings: list(pubkeyList, "ssh-ed25519", false), want: hostreport.ReadyNo, why: "left out by `PubkeyAcceptedAlgorithms`"},
		"left out, version unknown": {settings: list(pubkeyList, "ssh-ed25519", false), want: hostreport.ReadyNo, why: "left out"},
		"left out for most":         {version: "10.6", settings: list(pubkeyList, "ssh-ed25519", true), want: hostreport.ReadyUnknown, why: "some connections"},
		"allowed for most":          {version: "10.6", settings: list(pubkeyList, "ssh-*", true), want: hostreport.ReadyYes, why: "accepts"},
		"set for some only":         {version: "10.6", settings: list(pubkeyList, "", true), want: hostreport.ReadyYes, why: "accepts"},
		"authorities only":          {version: "10.6", settings: list(authorityList, "ssh-ed25519", false), want: hostreport.ReadyYes, why: "accepts"},
		"version unknown":           {settings: none, want: hostreport.ReadyUnknown, why: "version"},
		"not read":                  {version: "10.6", settings: none, unreadable: "/x", want: hostreport.ReadyUnknown, why: "/x"},
		"Microsoft's":               {version: "10.6", settings: none, windows: true, want: hostreport.ReadyUnknown, why: "Microsoft"},
	} {
		server := opensshreport.Server{WindowsBuild: test.windows, Unreadable: test.unreadable, SignatureSettings: test.settings}
		if answer, why := loginKeysAnswer(judgement.Trust{}, server, test.version); answer != test.want || !strings.Contains(why, test.why) {
			t.Errorf("%s: %s (%s), want %s (%s)", name, answer, why, test.want, test.why)
		}
	}
	distrust := judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-DSA", Reason: "a test"}})
	if answer, why := loginKeysAnswer(distrust, opensshreport.Server{SignatureSettings: none}, "10.6"); answer != hostreport.ReadyNo || !strings.Contains(why, "not trusted") {
		t.Errorf("not trusted: %s (%s)", answer, why)
	}
}

// TestConclude: the keys are in use if their server is; a server with no host key
// has never run, and one that was removed has only its settings left.
func TestConclude(t *testing.T) {
	keys := []opensshreport.HostKey{hostKeyOf("Ed25519", "ssh-ed25519")}
	report := &hostreport.Report{PackageManager: "rpm", SSHServers: []opensshreport.Server{
		{Path: etcConfig, Program: "/usr/sbin/sshd", Version: "10.6", HostKeys: keys, SignatureSettings: []opensshreport.SignatureSetting{}},
		{Path: portConfig, Program: "/usr/local/sbin/sshd", Version: "10.6"},
		{Path: "/opt/ssh/sshd_config", HostKeys: keys},
	}}
	parts := Server{}.Conclude(report, []hostreport.PQPart{
		{Protocol: hostreport.AnswerTLS, Path: etcConfig, Use: hostreport.UseNotSeen},
		{Protocol: hostreport.AnswerSSH, Path: etcConfig, Use: hostreport.UseListening, Programs: []string{"sshd"}, Ports: []int{22}}})
	if len(parts) != 2 {
		t.Fatalf("%+v", parts)
	}
	for i, want := range []struct{ item, answer string }{{hostKeysItem, hostreport.ReadyNo}, {loginKeysItem, hostreport.ReadyYes}} {
		part := parts[i]
		if part.Protocol != hostreport.AnswerSSHKeys || part.Item != want.item || part.PostQuantum != want.answer || !strings.Contains(part.What, want.item) ||
			part.Use != hostreport.UseListening || len(part.Programs) != 1 || len(part.Ports) != 1 {
			t.Errorf("%+v", part)
		}
	}
}

// TestRefusedLoginKeys: a server that lets nobody log in with a key is judged by its
// host keys alone.
func TestRefusedLoginKeys(t *testing.T) {
	for name, test := range map[string]struct {
		value   string
		forSome bool
		parts   int
		row     string // what the report says of the setting
		pq      string // and of post-quantum keys, with HostKeyAlgorithms leaving them out
	}{
		"not set":          {"", false, 2, "", "left out by `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms`"},
		"yes":              {"yes", false, 2, "yes", "left out by `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms`"},
		"no":               {"no", false, 1, "no (nobody can log in with a key)", "left out by `HostKeyAlgorithms`:"},
		"in capitals":      {"NO", false, 1, "NO (nobody can log in with a key)", "left out by `HostKeyAlgorithms`:"},
		"no, but for some": {"no", true, 2, "no (a `Match` block may allow keys for some connections)", "left out by `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms`"},
	} {
		server := opensshreport.Server{Path: etcConfig, Program: "/usr/sbin/sshd", Version: "10.6", HostKeys: []opensshreport.HostKey{hostKeyOf("Ed25519", "ssh-ed25519")},
			HostKeyAlgorithmsSetting: "ssh-ed25519", PubkeyAuthentication: test.value, PubkeyAuthenticationSetIn: etcConfig, PubkeyAuthenticationForSome: test.forSome,
			SignatureSettings: []opensshreport.SignatureSetting{{Name: pubkeyList, Setting: "ssh-ed25519"}}}
		parts := Server{}.Conclude(&hostreport.Report{SSHServers: []opensshreport.Server{server}}, nil)
		if len(parts) != test.parts || parts[0].Item != hostKeysItem {
			t.Errorf("%s: %+v", name, parts)
		}
		row := ""
		if rows := loginKeyRows(server); len(rows) > 0 {
			row = rows[0][1]
		}
		if row != test.row {
			t.Errorf("%s: %q, want %q", name, row, test.row)
		}
		lists := signatureLists
		if server.LoginKeysRefusedBy() != "" {
			lists = []string{hostKeyList}
		}
		if got := postQuantumKeys("10.6", false, "", serverSignatureSettings(server), lists); !strings.HasPrefix(got, test.pq) {
			t.Errorf("%s: %q, want %q", name, got, test.pq)
		}
	}
}

// TestAuthenticationMethodsWithoutKeys: a list of ways to log in that has no login key
// in it shuts them out as PubkeyAuthentication does.
func TestAuthenticationMethodsWithoutKeys(t *testing.T) {
	for name, test := range map[string]struct {
		methods, pubkey string
		forSome         bool
		refusedBy, row  string
	}{
		"password":    {methods: "password", refusedBy: "`AuthenticationMethods`", row: "password (nobody can log in with a key)"},
		"a key too":   {methods: "publickey,password password", row: "publickey,password password"},
		"for some":    {methods: "password", forSome: true, row: "password (a `Match` block may allow keys for some connections)"},
		"both":        {methods: "password", pubkey: "no", refusedBy: "`PubkeyAuthentication` and `AuthenticationMethods`", row: "password (nobody can log in with a key)"},
		"one for all": {methods: "publickey", pubkey: "no", forSome: true, refusedBy: "`PubkeyAuthentication`", row: "publickey"},
	} {
		server := opensshreport.Server{Path: etcConfig, Program: "/usr/sbin/sshd", Version: "10.6", HostKeys: []opensshreport.HostKey{hostKeyOf("Ed25519", "ssh-ed25519")},
			PubkeyAuthentication: test.pubkey, AuthenticationMethods: test.methods, AuthenticationMethodsForSome: test.forSome}
		if got := server.LoginKeysRefusedBy(); got != test.refusedBy {
			t.Errorf("%s: refused by %q, want %q", name, got, test.refusedBy)
		}
		if parts := (Server{}).Conclude(&hostreport.Report{SSHServers: []opensshreport.Server{server}}, nil); (len(parts) == 1) != (test.refusedBy != "") {
			t.Errorf("%s: %+v", name, parts)
		}
		rows := loginKeyRows(server)
		if row := rows[len(rows)-2]; row[0] != "AuthenticationMethods:" || row[1] != test.row {
			t.Errorf("%s: %q, want %q", name, row, test.row)
		}
	}
}
