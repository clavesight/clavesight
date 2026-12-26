package signingkeys

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

const pemKey = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"

func TestApkSettings(t *testing.T) {
	const main, community = "https://cdn.example/v3.25/main", "https://cdn.example/v3.25/community"
	const both = main + ", " + community
	keys := "/etc/apk/keys/a.rsa.pub: " + both + "\n/lib/apk/keys/b.rsa.pub: " + both
	for name, test := range map[string]struct {
		etc, lib string // the two settings files, "-" for none
		unsigned string
	}{
		"no settings":             {"-", "-", ""},
		"off":                     {"allow-untrusted\n", "-", both},
		"off in the other folder": {"-", "timeout 3\nallow-untrusted", both},
		"only the first is read":  {"\n", "allow-untrusted\n", ""},
		"with dashes":             {"--allow-untrusted\n", "-", ""},
		"with a value":            {"allow-untrusted=yes\n", "-", ""},
		"with spaces":             {" allow-untrusted \n", "-", ""},
	} {
		root := t.TempDir()
		write(t, root, "etc/apk/repositories", "#https://off.example/x\n"+main+"\n\n@edge https://user:secret@cdn.example/v3.25/community?token=secret # note\n")
		write(t, root, "etc/apk/repositories.d/x.list", main+"\n")
		write(t, root, "etc/apk/repositories.d/x.off", "https://not-read.example\n")
		write(t, root, "etc/apk/keys/a.rsa.pub", pemKey)
		write(t, root, "etc/apk/keys/readme", "no key")
		write(t, root, "lib/apk/keys/b.rsa.pub", pemKey)
		write(t, root, "usr/share/apk/keys/c.rsa.pub", pemKey) // trusted for nothing
		if test.etc != "-" {
			write(t, root, "etc/apk/config", test.etc)
		}
		if test.lib != "-" {
			write(t, root, "lib/apk/config", test.lib)
		}
		keyrings, unsigned := ApkKeyrings(root)
		want := keys
		if test.unsigned != "" {
			want = ""
		}
		if got := keyringLines(keyrings); got != want || strings.Join(unsigned, ", ") != test.unsigned {
			t.Errorf("%s: keyrings\n%s\nnot checked %q", name, got, unsigned)
		}
		for _, key := range signingKeysFrom(root, keyrings, time.Now()) {
			if key.Manager != "apk" || key.Algorithm != "Ed25519" || key.NotRead != "" {
				t.Errorf("%s: %+v", name, key)
			}
		}
	}
}

// trustDB makes a GnuPG trust database. Each key has the validities of its names.
func trustDB(keys map[string][]byte) []byte {
	data := make([]byte, trustRecord)
	copy(data, "\x01gpg\x03")
	for fingerprint, names := range keys {
		key := make([]byte, trustRecord)
		key[0] = trustOfKey
		raw, _ := hex.DecodeString(fingerprint)
		copy(key[2:22], raw)
		at := len(data) / trustRecord
		if len(names) > 0 {
			binary.BigEndian.PutUint32(key[26:], uint32(at+1))
		}
		data = append(data, key...)
		for i, validity := range names {
			name := make([]byte, trustRecord)
			name[0], name[22] = trustOfName, validity
			if i < len(names)-1 {
				binary.BigEndian.PutUint32(name[23:], uint32(at+i+2))
			}
			data = append(data, name...)
		}
	}
	return data
}

func TestPacmanSettings(t *testing.T) {
	const keyring = "/etc/pacman.d/gnupg/pubring.gpg: "
	for name, test := range map[string]struct {
		settings string
		keyrings string
		unsigned string
		every    bool // every key of the keyring counts
	}{
		"Arch's own":              {"[options]\n# SigLevel = Never\nSigLevel    = Required DatabaseOptional\n[core]\nInclude = /etc/list\n[extra]\nInclude = /etc/list\n", keyring + "core, extra", "", false},
		"nothing set":             {"[options]\n[core]\n", keyring + "core", "", false},
		"all off":                 {"[options]\nSigLevel = Never\n[core]\n", "", "core", false},
		"optional":                {"[options]\nSigLevel = Optional\n[core]\n", "", "core", false},
		"one off":                 {"[options]\nSigLevel = Required DatabaseOptional\n[core]\n[mine]\nSigLevel = Optional TrustAll\n", keyring + "core", "mine", false},
		"packages alone are off":  {"[options]\nSigLevel = PackageNever\n[core]\n", keyring + "core", "", false}, // the list is checked
		"only the list was":       {"[options]\nSigLevel = PackageNever DatabaseOptional\n[core]\n", "", "core", false},
		"any key":                 {"[options]\nSigLevel = Required DatabaseOptional\n[core]\n[mine]\nSigLevel = PackageTrustAll\n", keyring + "core, mine", "", true},
		"any key, for no use":     {"[options]\nSigLevel = Required DatabaseOptional\n[core]\nSigLevel = DatabaseTrustAll\n", keyring + "core", "", false},
		"the last word counts":    {"[options]\nSigLevel = Never\nSigLevel = Required\n[core]\nSigLevel = TrustAll TrustedOnly\n", keyring + "core", "", false},
		"options after":           {"[core]\n[options]\nSigLevel = Never\n", "", "core", false},
		"included in a section":   {"[options]\n[core]\nInclude = /etc/off*\n", keyring + "b", "core", false},
		"another folder":          {"[options]\nGPGDir = /k/\n[core]\n", "/k/pubring.gpg: core", "", false},
		"a folder that is not":    {"[options]\nGPGDir = /none\n[core]\n", "", "", false},
		"includes itself":         {"[options]\n[core]\nInclude = /etc/pacman.conf\n", keyring + "core", "", false},
		"no pacman on the system": {"", "", "", false},
	} {
		root := t.TempDir()
		if test.settings != "" {
			write(t, root, "etc/pacman.conf", test.settings)
		}
		write(t, root, "etc/list", "Server = https://mirror.example/$repo\n")
		write(t, root, "etc/off1", "SigLevel = Optional\n[b]\n")
		for _, folder := range []string{"etc/pacman.d/gnupg", "k"} {
			write(t, root, folder+"/pubring.gpg", "x")
			write(t, root, folder+"/trustdb.gpg", string(trustDB(nil)))
		}
		keyrings, unsigned := PacmanKeyrings(root)
		if got := keyringLines(keyrings); got != test.keyrings || strings.Join(unsigned, ", ") != test.unsigned {
			t.Errorf("%s: keyrings\n%s\nnot checked %q", name, got, unsigned)
		}
		if len(keyrings) == 1 && (keyrings[0].Trusted == nil) != test.every {
			t.Errorf("%s: trusted %v", name, keyrings[0].Trusted)
		}
	}
}

// Of the keys in pacman's keyring, those that GnuPG holds to be valid are listed, with the
// subkeys that sign for them.
func TestPacmanTrust(t *testing.T) {
	data := string(readTestFile(t, "rsa-with-subkeys.gpg"))
	all, err := ReadKeyring([]byte(data))
	if err != nil || len(all) < 2 || !all[1].Subkey {
		t.Fatalf("%+v, %v", all, err)
	}
	main := all[0].Fingerprint
	for name, test := range map[string]struct {
		trust string
		want  int
	}{
		"fully":              {string(trustDB(map[string][]byte{main: {5}})), len(all)},
		"its own":            {string(trustDB(map[string][]byte{main: {6}})), len(all)},
		"by the second name": {string(trustDB(map[string][]byte{main: {4, 5}})), len(all)},
		"with a flag":        {string(trustDB(map[string][]byte{main: {5 | 32}})), len(all)},
		"a little":           {string(trustDB(map[string][]byte{main: {4, 0}})), 0},
		"not":                {string(trustDB(map[string][]byte{main: nil, "00" + main[2:]: {5}})), 0},
		"cannot be read":     {"something else", 1}, // one entry that says why
	} {
		root := t.TempDir()
		write(t, root, "etc/pacman.conf", "[core]\n")
		write(t, root, "etc/pacman.d/gnupg/pubring.gpg", data)
		write(t, root, "etc/pacman.d/gnupg/trustdb.gpg", test.trust)
		keyrings, _ := PacmanKeyrings(root)
		keys := signingKeysFrom(root, keyrings, time.Now())
		if len(keys) != test.want {
			t.Errorf("%s: %+v", name, keys)
		}
		if said := len(keys) == 1 && strings.Contains(keys[0].NotRead, "which of its keys are trusted"); said != (name == "cannot be read") {
			t.Errorf("%s: %+v", name, keys)
		}
	}
}

// The names of a key that lead round in a circle, and past the end.
func TestDamagedTrustDB(t *testing.T) {
	round := trustDB(map[string][]byte{"01": {4, 4}})
	binary.BigEndian.PutUint32(round[3*trustRecord+23:], 2)
	beyond := trustDB(map[string][]byte{"01": {4}})
	binary.BigEndian.PutUint32(beyond[2*trustRecord+23:], 1<<32-1)
	for _, data := range [][]byte{round, beyond} {
		if valid, err := parseTrustDB(data); err != nil || len(valid) != 0 {
			t.Errorf("%v, %v", valid, err)
		}
	}
}

// FuzzTrustDB checks the reading of GnuPG's trust database.
func FuzzTrustDB(f *testing.F) {
	f.Add(trustDB(map[string][]byte{"0123": {4, 5}, "4567": {6}}))
	f.Fuzz(func(t *testing.T, data []byte) { parseTrustDB(data) })
}

func TestFlatpakSettings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/lib/flatpak/repo/config", `[core]
repo_version=1

[remote "flathub"]
url=https://dl.flathub.org/repo/
xa.title=Flathub
gpg-verify=true
gpg-verify-summary=true

[remote "off"]
gpg-verify=false
gpg-verify-summary=false
url=https://off.example/

[remote "summary"]
gpg-verify=false
gpg-verify-summary=true
url=https://summary.example/

[remote "says-nothing"]
url=https://plain.example/

[remote "by-hand"]
url=
gpg-verify=false

[remote "registry"]
url=oci+https://registry.example
gpg-verify=false

[remote "disabled"]
url=https://disabled.example
gpg-verify=false
xa.disable=true

[remote "../../../etc/x"]
url=https://elsewhere.example
`)
	for _, name := range []string{"flathub", "off", "summary", "says-nothing"} {
		write(t, root, "var/lib/flatpak/repo/"+name+".trustedkeys.gpg", "x")
	}
	write(t, root, "etc/x.trustedkeys.gpg", "x")
	const folder = "/var/lib/flatpak/repo/"
	keyrings, unsigned := FlatpakKeyrings(root)
	want := folder + "flathub.trustedkeys.gpg: flathub\n" + folder + "summary.trustedkeys.gpg: summary\n" + folder + "says-nothing.trustedkeys.gpg: says-nothing"
	if got := keyringLines(keyrings); got != want || strings.Join(unsigned, ", ") != "off" {
		t.Errorf("keyrings\n%s\nnot checked %q", got, unsigned)
	}
}

// The addresses of private repositories hold passwords, which are not for a report.
func TestAddressesWithoutLogin(t *testing.T) {
	for address, want := range map[string]string{
		"https://deb.example/debian":                           "https://deb.example/debian",
		"https://user:secret@private.example/ppa/ubuntu":       "https://private.example/ppa/ubuntu",
		"https://user:sec@ret@private.example":                 "https://private.example",
		"https://token@private.example:8443/x@y":               "https://private.example:8443/x@y",
		"https://private.example/x?key=secret":                 "https://private.example/x",
		"https://private.example?key=se/cret":                  "https://private.example",
		"cdrom:[Debian GNU/Linux 13 _Trixie_ - Official a@b]/": "cdrom:[Debian GNU/Linux 13 _Trixie_ - Official a@b]/",
		"file:///srv/packages":                                 "file:///srv/packages",
	} {
		if got := withoutLogin(address); got != want {
			t.Errorf("%s: %s, want %s", address, got, want)
		}
	}
	root := t.TempDir()
	write(t, root, "etc/apt/sources.list", "deb [trusted=yes] https://user:secret@a.example/x stable main\n")
	write(t, root, "etc/apt/sources.list.d/x.sources", "Types: deb\nURIs: https://user:secret@b.example/x\nSuites: one\nTrusted: yes\n")
	if _, unsigned := AptKeyrings(root); strings.Join(unsigned, ", ") != "https://a.example/x stable, https://b.example/x one" {
		t.Errorf("%q", unsigned)
	}
}

// Flatpak programs of users, and in further places.
func TestFlatpakFolders(t *testing.T) {
	root := t.TempDir()
	const on, off = "[remote \"hub\"]\nurl=https://hub.example\n", "[remote \"own\"]\nurl=https://own.example\ngpg-verify=false\n"
	write(t, root, "etc/flatpak/installations.d/x.conf", "[Installation \"extra\"]\nPath=/srv/flat/\n[Other]\nPath=/srv/other\n[Installation \"bad\"]\nPath=../x\n")
	write(t, root, "srv/flat/repo/config", on)
	write(t, root, "srv/flat/repo/hub.trustedkeys.gpg", "x")
	write(t, root, "srv/other/repo/config", off)
	write(t, root, "home/pat/.local/share/flatpak/repo/config", on+off)
	write(t, root, "home/pat/.local/share/flatpak/repo/hub.trustedkeys.gpg", "x")
	keyrings, unsigned := FlatpakKeyrings(root)
	const pat = "/home/pat/.local/share/flatpak"
	want := "/srv/flat/repo/hub.trustedkeys.gpg: hub in /srv/flat\n" + pat + "/repo/hub.trustedkeys.gpg: hub in " + pat
	if got := keyringLines(keyrings); got != want || strings.Join(unsigned, ", ") != "own in "+pat {
		t.Errorf("keyrings\n%s\nnot checked %q", got, unsigned)
	}
}

// The remotes that a whole system comes from. The first file is Fedora 45's own.
func TestOSTreeSettings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/ostree/remotes.d/fedora.conf", "[remote \"fedora\"]\nurl=https://ostree.fedoraproject.org\ngpg-verify=true\ngpgkeypath=/usr/share/pki/rpm-gpg/\ncontenturl=mirrorlist=https://ostree.fedoraproject.org/mirrorlist\n")
	write(t, root, "usr/share/pki/rpm-gpg/KEY-1", "x")
	write(t, root, "usr/share/pki/rpm-gpg/KEY-2", "x")
	if keyrings, unsigned := OSTreeKeyrings(root); keyrings != nil || unsigned != nil {
		t.Errorf("without a repository: %v %v", keyrings, unsigned)
	}
	write(t, root, "ostree/repo/config", `[core]
repo_version=1
[remote "own"]
url=https://own.example
[remote "one"]
url=https://one.example
gpgkeypath=/usr/share/pki/rpm-gpg/KEY-1;/not/there;relative
[remote "global"]
url=https://global.example
[remote "off"]
url=https://off.example
gpg-verify=false
[remote "ed"]
url=https://ed.example
gpg-verify=false
sign-verify=true
`)
	write(t, root, "ostree/repo/own.trustedkeys.gpg", "x")
	write(t, root, "usr/share/ostree/trusted.gpg.d/g.gpg", "x")
	write(t, root, "usr/share/ostree/trusted.gpg.d/README-gpg", "x")
	keyrings, unsigned := OSTreeKeyrings(root)
	const want = "/ostree/repo/own.trustedkeys.gpg: own\n/usr/share/pki/rpm-gpg/KEY-1: one, fedora\n/usr/share/ostree/trusted.gpg.d/g.gpg: global\n/usr/share/pki/rpm-gpg/KEY-2: fedora"
	if got := keyringLines(keyrings); got != want || strings.Join(unsigned, ", ") != "off" {
		t.Errorf("keyrings\n%s\nnot checked %q", got, unsigned)
	}
}
