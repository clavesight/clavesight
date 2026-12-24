package java

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/javareport"
)

// sampleHome is where the Java of these tests is. Its files are under the
// test's own folder, and the crypto policy's too.
const sampleHome = "/opt/jdk"

// settingsOf reads a Java's settings from files given by name: those of the
// Java's conf/security folder, or full names.
func settingsOf(t *testing.T, version string, fips bool, files map[string]string) (*settings, error) {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		if !strings.HasPrefix(name, "/") {
			name = sampleHome + "/conf/security/" + name
		}
		write(t, root, name, text)
	}
	home := filepath.FromSlash(sampleHome)
	return readSettings(onHost(root), home, version, filepath.Join(home, "conf", "security", "java.security"), fips)
}

// Java 24 and later follow include lines, however they are written; before
// that "include" was a setting like any other. (Checked with Java 21 and 27.)
func TestIncludeLines(t *testing.T) {
	files := func(line string) map[string]string {
		return map[string]string{"java.security": "a=1\n" + line + "\nb=2\n", "sub/more": "a=3\nb=3\n"}
	}
	for line, version := range map[string]string{
		"include sub/more":                            "27",
		"include=sub/more":                            "24.0.1",
		"include: sub/more ":                          "",
		`incl\u0075de sub/more`:                       "25.0.5.1",
		"include sub${/}more":                         "27",
		"include sub/${not.set}more":                  "27",
		"include ${java.home}/conf/security/sub/more": "27",
	} {
		s, err := settingsOf(t, version, false, files(line))
		if filepath.Separator == '\\' && strings.Contains(line, "java.home") {
			continue // a full name on Windows has a drive, which the test's folder has not
		}
		// What comes later wins, before and after the include alike.
		if err != nil || s.values["a"] != "3" || s.values["b"] != "2" || len(s.files) != 2 {
			t.Errorf("%q: %+v %v", line, s, err)
		}
	}
	s, err := settingsOf(t, "21.0.13", false, files("include sub/more"))
	if err != nil || s.values["a"] != "1" || s.values["include"] != "sub/more" {
		t.Errorf("Java 21: %+v %v", s, err)
	}
	if _, err := settingsOf(t, "27", false, files("include missing")); err == nil {
		t.Error("Java does not start without a file it is told to include")
	}
	if _, err := settingsOf(t, "27", false, files("include java.security")); err == nil {
		t.Error("a file that includes itself must be given up")
	}
}

func TestExpand(t *testing.T) {
	for text, want := range map[string]string{
		"a/${x}/b/${x}${unknown}": "a/X/b/X", "none": "none", "${x": "${x", "}${x}": "}X",
	} {
		if got := expand(text, map[string]string{"x": "X"}); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Whether a Java follows the crypto policy, and how it is told to.
func TestFollowsCryptoPolicy(t *testing.T) {
	const policy = "jdk.tls.disabledAlgorithms=POLICY\n"
	for name, test := range map[string]struct {
		files map[string]string
		want  string
		how   string
		tls   string
	}{
		"no policy on the machine": {map[string]string{"java.security": "jdk.tls.disabledAlgorithms=OWN\nsecurity.useSystemPropertiesFile=true"}, "not applicable", "", "OWN"},
		"the switch":               {map[string]string{"java.security": "jdk.tls.disabledAlgorithms=OWN\nsecurity.useSystemPropertiesFile=TRUE", cryptoPolicyFile: policy}, "yes", "useSystemPropertiesFile", "POLICY"},
		"the switch off":           {map[string]string{"java.security": "jdk.tls.disabledAlgorithms=OWN\nsecurity.useSystemPropertiesFile=false", cryptoPolicyFile: policy}, "no", "", "OWN"},
		"an include and the switch": {map[string]string{"java.security": "include " + cryptoPolicyFile + "\njdk.tls.disabledAlgorithms=OWN\nsecurity.useSystemPropertiesFile=true", cryptoPolicyFile: policy},
			"yes", "an include line", "OWN"}, // read once, so what follows it still wins
	} {
		if filepath.Separator == '\\' && name != "no policy on the machine" {
			continue // the crypto policy is a Linux one
		}
		s, err := settingsOf(t, "25", false, test.files)
		if err != nil || s.followsPolicy != test.want || !strings.Contains(s.policyHow, test.how) || (test.how == "") != (s.policyHow == "") ||
			s.values[javareport.TLSSetting] != test.tls {
			t.Errorf("%s: %+v %v", name, s, err)
		}
	}
}

// The providers in force, and whether they are the NSS FIPS module's.
func TestProviders(t *testing.T) {
	const ordinary = "security.provider.2=B\nsecurity.provider.1= A ${java.home}/x \nsecurity.provider.4=D\nsecurity.provider.x=X\n"
	for name, test := range map[string]struct {
		text    string
		fips    bool
		want    string
		note    string
		limited bool
	}{
		"up to the first gap":       {ordinary, false, "A " + filepath.FromSlash(sampleHome) + "/x|B", "", false},
		"up to an empty one":        {"security.provider.1=A\nsecurity.provider.2=\nsecurity.provider.3=C", false, "A", "", false},
		"none":                      {"a=b", true, "", "", false},
		"a FIPS list not in use":    {ordinary + "fips.provider.1=SunPKCS11 nss.fips.cfg", false, "A " + filepath.FromSlash(sampleHome) + "/x|B", "", false},
		"a FIPS list in use":        {ordinary + "fips.provider.1=SunPKCS11 nss.fips.cfg", true, "SunPKCS11 nss.fips.cfg", "`fips.provider`", true},
		"FIPS in the ordinary list": {"security.provider.1=SunPKCS11 SunPKCS11-FIPS.cfg", true, "SunPKCS11 SunPKCS11-FIPS.cfg", "Red Hat's FIPS list", true},
		"another PKCS #11 module":   {"security.provider.1=SunPKCS11 card.cfg", true, "SunPKCS11 card.cfg", "", false},
		"FIPS, but not NSS's":       {"security.provider.1=BCFIPS", true, "BCFIPS", "", false},
	} {
		s, err := settingsOf(t, "21", test.fips, map[string]string{"java.security": test.text})
		if err != nil || strings.Join(s.providers, "|") != test.want || !strings.Contains(s.providersNote, test.note) ||
			(test.note == "") != (s.providersNote == "") || s.fipsLimited != test.limited {
			t.Errorf("%s: %+v %v", name, s, err)
		}
	}
}

// The file a program is started with: on top of java.security, in its place,
// not used, or not readable; and after it the crypto policy, where Red Hat's
// older switch is on. (Checked with Red Hat's Java 21.)
func TestRunFile(t *testing.T) {
	const allowed, withSwitch = "security.overridePropertiesFile=TRUE\n", "security.useSystemPropertiesFile=true\n"
	for name, test := range map[string]struct {
		main, own string
		replaces  bool
		status    string
		tls       string // jdk.tls.disabledAlgorithms in force
		chains    string // jdk.certpath.disabledAlgorithms, which only java.security has
	}{
		"added":                           {main: allowed, own: "own", status: javareport.SecurityRead, tls: "OWN", chains: "MAIN"},
		"in its place":                    {main: allowed, own: "own", replaces: true, status: javareport.SecurityRead, tls: "OWN"},
		"not allowed":                     {main: "security.overridePropertiesFile=false\n", own: "own", status: javareport.SecurityIgnored},
		"not said to be allowed":          {own: "own", status: javareport.SecurityIgnored},
		"missing":                         {main: allowed, own: "missing", status: javareport.SecurityNotRead},
		"the policy's switch":             {main: allowed + withSwitch, own: "own", status: javareport.SecurityRead, tls: "POLICY", chains: "MAIN"},
		"in its place, without a switch":  {main: allowed + withSwitch, own: "own", replaces: true, status: javareport.SecurityRead, tls: "OWN"},
		"the switch turned off by itself": {main: allowed + withSwitch, own: "off", status: javareport.SecurityRead, tls: "OWN", chains: "MAIN"},
	} {
		root := t.TempDir()
		path := func(name string) string { return filepath.Join(root, name) }
		write(t, root, "java.security", test.main+"jdk.tls.disabledAlgorithms=MAIN\njdk.certpath.disabledAlgorithms=MAIN\n")
		write(t, root, "own", "jdk.tls.disabledAlgorithms=OWN\n")
		write(t, root, "off", "jdk.tls.disabledAlgorithms=OWN\nsecurity.useSystemPropertiesFile=false\n")
		write(t, root, "policy", "jdk.tls.disabledAlgorithms=POLICY\n")
		run := javareport.Run{SecurityFile: path(test.own), SecurityReplaces: test.replaces}
		installation := javareport.Installation{Path: root, Version: "21.0.13", SettingsFiles: []string{path("java.security")}}
		readRunFile(func(name string) string {
			if name == cryptoPolicyFile {
				return path("policy")
			}
			return name
		}, &run, &installation, installation.Path, installation.SettingsFiles[0], false)
		if run.SecurityStatus != test.status || strings.Join(run.TLSDisabledAlgorithms, ",") != test.tls || strings.Join(run.CertPathDisabledAlgorithms, ",") != test.chains {
			t.Errorf("%s: %+v", name, run)
		}
	}
}

// The list as Java takes it: without the quotes around it, and with what its include
// items stand for.
func TestInForce(t *testing.T) {
	for text, want := range map[string]string{
		`"a, b"`: "a|b", `"a, b`: `"a|b`, `a, b"`: `a|b"`, `"`: `"`, "a,, b  c ,": "a|b c",
		` "a, b" `: "a|b", "a, INCLUDE more, b": "a|m|b", "include": "include", "include none, a": "a",
	} {
		if got := strings.Join(inForce(map[string]string{"x": text, "more": "m"}, "x"), "|"); got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
	// A list that includes itself comes to an end.
	if got := inForce(map[string]string{"x": "a, include x"}, "x"); len(got) == 0 || len(got) > 20 {
		t.Errorf("a list in itself: %q", got)
	}
}
