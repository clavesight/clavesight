package opensslrules

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// oneName is the only IANA name the tests use.
func oneName(name string) (uint16, bool) {
	return 0xC013, name == "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
}

func namesOf(allowed []Allowed) []string {
	names := []string{}
	for _, a := range allowed {
		names = append(names, a.Name)
	}
	slices.Sort(names)
	return names
}

// OpenSSL's own answers for many lists, from a build with few suites and one with many.
// "openssl ciphers" does not apply the security level, so level 0 is asked for here.
func TestCiphersAllowedAsOpenSSL(t *testing.T) {
	for file, differs := range map[string][]string{
		// Which suites count as FIPS changed: AES-CCM and SRP come and go.
		"testdata/openssl-3.5.10.txt": {"FIPS"},
		// Words that came later: 1.1.1 finds nothing for them.
		"testdata/openssl-1.1.1k-el8.txt": {"FIPS", "CBC", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:HIGH:!SHA1"},
	} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		build := []string{}
		lists := 0
		for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
			list, answer, isAnswer := strings.Cut(line, "\t")
			if !isAnswer {
				continue // a comment
			}
			want := strings.FieldsFunc(answer, func(r rune) bool { return r == ':' })
			// AES with an 8-byte check moved from HIGH to MEDIUM in 3.x: not compared.
			want = slices.DeleteFunc(want, func(name string) bool { return strings.HasSuffix(name, "CCM8") })
			slices.Sort(want)
			if list == "(build)" {
				build = want
				continue
			}
			if slices.Contains(differs, list) {
				continue
			}
			lists++
			asked := list
			if !strings.HasPrefix(list, "SUITEB") {
				asked += ":@SECLEVEL=0"
			}
			allowed, _ := CiphersAllowed(asked, oneName)
			got := slices.DeleteFunc(namesOf(allowed), func(name string) bool { return !slices.Contains(build, name) })
			if !slices.Equal(got, want) {
				t.Errorf("%s: %q\n got %q\nwant %q", file, list, got, want)
			}
		}
		if lists < 100 {
			t.Errorf("%s: only %d lists", file, lists)
		}
	}
}

// The security level takes suites out that the list has, whatever "openssl ciphers" says.
func TestCiphersAllowedLevel(t *testing.T) {
	for list, want := range map[string]string{
		"AES128-SHA:ADH-AES128-SHA:NULL-MD5:RC4-SHA":                 "AES128-SHA RC4-SHA",
		"AES128-SHA:ADH-AES128-SHA:NULL-MD5:RC4-SHA@SECLEVEL=0":      "ADH-AES128-SHA AES128-SHA NULL-MD5 RC4-SHA",
		"@SECLEVEL=2:AES128-SHA:RC4-SHA:DES-CBC3-SHA":                "AES128-SHA DES-CBC3-SHA",
		"@SECLEVEL=3:AES128-SHA:ECDHE-RSA-AES128-SHA":                "ECDHE-RSA-AES128-SHA",
		"@SECLEVEL=4:ECDHE-RSA-AES256-SHA:DHE-RSA-AES256-SHA256":     "DHE-RSA-AES256-SHA256",
		"@SECLEVEL=6:AES128-SHA":                                     "",
		"[ECDHE-RSA-AES128-SHA|ECDHE-RSA-AES256-SHA]:AES128-SHA":     "AES128-SHA ECDHE-RSA-AES128-SHA ECDHE-RSA-AES256-SHA",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_AES_128_GCM_SHA256": "ECDHE-RSA-AES128-SHA",
		"AES128-CCM8:AES128-CCM":                                     "AES128-CCM",
		"SUITEB192":                                                  "ECDHE-ECDSA-AES256-GCM-SHA384",
		"DEFAULTS":                                                   "",
		"":                                                           "",
	} {
		allowed, known := CiphersAllowed(list, oneName)
		if got := strings.Join(namesOf(allowed), " "); got != want || !known {
			t.Errorf("%q: %q (known %v), want %q", list, got, known, want)
		}
	}
	for _, list := range []string{"$ciphers", "PROFILE=SYSTEM", "HIGH:$more"} {
		if _, known := CiphersAllowed(list, oneName); known {
			t.Errorf("%q: judged", list)
		}
	}
}

// An old suite counts as meant if its name, or that of its encryption, is in the list.
func TestCiphersNamed(t *testing.T) {
	for list, want := range map[string]bool{
		"ALL": false, "kRSA": false, "RC4": true, "HIGH:MEDIUM": true, "RC4-SHA": true, "kRSA+RC4": true, "RC4:-RC4:ALL": false,
	} {
		allowed, _ := CiphersAllowed(list, oneName)
		i := slices.IndexFunc(allowed, func(a Allowed) bool { return a.Name == "RC4-SHA" })
		if i < 0 || allowed[i].Named != want || !allowed[i].Old() {
			t.Errorf("%q: %d, want named %v", list, i, want)
		}
	}
}

func FuzzCiphersAllowed(f *testing.F) {
	for _, list := range []string{"HIGH:!aNULL", "DEFAULT@SECLEVEL=0", "+", "@", "!", "A++B", "[A|", "SUITEB128:"} {
		f.Add(list)
	}
	f.Fuzz(func(t *testing.T, list string) {
		allowed, known := CiphersAllowed(list, oneName)
		if !known && allowed != nil {
			t.Errorf("%q: %d suites of a list not known", list, len(allowed))
		}
	})
}
