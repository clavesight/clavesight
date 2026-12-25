package servicesettings

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// What Postfix's lists rule out, and the way to change them, depend on its version.
// advice is part of the fix, "" for a list that is well.
func TestPostfixListsByVersion(t *testing.T) {
	const byName, remove, empty, upgrade = "add `X25519MLKEM768`", "remove the line", "to nothing", "upgrade to Postfix 3.11"
	for _, test := range []struct {
		version, name, value string
		isDefault            bool
		advice               string
	}{
		{"", servicereport.PostfixCurves, "prime256v1", false, byName},
		{"", servicereport.PostfixCurves, "X25519MLKEM768", false, ""},
		{"", servicereport.PostfixCurves, "", false, ""},
		{"", servicereport.PostfixCurves, "$other", false, ""},
		{"3.5.9", servicereport.PostfixCurves, "", false, upgrade},
		{"3.6.16", servicereport.PostfixCurves, "", false, upgrade},
		{"3.6.17", servicereport.PostfixCurves, "", false, ""},
		{"3.7.13", servicereport.PostfixCurves, "", false, ""},
		{"3.7.13", servicereport.PostfixCurves, "X25519", false, empty},
		{"3.8.7", servicereport.PostfixCurves, "", false, upgrade},
		{"3.8.8", servicereport.PostfixCurves, "", false, ""},
		{"3.8.8", servicereport.PostfixCurves, "X25519 X448 prime256v1 secp521r1 secp384r1", true, empty},
		{"3.9.1", servicereport.PostfixCurves, "", false, upgrade},
		{"3.9.2", servicereport.PostfixCurves, "", false, ""},
		{"3.10.6", servicereport.PostfixCurves, "X25519 X448 prime256v1 secp521r1 secp384r1", true, "set `tls_eecdh_auto_curves` to `X25519MLKEM768"},
		{"3.10.6", servicereport.PostfixCurves, "X25519", false, byName},
		{"3.10.0", servicereport.PostfixCurves, "X25519MLKEM768", false, ""},
		{"3.11-20250101", servicereport.PostfixCurves, "X25519", false, remove},
		{"4.0.1", servicereport.PostfixCurves, "X25519", false, byName}, // not one whose rules are known
		{"3.7.13", servicereport.PostfixFFDHE, "", false, ""},
		{"3.8.7", servicereport.PostfixFFDHE, "ffdhe2048", false, ""}, // the other list has the answer
		{"3.8.8", servicereport.PostfixFFDHE, "ffdhe2048", false, empty},
		{"3.10.6", servicereport.PostfixFFDHE, "ffdhe2048 ffdhe3072", true, empty},
		{"3.10.6", servicereport.PostfixFFDHE, "", false, ""},
		{"", servicereport.PostfixFFDHE, "ffdhe2048", false, ""},
	} {
		s := servicereport.Setting{Service: "Postfix", Version: test.version, Name: test.name, Value: test.value, Default: test.isDefault}
		why, fix := postfixRestriction(s, nil)
		if (test.advice == "") != (why == "") || !strings.Contains(fix, test.advice) || (why == "") != (fix == "") {
			t.Errorf("%q, %s %q: why %q, fix %q; want advice %q", test.version, test.name, test.value, why, fix, test.advice)
		}
		if test.version == "3.10.6" && strings.Contains(fix, remove) {
			t.Errorf("%q: without the line it is no better: %q", test.version, fix)
		}
	}
}

// Every way Postfix takes a protocols setting, as Postfix 3.8.5 answered with
// it: whether TLS 1.3 was left on. named are the versions it names.
func TestPostfixProtocols(t *testing.T) {
	for _, test := range []struct {
		value string
		tls13 bool
		named []string
	}{
		{"", true, []string{}},
		{">=TLSv1.2", true, []string{"TLSv1.2"}},
		{">=TLSv1.2, <=TLSv1.3", true, []string{"TLSv1.2"}},
		{">=TLSv1.2, <=TLSv1.2", false, []string{"TLSv1.2"}},
		// Versions by number; 0305 is one still to come.
		{">=0303, <=0305", true, []string{"TLSv1.2"}},
		{">=0301 <=0304", true, []string{"TLSv1"}},
		{">=TLSv1.2, <=0303", false, []string{"TLSv1.2"}},
		{"!SSLv2:!SSLv3", true, []string{}},
		{"!TLSv1, !TLSv1.3", false, []string{}},
		{"TLSv1.2 TLSv1.3 !TLSv1.3", false, []string{"TLSv1.2", "TLSv1.3"}},
		{"TLSv1.2,TLSv1.1", false, []string{"TLSv1.2", "TLSv1.1"}},
		{"TLSv1.3:TLSv1.2", true, []string{"TLSv1.3", "TLSv1.2"}},
		{"tlsv1.3", true, []string{"tlsv1.3"}},
	} {
		if got := postfixLeavesTLS13(test.value); got != test.tls13 {
			t.Errorf("%q leaves TLS 1.3 on: %t, want %t", test.value, got, test.tls13)
		}
		if got := postfixNamed(test.value); !slices.Equal(got, test.named) {
			t.Errorf("%q names %q, want %q", test.value, got, test.named)
		}
	}
	// The line of a policy table has more in it than the versions.
	policy := servicereport.Setting{Service: servicereport.Postfix, Name: servicereport.PostfixPolicyProtocols, Value: "TLSv1.2"}
	if _, fix := postfixRestriction(policy, nil); !strings.Contains(fix, "remove `protocols` from the line") {
		t.Errorf("the advice for a policy: %q", fix)
	}
}

// Only TLS 1.3 is left if every older version is out, in any of the ways to say so.
func TestPostfixOnlyTLS13(t *testing.T) {
	for value, want := range map[string]bool{
		">=TLSv1.3": true, ">=0304": true, "TLSv1.3": true, ">=TLSv1.3, <=TLSv1.3": true, ">=tlsv1.3:<=0305": true,
		"!SSLv2, !SSLv3, !TLSv1, !TLSv1.1, !TLSv1.2": true,
		"": false, ">=TLSv1": false, ">=TLSv1.2": false, "TLSv1.3 TLSv1.2": false, "!TLSv1, !TLSv1.1, !TLSv1.2": false, // SSL 3.0 is left
		">=TLSv1.3, !TLSv1.3": false, "<=TLSv1.3": false,
	} {
		if got := PostfixOnlyTLS13(value); got != want {
			t.Errorf("%q: %v", value, got)
		}
	}
}

// Postfix with ML-KEM alone in its first list, as 3.10.6 answered (see postfix.go).
func TestPostfixOnlyMLKEM(t *testing.T) {
	const kem, ffdhe, versions = "X25519MLKEM768", servicereport.PostfixFFDHE, "smtpd_tls_protocols"
	for name, test := range map[string]struct {
		version, list string
		others        [][2]string
		want          string // how the remark goes on, "" for none
		only          bool
	}{
		"nothing classical":         {"3.10.6", kem, [][2]string{{ffdhe, ""}, {versions, ">=TLSv1.3"}}, "allows post-quantum key exchange only", true},
		"both lists":                {"3.11.7", kem, [][2]string{{ffdhe, kem}, {versions, "TLSv1.3"}}, "allows post-quantum key exchange only", true},
		"the second list":           {"3.10.6", kem, [][2]string{{ffdhe, "ffdhe2048 ffdhe3072"}, {versions, ">=TLSv1.3"}}, "names ML-KEM alone, but `tls_ffdhe_auto_groups` still allows classical groups (`ffdhe2048 ffdhe3072`)", false},
		"TLS 1.2":                   {"3.10.6", kem, [][2]string{{ffdhe, ""}, {versions, ">=TLSv1"}}, "leaves only post-quantum key exchange in TLS 1.3, but", false},
		"TLS 1.2 for sending":       {"3.10.6", kem, [][2]string{{ffdhe, ""}, {versions, ">=TLSv1.3"}, {"smtp_tls_protocols", ">=TLSv1"}}, "leaves only post-quantum key exchange in TLS 1.3, but", false},
		"TLS 1.2 for a destination": {"3.10.6", kem, [][2]string{{ffdhe, ""}, {versions, ">=TLSv1.3"}, {servicereport.PostfixPolicyProtocols, "TLSv1.2"}}, "leaves only post-quantum key exchange in TLS 1.3, but", false},
		"another list for a port":   {"3.10.6", kem, [][2]string{{ffdhe, ""}, {versions, ">=TLSv1.3"}, {servicereport.PostfixCurves, "X25519"}}, "", false},
		"a variable":                {"3.10.6", kem, [][2]string{{ffdhe, "$x"}, {versions, ">=TLSv1.3"}}, "", false},
		"saved before":              {"3.10.6", kem, [][2]string{{versions, ">=TLSv1.3"}}, "", false},
		"a classical one beside it": {"3.10.6", kem + " X25519", [][2]string{{ffdhe, ""}, {versions, ">=TLSv1.3"}}, "", false},
		"too old for the name":      {"3.8.5", kem, [][2]string{{ffdhe, ""}, {versions, ">=TLSv1.3"}}, "", false},
		"version not known":         {"", kem, [][2]string{{ffdhe, ""}, {versions, ">=TLSv1.3"}}, "", false},
	} {
		all := []servicereport.Setting{{Service: "nginx", Name: "ssl_ecdh_curve", Value: "$x"}, {Service: "Postfix", Version: test.version, Name: servicereport.PostfixCurves, Value: test.list}}
		for _, other := range test.others {
			all = append(all, servicereport.Setting{Service: "Postfix", Version: test.version, Name: other[0], Value: other[1]})
		}
		text, only := remarkOn(all[1], all)
		// The second list holds nothing back beside a first one with ML-KEM in it.
		if why, _ := postfixRestriction(all[2], all); why != "" {
			t.Errorf("%s: the second setting %q", name, why)
		}
		if !strings.HasPrefix(text, test.want) || (text == "") != (test.want == "") || only != test.only {
			t.Errorf("%s: %q, %v", name, text, only)
		}
	}
	// With TLS 1.2 on, every program's suites must take their key exchange from the groups.
	const good = "aNULL:-aNULL:HIGH:MEDIUM:!3DES:!RC4:!kDH:!kECDH:!aDSS:!MD5:+RC4:@STRENGTH:!kRSA:!kDHE:@SECLEVEL=0"
	for _, test := range []struct {
		lists []string
		only  bool
	}{{[]string{good}, true}, {[]string{good, strings.Replace(good, "kDHE", "DHE", 1)}, false}, {[]string{good, ""}, false}, {[]string{"HIGH:!$x"}, false}, {nil, false}} {
		all := []servicereport.Setting{{Service: "Postfix", Version: "3.10.6", Name: servicereport.PostfixCurves, Value: kem}, {Service: "Postfix", Name: ffdhe}, {Service: "Postfix", Name: versions, Value: ">=TLSv1", Default: true},
			{Service: "Postfix", Name: "smtpd_tls_exclude_ciphers", Value: "x", CipherLists: test.lists}}
		if text, only := postfixRemark(all[0], all); only != test.only || text == "" {
			t.Errorf("%q: %q, %v", test.lists, text, only)
		}
	}
	// Its own versions are listed, and judged for nobody.
	if got := VersionsNamed(servicereport.Setting{Service: "Postfix", Name: versions, Value: ">=TLSv1", Default: true}); len(got) != 0 {
		t.Errorf("default versions: %q", got)
	}
}

// The lists that several settings make are judged, but not one that is there for another
// purpose, or is not known.
func TestCipherListsOf(t *testing.T) {
	for name, test := range map[string]struct {
		setting servicereport.Setting
		want    []string
	}{
		"made":      {servicereport.Setting{Service: "Postfix", CipherLists: []string{"HIGH", "", "HIGH:!$x", "AES"}}, []string{"HIGH", "AES"}},
		"default":   {servicereport.Setting{Service: "Postfix", Default: true, CipherLists: []string{"HIGH"}}, nil},
		"none":      {servicereport.Setting{Service: "Postfix", Name: "smtpd_tls_ciphers", Value: "high"}, nil},
		"its value": {servicereport.Setting{Service: "nginx", Name: "ssl_ciphers", Value: "HIGH"}, []string{"HIGH"}},
		"unknown":   {servicereport.Setting{Service: "Newer", Name: "ssl_ciphers", Value: "HIGH"}, nil},
	} {
		if got := cipherListsOf(test.setting); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// A setting of a service this version does not know (from a newer release's
// results) is shown and not judged.
func TestUnknownService(t *testing.T) {
	report := &hostreport.Report{ServiceSettings: []servicereport.Setting{{Service: "Newer", Name: "ssl_ecdh_curve", Value: "prime256v1", File: "/x", Line: 2}}}
	if got := Restrictions(report); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
	if got := VersionsNamed(report.ServiceSettings[0]); !reflect.DeepEqual(got, []string{}) {
		t.Errorf("got %q", got)
	}
	if isBuiltIn(servicereport.Setting{Service: "nginx"}) {
		t.Error("a setting with no name is not something built in")
	}
}

// What force_pqc and the lists of groups do to each other, each case as tried with 26.7.
func TestMySQLForced(t *testing.T) {
	const none, only = "no TLS at all", "refuses every TLS connection that is not post-quantum"
	for name, test := range map[string]struct {
		version, settings string            // "name value;name value"
		want              map[string]string // the setting that rules it out, or whose row says something, and a part of what is said
	}{
		"on alone":                        {"26.7.0", "force_pqc ON", map[string]string{"force_pqc": only}},
		"named alone":                     {"26.7.0", "force_pqc ", map[string]string{"force_pqc": only}},
		"off":                             {"26.7.0", "force_pqc OFF;tls_kex X25519MLKEM768:X25519", nil},
		"with post-quantum groups":        {"26.7.0", "force_pqc ON;tls_kex X25519MLKEM768:MLKEM768", map[string]string{"force_pqc": only, "tls_kex": "allows post-quantum key exchange only"}},
		"with a classical one":            {"26.7.0", "force_pqc ON;tls_kex X25519MLKEM768:X25519", map[string]string{"force_pqc": "see `tls_kex`", "tls_kex": "(`X25519`) and `force_pqc` allows none"}},
		"with classical ones alone":       {"26.7.0", "force_pqc ON;tls_kex secp256r1", map[string]string{"force_pqc": "see `tls_kex`", "tls_kex": none}},
		"with no TLS 1.3":                 {"26.7.0", "force_pqc ON;tls_kex X25519MLKEM768:X25519;tls_version TLSv1.2", map[string]string{"force_pqc": "no effect, as `tls_version`", "tls_version": noTLS13}},
		"the X Protocol's list":           {"26.7.0", "mysqlx_force_pqc ON;mysqlx_tls_kex X25519MLKEM768:X25519", map[string]string{"mysqlx_force_pqc": "see `mysqlx_tls_kex`", "mysqlx_tls_kex": "33060"}},
		"the X Protocol, main port's":     {"26.7.0", "mysqlx_force_pqc ON;tls_kex X25519MLKEM768:X25519", map[string]string{"mysqlx_force_pqc": "`tls_kex` names a classical group"}},
		"the X Protocol, both lists":      {"26.7.0", "mysqlx_force_pqc ON;tls_kex X25519MLKEM768:X25519;mysqlx_tls_kex X25519MLKEM768", map[string]string{"mysqlx_force_pqc": only, "mysqlx_tls_kex": "allows post-quantum key exchange only"}},
		"the X Protocol does the same":    {"26.7.0", "force_pqc ON;mysqlx_tls_kex X25519MLKEM768:X25519", map[string]string{"force_pqc": only, "mysqlx_tls_kex": "`force_pqc` allows none"}},
		"unless told not to":              {"26.7.0", "force_pqc ON;mysqlx_force_pqc OFF;mysqlx_tls_kex X25519MLKEM768:X25519", map[string]string{"force_pqc": "to the main port", "mysqlx_force_pqc": "whatever `force_pqc` says"}},
		"administration":                  {"26.7.0", "admin_force_pqc ON;admin_tls_kex X25519MLKEM768:X25519", map[string]string{"admin_force_pqc": "see `admin_tls_kex`", "admin_tls_kex": "administration with no TLS"}},
		"administration, no TLS 1.3":      {"26.7.0", "admin_force_pqc ON;admin_tls_version TLSv1.2", map[string]string{"admin_force_pqc": "no effect, as `admin_tls_version`", "admin_tls_version": noTLS13}},
		"administration is on its own":    {"26.7.0", "force_pqc ON;admin_tls_kex X25519MLKEM768:X25519", map[string]string{"force_pqc": only}},
		"a list alone":                    {"26.7.0", "tls_kex X25519MLKEM768", map[string]string{"tls_kex": "TLS 1.2, where it is on"}},
		"a list and TLS 1.3 alone":        {"26.7.0", "tls_kex X25519MLKEM768;tls_version TLSv1.3", map[string]string{"tls_kex": "allows post-quantum key exchange only"}},
		"a list and both versions":        {"26.7.0", "tls_kex X25519MLKEM768;tls_version TLSv1.2,TLSv1.3", map[string]string{"tls_kex": "TLS 1.2, where it is on"}},
		"a list and ECDHE suites":         {"26.7.0", "tls_kex X25519MLKEM768;ssl_cipher ECDHE-RSA-AES128-GCM-SHA256", map[string]string{"tls_kex": "allows post-quantum key exchange only"}},
		"a list and a DHE suite":          {"26.7.0", "tls_kex X25519MLKEM768;ssl_cipher DHE-RSA-AES128-GCM-SHA256", map[string]string{"tls_kex": "TLS 1.2, where it is on"}},
		"the main port's suites":          {"26.7.0", "admin_tls_kex X25519MLKEM768;ssl_cipher ECDHE-RSA-AES128-GCM-SHA256", map[string]string{"admin_tls_kex": "TLS 1.2, where it is on"}},
		"a group":                         {"26.7.0", "group_replication_tls_kex X25519MLKEM768:X25519", nil},
		"a group, ML-KEM alone":           {"26.7.0", "group_replication_tls_kex X25519MLKEM768", map[string]string{"group_replication_tls_kex": "TLS 1.2, where it is on"}},
		"a group, a name not known":       {"26.7.0", "group_replication_tls_kex X25519MLKEM768:SecP256r1MLKEM768", map[string]string{"group_replication_tls_kex": "keeps the server from joining its group, as MySQL does not know the name `SecP256r1MLKEM768`"}},
		"a group, another spelling":       {"26.7.0", "group_replication_tls_kex x25519mlkem768", map[string]string{"group_replication_tls_kex": "keeps the server from joining its group"}},
		"a group, classical and forced":   {"26.7.0", "force_pqc ON;group_replication_tls_kex X25519MLKEM768:X25519", map[string]string{"force_pqc": only}},
		"a replica":                       {"26.7.0", "replication_force_pqc ON", map[string]string{"replication_force_pqc": "copies from"}},
		"a replica's list":                {"26.7.0", "replication_force_pqc ON;replication_tls_kex X25519MLKEM768:X25519", map[string]string{"replication_force_pqc": "see `replication_tls_kex`", "replication_tls_kex": "keeps the replica from connecting"}},
		"a name not known":                {"26.7.0", "tls_kex X25519MLKEM768:SecP256r1MLKEM768", map[string]string{"tls_kex": "does not know the name `SecP256r1MLKEM768`"}},
		"in small letters":                {"26.10.0", "tls_kex X25519MLKEM768:x25519", map[string]string{"tls_kex": none}},
		"perhaps known to a later one":    {"27.1.0", "tls_kex X25519MLKEM768:SecP256r1MLKEM768", nil},
		"a release that could be a later": {"", "tls_kex X25519MLKEM768:SecP256r1MLKEM768", nil},
	} {
		report := &hostreport.Report{}
		for i, words := range strings.Split(test.settings, ";") {
			setting, value, _ := strings.Cut(words, " ")
			report.ServiceSettings = append(report.ServiceSettings, servicereport.Setting{Service: servicereport.MySQL, Version: test.version,
				File: "/etc/my.cnf", Line: i + 1, Name: setting, Value: value})
		}
		got := map[string]string{}
		for _, r := range Restrictions(report) {
			got[r.Setting.Name] = r.Why
			if r.Fix == "" {
				t.Errorf("%s: %s has no fix", name, r.Setting.Name)
			}
		}
		for _, row := range (Subject{}).extraRows(report) {
			if !strings.HasSuffix(row.Reason, "nothing seen that holds it back") {
				for _, s := range report.ServiceSettings {
					if Key(s) == row.Item {
						got[s.Name] = row.Reason
					}
				}
			}
		}
		if len(got) != len(test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
		for setting, part := range test.want {
			if !strings.Contains(got[setting], part) {
				t.Errorf("%s: %s: got %q, want %q", name, setting, got[setting], part)
			}
		}
	}
}
