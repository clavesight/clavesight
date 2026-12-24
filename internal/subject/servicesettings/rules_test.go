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
