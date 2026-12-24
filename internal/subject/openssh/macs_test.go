package openssh

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject"
)

// A MACs setting that leaves OpenSSH's default list in force, in whole or
// in part, leaves hmac-sha1 to be chosen.
func TestCipherUse(t *testing.T) {
	p := policy.Default(subject.Set{})
	for _, test := range []struct{ setting, unreadable, want string }{
		{"hmac-sha2-256", "", subject.UseStrongMAC},
		{"hmac-sha2-256,hmac-sha1", "", subject.UseWeakMAC},
		{"", "", subject.UseWeakMAC},
		{"+hmac-sha2-256", "", subject.UseWeakMAC},
		{"^hmac-sha2-256", "", subject.UseWeakMAC},
		{"-hmac-sha1*", "", ""},
		{"", "/etc/ssh/sshd_config", ""},
	} {
		macs := []settingreport.Algorithm{} // as the setting is kept in the report
		if test.setting != "" && test.setting[0] != '-' {
			for _, name := range strings.Split(strings.TrimLeft(test.setting, "+^"), ",") {
				macs = append(macs, settingreport.Algorithm{Name: name, Primitives: sshreport.MACPrimitives(name)})
			}
		}
		before := slices.Clone(macs)
		if got := cipherUse(p, test.setting, test.unreadable, macs); got != test.want {
			t.Errorf("MACs %q, unreadable %q: got %q, want %q", test.setting, test.unreadable, got, test.want)
		}
		if len(macs) != len(before) {
			t.Errorf("MACs %q: the list was changed", test.setting)
		}
	}
}
