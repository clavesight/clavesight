package diskcrypt

import (
	"fmt"
	"strings"
	"testing"
)

// The lines are those of OpenZFS 2.4.1, for a pool made for the test.
func TestParseZFS(t *testing.T) {
	t.Parallel()
	lines := ""
	for _, d := range [][6]string{ // name, encryption, encryptionroot, keyformat, keystatus, mountpoint
		{"tank", "off", "-", "none", "-", "/tank"},
		{"tank/pass", "aes-256-gcm", "tank/pass", "passphrase", "available", "none"},
		{"tank/pass/child", "aes-256-gcm", "tank/pass", "passphrase", "available", "none"},
		{"tank/pass/other", "aes-128-gcm", "tank/pass", "passphrase", "available", "/other"},
		{"tank/pass/with space", "aes-256-gcm", "tank/pass", "passphrase", "available", "none"},
		{"tank/plain/closed", "aes-256-ccm", "tank/plain/closed", "passphrase", "unavailable", "/closed"},
		{"tank/plain/closed/none", "off", "-", "none", "-", "/none"},
		{"tank/raw", "aes-128-ccm", "tank/raw", "raw", "available", "/raw"},
		{"tank/vol", "aes-192-gcm", "tank/vol", "hex", "available", "-"},
		{"old", "-", "-", "none", "-", "/old"},
	} {
		for i, property := range strings.Split(zfsProperties, ",") {
			lines += d[0] + "\t" + property + "\t" + d[i+1] + "\n"
		}
	}
	got := ""
	for _, v := range parseZFS(lines + "a line of another kind\n") {
		got += fmt.Sprintf("%s|%s|%s|%s|%s|%s\n", v.Device, v.Format, v.MappedAs, v.Cipher, v.Unlock[0].Detail, strings.Join(v.SameKey, ","))
	}
	want := `tank/pass|ZFS|tank/pass|aes-256-gcm|passphrase, PBKDF2|tank/pass/child,tank/pass/with space
tank/pass/other|ZFS|/other|aes-128-gcm|passphrase, PBKDF2|
tank/plain/closed|ZFS||aes-256-ccm|passphrase, PBKDF2|
tank/raw|ZFS|/raw|aes-128-ccm|key file|
tank/vol|ZFS|tank/vol|aes-192-gcm|key file|
`
	if got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	if none := parseZFS(""); len(none) != 0 {
		t.Errorf("no pools: %+v", none)
	}
}
