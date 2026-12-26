package goprog

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// statuses gives "name=status (setting)" for each check.
func statuses(list []settingreport.Check) string {
	parts := []string{}
	for _, c := range list {
		parts = append(parts, c.Name+"="+c.Status+" ("+c.Setting+")")
	}
	return strings.Join(parts, "; ")
}

func TestDefaults(t *testing.T) {
	// Docker's defaults: built with Go 1.24.4, but its old go.mod line
	// keeps older behaviour (real values from /usr/bin/docker).
	docker := parseGODEBUG("asynctimerchan=1,rsa1024min=0,tls10server=1,tls3des=1,tlsmlkem=0,tlsrsakex=1,tlsunsafeekm=1,x509usepolicies=0")
	if capability, primitive := catalogue.GoTLS(24, docker); capability != "" || primitive != catalogue.GoWithout {
		t.Errorf("Docker post-quantum: %q %s", capability, primitive)
	}
	want := "TLS 1.0 and 1.1 as a server=allowed (tls10server=1); RSA key exchange (TLS_RSA cipher suites)=allowed (tlsrsakex=1); " +
		"3DES cipher suites=allowed (tls3des=1); SHA-1 certificate signatures=disabled (Go 1.24 default); " +
		"SHA-1 signatures in TLS 1.2=allowed (Go 1.24 default); RSA keys under 1024 bits=allowed (rsa1024min=0)"
	if got := statuses(checks(24, docker, "")); got != want {
		t.Errorf("Docker checks:\n got %s\nwant %s", got, want)
	}

	// A current program with no GODEBUG changes.
	if capability, primitive := catalogue.GoTLS(26, map[string]string{}); primitive != catalogue.GoMLKEM || capability == "" {
		t.Errorf("Go 1.26: %q %s", capability, primitive)
	}
	for _, c := range checks(26, map[string]string{}, "") {
		if c.Status != "disabled" {
			t.Errorf("Go 1.26 allows %s", c.Name)
		}
	}

	// Go 1.23 offers the Kyber draft unless tlskyber=0; Go 1.21 has
	// nothing post-quantum and allows TLS 1.0 for servers.
	if _, primitive := catalogue.GoTLS(23, map[string]string{}); primitive != catalogue.GoKyberDraft {
		t.Errorf("Go 1.23: %s", primitive)
	}
	if _, primitive := catalogue.GoTLS(23, map[string]string{"tlskyber": "0"}); primitive != catalogue.GoWithout {
		t.Errorf("Go 1.23 with tlskyber=0: %s", primitive)
	}
	if got := statuses(checks(21, map[string]string{}, "")); !strings.HasPrefix(got, "TLS 1.0 and 1.1 as a server=allowed (Go 1.21 default)") {
		t.Errorf("Go 1.21: %s", got)
	}
	// x509sha1=1 no longer works from Go 1.24.
	if got := statuses(checks(23, map[string]string{"x509sha1": "1"}, "")); !strings.Contains(got, "SHA-1 certificate signatures=allowed (x509sha1=1)") {
		t.Errorf("Go 1.23 x509sha1=1: %s", got)
	}
}

// What switches TLS 1.2 and older off, or Go's FIPS mode on, takes the older behaviours with
// it. RSA keys are for other uses too. As four versions of Go did on 2026-12-26.
func TestOldTLSOff(t *testing.T) {
	for _, test := range []struct {
		version, godebug string
		allowed          int
		setting          string
	}{
		{"go1.26.12", "", 5, "tls10server=1"},
		{"go1.26.12", "tlskex=pq", 1, "tlskex=pq"},
		{"go1.26.12", "tlskex=no256ecc", 5, "tls10server=1"},
		{"go1.26.4", "tlskex=pq", 5, "tls10server=1"}, // too old to know it
		{"go1.27.5", "tlsauth=pq", 1, "tlsauth=pq"},
		{"go1.27.4", "tlsauth=pq", 2, "tls10server=1"},
		{"go1.28rc1", "tlsauth=pq", 1, "tlsauth=pq"},
		{"go1.24.4", "fips140=on", 1, "fips140=on"},
		{"go1.23.4", "fips140=on", 5, "tls10server=1"}, // it has no such mode
		{"go1.24.4", "fips140=off", 5, "tls10server=1"},
	} {
		g := goreport.Program{GoVersion: test.version, UsesTLS: true, DefaultGODEBUG: "tls10server=1,tlsrsakex=1,tls3des=1,tlssha1=1,rsa1024min=0"}
		if test.godebug != "" {
			g.RunningGODEBUG = []string{test.godebug}
		}
		answer(&g, false)
		count := 0
		for _, check := range g.Checks {
			if check.Status == allowed {
				count++
			}
		}
		if count != test.allowed || g.Checks[0].Setting != test.setting {
			t.Errorf("%s, %s: %d allowed, want %d; %s", test.version, test.godebug, count, test.allowed, statuses(g.Checks))
		}
	}
}

// Go 1.27 removed three of the settings (go.dev/doc/godebug).
func TestRemovedSettings(t *testing.T) {
	all := map[string]string{"tls10server": "1", "tlsrsakex": "1", "tls3des": "1", "x509sha1": "1", "tlssha1": "1", "rsa1024min": "0"}
	for version, want := range map[int]int{23: 6, 24: 5, 26: 5, 27: 2} {
		allowedNow := 0
		for _, check := range checks(version, all, "") {
			if check.Status == allowed {
				allowedNow++
			}
		}
		if allowedNow != want {
			t.Errorf("Go 1.%d allows %d, want %d", version, allowedNow, want)
		}
	}
	if got := statuses(checks(25, map[string]string{"tls3des": "0"}, "")); !strings.Contains(got, "3DES cipher suites=disabled (tls3des=0)") {
		t.Errorf("switched off: %s", got)
	}
}
