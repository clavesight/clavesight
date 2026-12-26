package libraries

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// TestStacks has a library in each of the situations that change its answer:
// its version, the crypto policy and who follows it, FIPS mode, and where the
// copy was found.
func TestStacks(t *testing.T) {
	const folder = "/usr/lib64/"
	pq := []settingreport.Algorithm{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}, {Name: "x25519", Primitives: []string{"X25519"}}}
	classical := []settingreport.Algorithm{{Name: "x25519", Primitives: []string{"X25519"}}}
	sshPQ := []settingreport.Algorithm{{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}}
	system := func(name, version string, capabilities ...string) softwarereport.Library {
		return softwarereport.Library{Name: name, UpstreamVersion: version, Path: folder + name, FoundBy: "library folder",
			Package: &softwarereport.Package{Name: name}, Capabilities: capabilities,
			LibraryEvidence: softwarereport.LibraryEvidence{LookedFor: []string{catalogue.MLKEM}}}
	}
	notRead := func(l softwarereport.Library) softwarereport.Library {
		l.LookedFor = nil
		return l
	}
	bundled := func(l softwarereport.Library) softwarereport.Library {
		l.Path, l.FoundBy, l.Package = "/opt/app/"+l.Name, "disk search", nil
		return l
	}
	described := func(l softwarereport.Library, description string) softwarereport.Library {
		l.Description = description
		return l
	}
	openssl := system("OpenSSL", "3.5.1", catalogue.MLKEM)
	redHat := openssl
	redHat.FollowsFIPSMode, redHat.ProviderFolder = true, "/usr/lib64/ossl-modules/"
	provider := func(version string) softwarereport.Library {
		return softwarereport.Library{Name: "OpenSSL FIPS provider", UpstreamVersion: version, Path: "/usr/lib64/ossl-modules/fips.so"}
	}
	uses := []opensslreport.Config{{Path: "/etc/ssl/openssl.cnf", Libraries: []string{openssl.Path}, UsesCryptoPolicy: true}}
	noPQ := &cryptopolicyreport.Policy{Name: "OLD", TLSGroups: classical, SSHServerKeyExchange: classical}
	allows := &cryptopolicyreport.Policy{Name: "NEW", TLSGroups: pq, SSHServerKeyExchange: sshPQ}
	no13 := &cryptopolicyreport.Policy{Name: "NO13", TLSVersions: []settingreport.Algorithm{{Name: "TLS 1.2"}}, TLSGroups: pq, SSHServerKeyExchange: sshPQ, GnuTLSGroups: pq, GnuTLSSet: true}
	with13 := &cryptopolicyreport.Policy{Name: "NEW", TLSVersions: []settingreport.Algorithm{{Name: "TLS 1.2"}, {Name: "TLS 1.3"}}, TLSGroups: pq}
	own := &cryptopolicyreport.Policy{Name: "OWN", TLSGroups: classical, GnuTLSGroups: pq, GnuTLSSet: true, NSSGroups: classical, NSSSet: true, LibsshKeyExchange: sshPQ, LibsshSet: true}

	yes, no, unknown := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyUnknown
	for _, c := range []struct {
		name    string
		library softwarereport.Library
		report  hostreport.Report // the rest of the machine
		answer  string            // "" for a library that is not counted
		says    string            // part of the reason
		restsOn string
	}{
		{"new OpenSSL", openssl, hostreport.Report{}, yes, "supports ML-KEM", ""},
		{"old OpenSSL", system("OpenSSL", "3.0.2"), hostreport.Report{}, no, "", ""},
		{"no version", system("OpenSSL", ""), hostreport.Report{}, unknown, "version not known", ""},
		{"a building block", system("Nettle", "3.10", catalogue.MLKEM), hostreport.Report{}, "", "", ""},
		{"only its cryptography", described(openssl, softwarereport.WithoutLibssl), hostreport.Report{}, "", "", ""},

		{"policy allows", openssl, hostreport.Report{CryptoPolicy: allows, OpenSSLConfigs: uses}, yes, policyAllowsPhrase, "ML-KEM-768"},
		{"policy forbids", openssl, hostreport.Report{CryptoPolicy: noPQ, OpenSSLConfigs: uses}, no, "OLD allows no post-quantum TLS group", ""},
		{"policy not followed", openssl, hostreport.Report{CryptoPolicy: noPQ}, yes, policyIgnoredPhrase, ""},
		{"another OpenSSL follows it", openssl, hostreport.Report{CryptoPolicy: noPQ, OpenSSLConfigs: []opensslreport.Config{{Libraries: []string{"/other"}, UsesCryptoPolicy: true}}}, yes, policyIgnoredPhrase, ""},
		{"its configuration leaves it out", openssl, hostreport.Report{CryptoPolicy: noPQ, OpenSSLConfigs: []opensslreport.Config{{Libraries: []string{openssl.Path}}}}, yes, policyIgnoredPhrase, ""},
		{"a bundled copy", bundled(openssl), hostreport.Report{CryptoPolicy: noPQ, OpenSSLConfigs: uses}, yes, policyIgnoredPhrase, ""},

		{"policy without TLS 1.3", openssl, hostreport.Report{CryptoPolicy: no13, OpenSSLConfigs: uses}, no, "NO13 does not allow TLS 1.3", ""},
		{"policy with TLS 1.3", openssl, hostreport.Report{CryptoPolicy: with13, OpenSSLConfigs: uses}, yes, policyAllowsPhrase, "ML-KEM-768"},
		{"policy without TLS 1.3, not followed", openssl, hostreport.Report{CryptoPolicy: no13}, yes, policyIgnoredPhrase, ""},
		{"policy without TLS 1.3, GnuTLS", system("GnuTLS", "3.8.14", catalogue.MLKEM), hostreport.Report{CryptoPolicy: no13}, no, "NO13 does not allow TLS 1.3", ""},
		{"policy without TLS 1.3, libssh", system("libssh", "0.12.0", catalogue.MLKEM), hostreport.Report{CryptoPolicy: no13}, yes, "", ""},

		{"FIPS, provider elsewhere", redHat, hostreport.Report{FIPSMode: scalar.Yes, Libraries: []softwarereport.Library{{Name: "OpenSSL FIPS provider", UpstreamVersion: "3.5.1", Path: "/other/fips.so"}}}, no, "was not found", ""},
		{"FIPS, another file there", redHat, hostreport.Report{FIPSMode: scalar.Yes, Libraries: []softwarereport.Library{{Name: "OpenSSL legacy provider", UpstreamVersion: "3.5.1", Path: "/usr/lib64/ossl-modules/legacy.so"}}}, no, "was not found", ""},
		{"FIPS, switched on in its configuration", openssl, hostreport.Report{FIPSMode: scalar.Yes, OpenSSLConfigs: []opensslreport.Config{{Libraries: []string{openssl.Path}, Providers: []string{"fips"}}}}, no, "was not found", ""},
		{"FIPS, switched on in another's", openssl, hostreport.Report{FIPSMode: scalar.Yes, OpenSSLConfigs: []opensslreport.Config{{Libraries: []string{"/other"}, Providers: []string{"fips"}}, {Libraries: []string{openssl.Path}, Providers: []string{"default"}}}}, yes, "supports ML-KEM", ""},
		{"FIPS, new provider", redHat, hostreport.Report{FIPSMode: scalar.Yes, Libraries: []softwarereport.Library{provider("3.5.1")}}, yes, fipsProviderPhrase, ""},
		{"FIPS, old provider", redHat, hostreport.Report{FIPSMode: scalar.Yes, Libraries: []softwarereport.Library{provider("3.0.7")}}, no, fipsProviderPhrase, ""},
		{"FIPS, provider's version not known", redHat, hostreport.Report{FIPSMode: scalar.Yes, Libraries: []softwarereport.Library{provider("")}}, unknown, "version is not known", ""},
		{"FIPS provider, mode off", redHat, hostreport.Report{Libraries: []softwarereport.Library{provider("3.0.7")}}, yes, "supports ML-KEM", ""},
		{"FIPS, not used by this OpenSSL", openssl, hostreport.Report{FIPSMode: scalar.Yes, Libraries: []softwarereport.Library{provider("3.0.7")}}, yes, "supports ML-KEM", ""},
		{"FIPS, a bundled copy", bundled(redHat), hostreport.Report{FIPSMode: scalar.Yes, Libraries: []softwarereport.Library{provider("3.0.7")}}, yes, "supports ML-KEM", ""},

		{"GnuTLS, no policy", system("GnuTLS", "3.8.14", catalogue.MLKEM), hostreport.Report{}, no, "only when a setting asks", ""},
		{"GnuTLS, its file not read", notRead(system("GnuTLS", "3.8.14")), hostreport.Report{}, unknown, "that was not read", ""},
		{"GnuTLS, a bundled copy", bundled(system("GnuTLS", "3.8.14", catalogue.MLKEM)), hostreport.Report{CryptoPolicy: own}, unknown, "settings are not read", ""},
		{"GnuTLS, its own list allows", system("GnuTLS", "3.8.14", catalogue.MLKEM), hostreport.Report{CryptoPolicy: own}, yes, policyAllowsPhrase, "ML-KEM-768"},
		{"GnuTLS, no list of its own", system("GnuTLS", "3.8.14", catalogue.MLKEM), hostreport.Report{CryptoPolicy: noPQ}, no, "OLD allows no", ""},
		{"NSS, its own list forbids", system("NSS", "3.110", catalogue.MLKEM), hostreport.Report{CryptoPolicy: own}, no, "allows NSS no post-quantum", ""},
		{"Botan 3.6", system("Botan", "3.6.1", catalogue.MLKEM), hostreport.Report{}, unknown, "only if the program using it asks", ""},
		{"Botan 3.7", system("Botan", "3.7.0", catalogue.MLKEM), hostreport.Report{}, unknown, "classical key share first", ""},
		{"Botan, where the crypto policy forbids it", system("Botan", "3.11.1", catalogue.MLKEM), hostreport.Report{CryptoPolicy: noPQ}, unknown, "classical key share first", ""},
		{"new AWS-LC", system("AWS-LC", "5.14.0", catalogue.MLKEM), hostreport.Report{}, yes, "supports ML-KEM", ""},
		{"AWS-LC, no crypto policy of its own", system("AWS-LC", "5.14.0", catalogue.MLKEM), hostreport.Report{CryptoPolicy: noPQ}, yes, policyIgnoredPhrase, ""},
		{"AWS-LC that waits to be asked", system("AWS-LC", "1.40.0", catalogue.MLKEM), hostreport.Report{}, unknown, "only from 1.68", ""},
		{"old AWS-LC", system("AWS-LC", "1.20.0"), hostreport.Report{}, no, "no ML-KEM before AWS-LC 1.36", ""},
		{"wolfSSL", system("wolfSSL", "5.8.4", catalogue.MLKEM), hostreport.Report{}, unknown, "", ""},

		{"libssh, no version", system("libssh", ""), hostreport.Report{}, unknown, "version not known", ""},
		{"old libssh", system("libssh", "0.10.6"), hostreport.Report{}, no, "only from", ""},
		{"libssh", system("libssh", "0.12.0", catalogue.MLKEM), hostreport.Report{}, yes, "has mlkem768x25519", ""},
		{"libssh, its own list", system("libssh", "0.12.0", catalogue.MLKEM), hostreport.Report{CryptoPolicy: own}, yes, "OWN allows libssh mlkem768x25519-sha256", "ML-KEM-768"},
		{"libssh, policy forbids", system("libssh", "0.12.0", catalogue.MLKEM), hostreport.Report{CryptoPolicy: noPQ}, no, "no post-quantum SSH key exchange", ""},
		{"libssh, a bundled copy", bundled(system("libssh", "0.12.0", catalogue.MLKEM)), hostreport.Report{CryptoPolicy: noPQ}, yes, "has mlkem768x25519", ""},
		{"libssh, no list of its own", system("libssh", "0.12.0", catalogue.MLKEM), hostreport.Report{CryptoPolicy: allows}, yes, "has mlkem768x25519", ""},

		{"an SSH client of its own", described(softwarereport.Library{Name: "PuTTY", UpstreamVersion: "0.78", Path: "/opt/putty"}, softwarereport.InsideSSHClient), hostreport.Report{}, no, "no post-quantum key exchange", ""},
		{"an SSH server of its own", described(softwarereport.Library{Name: catalogue.Dropbear, UpstreamVersion: "2022.83", Path: "/usr/sbin/dropbear"}, softwarereport.InsideSSHServer), hostreport.Report{}, no, "this server has no post-quantum key exchange", ""},
		{"rustls", softwarereport.Library{Name: catalogue.Rustls, UpstreamVersion: "0.23.40", Path: "/opt/tool", Description: softwarereport.InsideRust + ", with aws-lc-rs 1.17.1", Capabilities: []string{catalogue.MLKEM}}, hostreport.Report{}, yes, "supports ML-KEM, through aws-lc-rs 1.17.1", ""},
		{"rustls, no word of what with", softwarereport.Library{Name: catalogue.Rustls, Path: "/opt/tool", Capabilities: []string{catalogue.MLKEM}}, hostreport.Report{}, yes, "supports ML-KEM", ""},
		{"rustls, without", softwarereport.Library{Name: catalogue.Rustls, Path: "/opt/tool", Primitives: []string{"X25519"}}, hostreport.Report{}, no, "no ML-KEM", ""},
		{"rustls, nothing read", softwarereport.Library{Name: catalogue.Rustls, Path: "/opt/tool", Description: softwarereport.InsideRust + ", with both"}, hostreport.Report{}, unknown, "cannot tell: built both", ""},
		{"libssh, a list not its own that forbids", system("libssh", "0.12.0", catalogue.MLKEM), hostreport.Report{CryptoPolicy: &cryptopolicyreport.Policy{Name: "SSH", SSHServerKeyExchange: classical, TLSGroups: pq}}, no, "SSH allows no post-quantum SSH key exchange", ""},
		{"a newer one", described(softwarereport.Library{Name: "PuTTY", UpstreamVersion: "0.83", Path: "/opt/putty", Capabilities: []string{catalogue.MLKEM}}, softwarereport.InsideSSHClient), hostreport.Report{}, yes, "has ML-KEM", "ML-KEM-768"},
	} {
		report := c.report
		report.Libraries = append([]softwarereport.Library{c.library}, report.Libraries...)
		parts := Finder{}.Stacks(&report)
		if c.answer == "" {
			if len(parts) != 0 {
				t.Errorf("%s: counted: %+v", c.name, parts)
			}
			continue
		}
		if len(parts) != 1 {
			t.Errorf("%s: %d parts, want 1", c.name, len(parts))
			continue
		}
		part := parts[0]
		if part.PostQuantum != c.answer || !strings.Contains(part.Why, c.says) {
			t.Errorf("%s: %q (%s), want %q with %q", c.name, part.PostQuantum, part.Why, c.answer, c.says)
		}
		if c.restsOn != "" && !slices.Contains(part.RestsOn, c.restsOn) {
			t.Errorf("%s: rests on %q, want %s", c.name, part.RestsOn, c.restsOn)
		}
		if server := c.library.Description == softwarereport.InsideSSHServer; server && part.Idle != subject.IdleNotKnown {
			t.Errorf("%s: an SSH server counts, running or not: %q", c.name, part.Idle)
		}
		if part.Bundled != (c.library.FoundBy == "disk search") {
			t.Errorf("%s: bundled = %v", c.name, part.Bundled)
		}
	}
}

// TestListAllows: each post-quantum algorithm a policy's list rests on is
// named once, and the classical half of a hybrid is not one of them.
func TestListAllows(t *testing.T) {
	list := []settingreport.Algorithm{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}, {Name: "SecP256r1MLKEM768", Primitives: []string{"P-256", "ML-KEM-768"}}, {Name: "x25519", Primitives: []string{"X25519"}}}
	got := listAllows(&cryptopolicyreport.Policy{Name: "P"}, "", list, "TLS group")
	if !got.allowed || !slices.Equal(got.restsOn, []string{"ML-KEM-768"}) || got.why != "the crypto policy P allows X25519MLKEM768, SecP256r1MLKEM768" {
		t.Errorf("%+v", got)
	}
}

// TestBuiltInName: the program's file says what it is, unless it is a Node.js
// or an Electron called something else.
func TestBuiltInName(t *testing.T) {
	for _, c := range []struct{ path, description, want string }{
		{"/usr/bin/node", softwarereport.InsideNode, "OpenSSL 3.5.1 in node"},
		{"/c/node.exe", softwarereport.InsideNode, "OpenSSL 3.5.1 in node.exe"},
		{"/opt/code-tunnel", softwarereport.InsideNode, "OpenSSL 3.5.1 in code-tunnel (Node.js)"},
		{"/opt/app", softwarereport.InsideElectron + " 45.6.1", "OpenSSL 3.5.1 in app (Electron 45.6.1)"},
		{"/opt/app", softwarereport.InsideProgram, "OpenSSL 3.5.1 in app"},
	} {
		if got := builtInName(softwarereport.Library{Name: "OpenSSL", UpstreamVersion: "3.5.1", Path: c.path, Description: c.description}); got != c.want {
			t.Errorf("%s: %q, want %q", c.path, got, c.want)
		}
	}
}
