package schannel

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// fakeRegistry is a registry made of maps, for the tests.
type fakeRegistry struct {
	integers map[string]uint64   // key + "|" + name
	strings  map[string][]string // key + "|" + name
	subKeys  map[string][]string
}

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	v, ok := r.integers[key+"|"+name]
	return v, ok
}
func (r fakeRegistry) Strings(key, name string) ([]string, bool) {
	v, ok := r.strings[key+"|"+name]
	return v, ok
}
func (r fakeRegistry) SubKeys(key string) []string { return r.subKeys[key] }

// server2025Lists are the lists Windows Server 2025 (build 26100) has in
// its registry with nothing changed.
func server2025Lists() map[string][]string {
	return map[string][]string{
		localSSLKey + `\00010002|Functions`: {
			"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256",
			"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			"TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
			"TLS_RSA_WITH_NULL_SHA256", "TLS_PSK_WITH_AES_256_GCM_SHA384",
		},
		localSSLKey + `\00010002|EccCurves`: {"curve25519", "NistP256", "NistP384"},
		localSSLKey + `\00010003|Functions`: {"RSAE-PSS/SHA256", "RSA/SHA256", "RSA/SHA1", "ECDSA/SHA256"},
	}
}

// statuses gives "name side: status" for a list, for comparing.
func statuses(settings []SChannelSetting) []string {
	list := []string{}
	for _, s := range settings {
		list = append(list, strings.TrimSpace(s.Name+" "+s.Side)+": "+s.Status)
	}
	return list
}

func TestReadSChannelDefaults(t *testing.T) {
	s := ReadSChannel(fakeRegistry{strings: server2025Lists()}, 26100)

	want := []string{
		"SSL 2.0 server: " + StatusNotSupported, "SSL 2.0 client: " + StatusNotSupported,
		"SSL 3.0 server: disabled", "SSL 3.0 client: disabled",
		"TLS 1.0 server: enabled", "TLS 1.0 client: enabled",
		"TLS 1.1 server: enabled", "TLS 1.1 client: enabled",
		"TLS 1.2 server: enabled", "TLS 1.2 client: enabled",
		"TLS 1.3 server: enabled", "TLS 1.3 client: enabled",
		"DTLS 1.0 server: enabled", "DTLS 1.0 client: enabled",
		"DTLS 1.2 server: enabled", "DTLS 1.2 client: enabled",
	}
	if got := statuses(s.Protocols); !reflect.DeepEqual(got, want) {
		t.Errorf("protocols:\n got %v\nwant %v", got, want)
	}
	if s.Protocols[4].Setting != "Windows default (build 26100)" {
		t.Errorf("setting = %q", s.Protocols[4].Setting)
	}

	wantSuites := []string{
		"TLS_AES_256_GCM_SHA384: enabled", "TLS_AES_128_GCM_SHA256: enabled",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: enabled", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: enabled",
		"TLS_RSA_WITH_AES_256_GCM_SHA384: enabled", "TLS_RSA_WITH_3DES_EDE_CBC_SHA: enabled",
		"TLS_RSA_WITH_NULL_SHA256: " + StatusOnRequest, "TLS_PSK_WITH_AES_256_GCM_SHA384: " + StatusOnRequest,
	}
	if got := statuses(s.CipherSuites); !reflect.DeepEqual(got, wantSuites) {
		t.Errorf("suites:\n got %v\nwant %v", got, wantSuites)
	}
	if s.CipherSuitesFrom != "Windows' own list" || s.GroupsFrom != "Windows' own list" || s.SignatureSchemesFrom != "Windows' own list" {
		t.Errorf("from: %q %q %q", s.CipherSuitesFrom, s.GroupsFrom, s.SignatureSchemesFrom)
	}
	if len(s.Groups) != 3 || s.Groups[0].Name != "curve25519" || len(s.SignatureSchemes) != 4 {
		t.Errorf("groups %v, signatures %v", s.Groups, s.SignatureSchemes)
	}
	wantSizes := []SChannelKeySize{
		{"Diffie-Hellman, as a client", 1024, "Windows default"},
		{"Diffie-Hellman, as a server", 2048, "Windows default"},
		{"RSA key exchange, as a client", 1024, "Windows default"},
	}
	if !reflect.DeepEqual(s.KeySizes, wantSizes) {
		t.Errorf("key sizes = %v", s.KeySizes)
	}
}

// TestReadSChannelHardened checks settings an administrator (or a tool
// such as IIS Crypto) makes: versions switched off, group policy lists,
// and the older Ciphers and KeyExchangeAlgorithms switches.
func TestReadSChannelHardened(t *testing.T) {
	protocols := schannelKey + `\Protocols\`
	lists := server2025Lists()
	// Group policy writes the suite order as one comma-separated text.
	lists[policySSLKey+`\00010002|Functions`] = []string{"TLS_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA_P256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"}
	lists[policySSLKey+`\00010002|EccCurves`] = []string{"x25519_mlkem768", "curve25519"}
	registry := fakeRegistry{
		strings: lists,
		integers: map[string]uint64{
			protocols + `TLS 1.0\Server|Enabled`:                                        0,
			protocols + `TLS 1.0\Client|Enabled`:                                        1,
			protocols + `TLS 1.0\Client|DisabledByDefault`:                              1,
			protocols + `SSL 3.0\Server|Enabled`:                                        1,
			protocols + `SSL 2.0\Server|Enabled`:                                        1, // not in this Windows: ignored
			schannelKey + `\Ciphers\Triple DES 168|Enabled`:                             0,
			schannelKey + `\KeyExchangeAlgorithms\PKCS|Enabled`:                         0,
			schannelKey + `\KeyExchangeAlgorithms\Diffie-Hellman|ClientMinKeyBitLength`: 3072,
			schannelKey + `\Hashes\SHA|Enabled`:                                         0, // applied
			schannelKey + `\Hashes\SHA512|Enabled`:                                      0, // only shown
		},
		subKeys: map[string][]string{schannelKey + `\Hashes`: {"SHA", "SHA512"}},
	}
	s := ReadSChannel(registry, 26100)

	byName := map[string]SChannelSetting{}
	for _, p := range s.Protocols {
		byName[p.Name+" "+p.Side] = p
	}
	checks := map[string]string{
		"TLS 1.0 server": StatusDisabled, "TLS 1.0 client": StatusOnRequest,
		"SSL 3.0 server": StatusEnabled, "SSL 2.0 server": StatusNotSupported, "TLS 1.1 server": StatusEnabled,
	}
	for name, want := range checks {
		if got := byName[name].Status; got != want {
			t.Errorf("%s = %q (%s), want %q", name, got, byName[name].Setting, want)
		}
	}
	if !strings.HasPrefix(byName["TLS 1.0 server"].Setting, `Enabled=0 in SYSTEM\`) {
		t.Errorf("setting = %q", byName["TLS 1.0 server"].Setting)
	}

	wantSuites := []string{
		"TLS_AES_256_GCM_SHA384: enabled",
		"TLS_RSA_WITH_AES_256_GCM_SHA384: disabled",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA: disabled",
		"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384: enabled",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA_P256: disabled", // Hashes\SHA: HMAC-SHA-1
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: enabled",    // not SHA-1
	}
	if got := statuses(s.CipherSuites); !reflect.DeepEqual(got, wantSuites) {
		t.Errorf("suites:\n got %v\nwant %v", got, wantSuites)
	}
	// The first matching switch in the table is the one named.
	if !strings.Contains(s.CipherSuites[2].Setting, `Ciphers\Triple DES 168`) {
		t.Errorf("3DES setting = %q", s.CipherSuites[2].Setting)
	}
	if !strings.HasSuffix(s.CipherSuites[4].Setting, `Hashes\SHA`) {
		t.Errorf("SHA setting = %q", s.CipherSuites[4].Setting)
	}
	if s.CipherSuitesFrom != "group policy" || s.GroupsFrom != "group policy" || s.Groups[0].Name != "x25519_mlkem768" {
		t.Errorf("from %q %q, groups %v", s.CipherSuitesFrom, s.GroupsFrom, s.Groups)
	}
	if s.KeySizes[0].Bits != 3072 || !strings.HasPrefix(s.KeySizes[0].Setting, "ClientMinKeyBitLength=3072 in ") {
		t.Errorf("DH client size = %+v", s.KeySizes[0])
	}
	if len(s.OtherSettings) != 1 || !strings.HasPrefix(s.OtherSettings[0], `Enabled=0 in SYSTEM\`) || !strings.HasSuffix(s.OtherSettings[0], `\Hashes\SHA512`) {
		t.Errorf("other settings = %v", s.OtherSettings)
	}
}

// TestReadSChannelOlderWindows checks Windows Server 2019 (build 17763):
// no TLS 1.3 even if a setting names it, and no lists in the registry.
func TestReadSChannelOlderWindows(t *testing.T) {
	registry := fakeRegistry{integers: map[string]uint64{schannelKey + `\Protocols\TLS 1.3\Server|Enabled`: 1}}
	s := ReadSChannel(registry, 17763)
	for _, p := range s.Protocols {
		if p.Name == "TLS 1.3" && (p.Status != StatusNotSupported || (p.Side == "server" && !strings.Contains(p.Setting, "does not have it"))) {
			t.Errorf("TLS 1.3 %s: %q (%s)", p.Side, p.Status, p.Setting)
		}
	}
	if len(s.CipherSuites) != 0 || !strings.HasPrefix(s.CipherSuitesFrom, "not in the registry") {
		t.Errorf("suites %v from %q", s.CipherSuites, s.CipherSuitesFrom)
	}
	if s.GroupsFrom != "Windows' built-in default" || len(s.Groups) != 3 {
		t.Errorf("groups %v from %q", s.Groups, s.GroupsFrom)
	}
	// Windows Server 2012 R2 (build 9600): SSL 3.0 still on by default.
	old := ReadSChannel(fakeRegistry{}, 9600)
	if old.Protocols[2].Name != "SSL 3.0" || old.Protocols[2].Status != StatusEnabled {
		t.Errorf("SSL 3.0 on 2012 R2: %+v", old.Protocols[2])
	}
}

// Windows 10 (build 19045) lists the TLS 1.3 suites but has no TLS 1.3.
func TestTLS13SuitesBeforeServer2022(t *testing.T) {
	registry := fakeRegistry{strings: server2025Lists()}
	for build, want := range map[int]string{19045: StatusNotSupported, 26100: StatusEnabled} {
		got := statuses(ReadSChannel(registry, build).CipherSuites)
		if !slices.Contains(got, "TLS_AES_256_GCM_SHA384: "+want) {
			t.Errorf("build %d: %q", build, got)
		}
	}
}

// TestFIPSLeavesOutCurve25519: in FIPS mode curve25519 is left out; the
// other groups stay.
func TestFIPSLeavesOutCurve25519(t *testing.T) {
	on := fakeRegistry{strings: server2025Lists(), integers: map[string]uint64{sysconfig.WindowsFIPSKey + "|Enabled": 1}}
	s := ReadSChannel(on, 26100)
	got := statuses(s.Groups)
	want := []string{"curve25519: disabled", "NistP256: enabled", "NistP384: enabled"}
	if !reflect.DeepEqual(got, want) || !strings.Contains(s.Groups[0].Setting, "FipsAlgorithmPolicy") {
		t.Errorf("groups in FIPS mode: %v (%s)", got, s.Groups[0].Setting)
	}
}

// The Windows Server 2028 preview (build 29706) refuses TLS 1.0 and 1.1 by
// default, as a network scan of it showed; Windows 11 26H2 (26300) does not.
func TestTLS10DefaultOffFromServer2028Preview(t *testing.T) {
	for build, want := range map[int]string{26300: StatusEnabled, 29706: StatusDisabled} {
		s := ReadSChannel(fakeRegistry{strings: server2025Lists()}, build)
		got := statuses(s.Protocols)
		for _, name := range []string{"TLS 1.0 server", "TLS 1.0 client", "TLS 1.1 server", "TLS 1.1 client"} {
			if !slices.Contains(got, name+": "+want) {
				t.Errorf("build %d: %s is not %s in %v", build, name, want, got)
			}
		}
	}
}
