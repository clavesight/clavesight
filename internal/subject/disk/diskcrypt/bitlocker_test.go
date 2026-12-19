package diskcrypt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseBitLocker(t *testing.T) {
	result, err := parseBitLocker([]byte(`{"volumes":[
		{"drive":"C:","protection":0,"conversion":0,"method":0,"protectors":[]},
		{"drive":"E:","protection":1,"conversion":1,"method":6,"protectors":[{"type":3},{"type":7},{"type":7}]},
		{"drive":"","device":"\\\\?\\Volume{1}\\","protection":0,"conversion":1,"method":4,"protectors":[{"type":8}]}]}`))
	if err != nil || len(result.Volumes) != 2 {
		t.Fatalf("%v %+v", err, result)
	}
	v := result.Volumes[0]
	if v.Cipher != "aes-xts" || v.KeyBits != 256 || len(v.Unlock) != 2 || !v.Unlock[1].PublicKey || v.Unprotected {
		t.Errorf("%+v", v)
	}
	if v := result.Volumes[1]; !v.Unprotected || !strings.Contains(v.Device, "Volume{1}") {
		t.Errorf("%+v", v)
	}
	if result, err := parseBitLocker([]byte(`{"failed":"InvalidNamespace"}`)); err != nil || len(result.Volumes) != 0 {
		t.Errorf("not installed: %v %+v", err, result)
	}
	if _, err := parseBitLocker([]byte(`{"failed":"AccessDenied"}`)); !errors.Is(err, ErrNeedsAdministrator) {
		t.Errorf("denied: %v", err)
	}
	for _, forbidden := range []string{"NumericalPassword", "ExternalKey'", "GetKeyProtectorKey"} {
		if strings.Contains(bitLockerScript, forbidden) {
			t.Errorf("the script must not ask for secrets: %s", forbidden)
		}
	}
	if strings.Contains(bitLockerScript, `"`) {
		t.Error("the script must not contain double quotes")
	}
}

// A TPM 1.2 seals with RSA, a TPM 2.0 does not.
func TestBitLockerTPMVersion(t *testing.T) {
	for _, test := range []struct {
		version            string
		protector          string
		publicKey, unknown bool
	}{
		{"2.0, 0, 1.64", "1", false, false},
		{"2.0, 0, 1.64", "4", false, false},
		{"1.2, 2, 3", "1", true, false},
		{"1.2, 2, 3", "4", false, true},
		{"", "1", false, true},
	} {
		result, err := parseBitLocker([]byte(`{"tpm":"` + test.version + `","volumes":[{"drive":"C:","protection":1,"conversion":1,"method":6,"protectors":[{"type":` + test.protector + `}]}]}`))
		if err != nil || len(result.Volumes) != 1 {
			t.Fatalf("%v %+v", err, result)
		}
		if m := result.Volumes[0].Unlock[0]; m.PublicKey != test.publicKey || m.Unknown != test.unknown {
			t.Errorf("TPM %q, protector %s: %+v", test.version, test.protector, m)
		}
	}
}

// A certificate protector is reported with its key's algorithm and size and
// the thumbprint, whether Windows gives the key as a certificate or as a
// bare public key.
func TestBitLockerCertificateProtector(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	ecDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	for _, test := range []struct {
		name, key, primitive string
	}{
		{"RSA", base64.StdEncoding.EncodeToString(rsaDER), "RSA-2048"},
		{"EC", base64.StdEncoding.EncodeToString(ecDER), "P-256"},
		{"unreadable", "AAAA", ""},
		{"none", "", ""},
	} {
		result, err := parseBitLocker([]byte(`{"volumes":[{"drive":"E:","protection":1,"conversion":1,"method":6,` +
			`"protectors":[{"type":7,"thumbprint":"ABCD","key":"` + test.key + `"}]}]}`))
		if err != nil || len(result.Volumes) != 1 {
			t.Fatalf("%s: %v %+v", test.name, err, result)
		}
		m := result.Volumes[0].Unlock[0]
		if !m.PublicKey || m.Primitive != test.primitive || !strings.Contains(m.Detail, "ABCD") {
			t.Errorf("%s: %+v", test.name, m)
		}
		if test.primitive != "" && !strings.Contains(m.Detail, test.primitive) {
			t.Errorf("%s: the detail does not name the key: %q", test.name, m.Detail)
		}
	}
}

// TestPowerShellLoadsOnlyWindowsModules checks that the module path is set
// before anything else runs, and that the user's .NET settings are not
// passed on: either would let a user's file run elevated.
func TestPowerShellLoadsOnlyWindowsModules(t *testing.T) {
	first, _, _ := strings.Cut(bitLockerScript, "\n")
	if want := `$env:PSModulePath = $PSHOME + '\Modules'`; first != want {
		t.Errorf("the script starts %q, want %q", first, want)
	}

	got := powerShellEnvironment([]string{"SystemRoot=C:\\Windows", "COR_ENABLE_PROFILING=1",
		"cor_profiler_path=C:\\evil.dll", "COMPlus_Version=v2", "DOTNET_STARTUP_HOOKS=x",
		"CORECLR_PROFILER=x", "APPDOMAIN_MANAGER_TYPE=x", "TEMP=C:\\Temp"})
	if want := []string{"SystemRoot=C:\\Windows", "TEMP=C:\\Temp"}; !slices.Equal(got, want) {
		t.Errorf("environment %q, want %q", got, want)
	}
}
