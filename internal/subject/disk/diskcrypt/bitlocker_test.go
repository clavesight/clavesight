package diskcrypt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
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
	edKey, edPrivate, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKIXPublicKey(edKey)
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certificate, _ := x509.CreateCertificate(rand.Reader, template, template, edKey, edPrivate)
	signed, _ := x509.CreateCertificate(rand.Reader, template, template, &rsaKey.PublicKey, rsaKey)
	for _, test := range []struct {
		name, key, primitive string
	}{
		{"RSA", base64.StdEncoding.EncodeToString(rsaDER), "RSA-2048"},
		{"EC", base64.StdEncoding.EncodeToString(ecDER), "P-256"},
		{"a certificate", base64.StdEncoding.EncodeToString(signed), "RSA-2048"},
		{"PKCS #1", base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)), "RSA-2048"},
		{"another algorithm", base64.StdEncoding.EncodeToString(edDER), ""},
		{"a certificate of another algorithm", base64.StdEncoding.EncodeToString(certificate), ""},
		{"not Base64", "*", ""},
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

// What is said of each protector and state.
func TestBitLockerDetails(t *testing.T) {
	const old = "TPM 1.2 seals the key with its RSA-2048 root key, whose private half stays in the chip"
	const oldAndMore = "TPM 1.2 uses RSA; whether the PIN or startup key also protects the key has not been established"
	const unread = "the TPM's version could not be read, and a TPM 1.2 would use RSA"
	for _, test := range []struct {
		tpm       string
		protector int
		want      string // type/detail/primitive/public key/unknown
	}{
		{"2.0", 1, "TPM///false/false"},
		{"2.0", 5, "TPM/with a startup key file//false/false"},
		{"1.2", 1, "TPM/" + old + "/RSA-2048/true/false"},
		{"1.2", 6, "TPM/with a PIN and a startup key file; " + oldAndMore + "/RSA-2048/false/true"},
		{"", 1, "TPM/" + unread + "//false/true"},
		{"", 4, "TPM/with a PIN; " + unread + "//false/true"},
		{"1.2", 2, "external key file (USB stick)///false/false"},
		{"", 3, "recovery password///false/false"},
		{"", 7, "certificate/smart card or data recovery agent: RSA or elliptic curve//true/false"},
		{"", 9, "Network Unlock/a server's certificate (RSA)//true/false"},
		{"", 10, "Active Directory account or group/whether this uses public-key cryptography has not been established//false/true"},
		{"", 11, "other/a kind of key protector not known to Clavesight//false/true"},
	} {
		result, err := parseBitLocker(fmt.Appendf(nil, `{"tpm":%q,"volumes":[{"drive":"C:","protection":1,"conversion":1,"method":7,"protectors":[{"type":%d}]}]}`, test.tpm, test.protector))
		if err != nil {
			t.Fatal(err)
		}
		m := result.Volumes[0].Unlock[0]
		if got := fmt.Sprintf("%s/%s/%s/%v/%v", m.Type, m.Detail, m.Primitive, m.PublicKey, m.Unknown); got != test.want {
			t.Errorf("TPM %q, protector %d:\ngot  %s\nwant %s", test.tpm, test.protector, got, test.want)
		}
	}
	for _, test := range []struct {
		protection, conversion, method int
		want                           string
	}{
		{0, 0, 0, ""}, // not encrypted
		{1, 1, 7, "C: aes-xts/512 false"},
		{0, 1, 7, "C: aes-xts/512 true"},  // suspended
		{0, 0, 6, "C: aes-xts/256 false"}, // about to be encrypted
		{2, 1, 0, "C: /0 false"},          // locked: nothing is said of the cipher
	} {
		result, err := parseBitLocker(fmt.Appendf(nil, `{"volumes":[{"drive":"C:","device":"x","protection":%d,"conversion":%d,"method":%d}]}`, test.protection, test.conversion, test.method))
		got := ""
		for _, v := range result.Volumes {
			got += fmt.Sprintf("%s %s/%d %v", v.Device, v.Cipher, v.KeyBits, v.Unprotected)
		}
		if err != nil || got != test.want {
			t.Errorf("%+v: %v %q", test, err, got)
		}
	}
	if _, err := parseBitLocker([]byte("PowerShell is not here")); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Errorf("no answer: %v", err)
	}
	if _, err := parseBitLocker([]byte(`{"failed":"Other","message":" why "}`)); err == nil || err.Error() != "asking about BitLocker failed: why" {
		t.Errorf("another failure: %v", err)
	}
}
