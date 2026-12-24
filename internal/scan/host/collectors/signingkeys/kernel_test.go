package signingkeys

import "testing"

// procKeysSample is /proc/keys as root on AlmaLinux 10 (cut down), with
// an ECDSA key and an ML-DSA key added to show their names.
const procKeysSample = `00b9ecad I--Q---     1 perm 0c030000     0 65534 keyring   .user_reg: 8
3cf78d0e I------     1 perm 1f0b0000     0     0 keyring   .builtin_trusted_keys: 3
2e3ec475 I------     1 perm 1f0f0000     0     0 keyring   .secondary_trusted_keys: 2
1f56666f I------     2 perm 1f0b0000     0     0 keyring   .machine: empty
15c86c7f I------     1 perm 1f0b0000     0     0 keyring   .platform: 1
0c5a6d2a I------     1 perm 1f0b0000     0     0 keyring   .blacklist: 2
07e491c8 I------     1 perm 1f030000     0     0 asymmetri AlmaLinux kernel signing key: 0ffb1d0b518f4bf0d0abedc06d24afaa80038e9b: X509.rsa 80038e9b []
206b32fe I------     1 perm 1f030000     0     0 asymmetri AlmaLinux IMA CA: e1652c7fe0ecd501d48e5cff2bddd146e2285b8b: X509.rsa e2285b8b []
11111111 I------     1 perm 1f030000     0     0 asymmetri Test ECDSA key: aabbccdd: X509.ecdsa-nist-p384 aabbccdd []
22222222 I------     1 perm 1f030000     0     0 asymmetri Added key: 1234: X509.mldsa65 1234 []
33333333 I------     1 perm 1f030000     0     0 asymmetri Microsoft Corporation UEFI CA 2011: 13adbf4309bd82709c8cd54f316ed522988a1bd4: X509.rsa 988a1bd4 []
44444444 I------     1 perm 1f010000     0     0 blacklist bin:d0e4...
55555555 I------     1 perm 1f010000     0     0 blacklist tbs:a1b2...
`

func TestKernelKeys(t *testing.T) {
	members := map[uint32][]uint32{
		0x3cf78d0e: {0x07e491c8, 0x206b32fe, 0x11111111},
		0x2e3ec475: {0x3cf78d0e, 0x22222222}, // .secondary holds .builtin, and a key of its own
		0x15c86c7f: {0x33333333},
		0x0c5a6d2a: {0x44444444, 0x55555555},
	}
	keys, refused, found := kernelKeysFrom(procKeysSample, func(serial uint32) []uint32 { return members[serial] })
	if !found || refused != 2 || len(keys) != 5 {
		t.Fatalf("found %v, refused %d, keys %+v", found, refused, keys)
	}
	want := []string{
		".builtin_trusted_keys|AlmaLinux kernel signing key|RSA|",
		".builtin_trusted_keys|AlmaLinux IMA CA|RSA|",
		".builtin_trusted_keys|Test ECDSA key|ECDSA|P-384",
		".secondary_trusted_keys|Added key|ML-DSA-65|",
		".platform|Microsoft Corporation UEFI CA 2011|RSA|",
	}
	for i, k := range keys {
		got := k.Keyring + "|" + k.Name + "|" + k.Algorithm + "|" + k.Curve
		if got != want[i] {
			t.Errorf("key %d: got %s, want %s", i, got, want[i])
		}
	}
	if keys[0].KeyID != "0ffb1d0b518f4bf0d0abedc06d24afaa80038e9b" {
		t.Errorf("key ID: %s", keys[0].KeyID)
	}

	// Not root: /proc/keys shows only the user's own keys.
	if _, _, found := kernelKeysFrom("1a07a656 I--Q---     4 perm 1f3f0000  1000 65534 keyring   _uid.1000: empty\n",
		func(uint32) []uint32 { return nil }); found {
		t.Error("without the built-in keyring nothing should be found")
	}
}

func TestKernelSettings(t *testing.T) {
	k := &KernelKeys{}
	parseKernelConfig("# comment\nCONFIG_MODULE_SIG_FORMAT=y\nCONFIG_MODULE_SIG=y\nCONFIG_MODULE_SIG_HASH=\"sha512\"\n# CONFIG_MODULE_SIG_FORCE is not set\n", k)
	if !k.Settings || !k.ModuleSigning || k.Forced || k.Hash != "sha512" {
		t.Errorf("got %+v", k)
	}
	k = &KernelKeys{}
	parseKernelConfig("CONFIG_64BIT=y\n", k)
	if !k.Settings || k.ModuleSigning {
		t.Errorf("a kernel built without module signing: %+v", k)
	}
	if got := lockdownMode("none [integrity] confidentiality\n"); got != "integrity" {
		t.Errorf("lockdown: %q", got)
	}
}

func TestKernelAlgorithms(t *testing.T) {
	for name, want := range map[string]string{
		"rsa": "RSA ", "ecdsa-nist-p192": "ECDSA P-192", "ecdsa-nist-p256": "ECDSA P-256", "ecdsa-nist-p521": "ECDSA P-521",
		"ecdsa-new": "ECDSA ", "mldsa44": "ML-DSA-44 ", "ml-dsa-87": "ML-DSA-87 ", "ecrdsa": "EC-RDSA ", "sm2": "SM2 ", "other": "other ",
	} {
		if algorithm, curve := kernelAlgorithm(name); algorithm+" "+curve != want {
			t.Errorf("%s: %s %s, want %s", name, algorithm, curve, want)
		}
	}
	// A name may hold ": " itself, and a description may be no key's.
	if k := describeKernelKey(".ima", "Maker: Unit 1: ab12: X509.rsa ab12 []"); k.Name != "Maker: Unit 1" || k.KeyID != "ab12" || k.Algorithm != "RSA" {
		t.Errorf("a name with a colon: %+v", k)
	}
	if k := describeKernelKey(".ima", "something: else"); k.Name != "something: else" || k.Algorithm != "" || k.KeyID != "" {
		t.Errorf("no key's description: %+v", k)
	}
	if keys := parseProcKeys("too short\nnothex I 1 perm 1 0 0 keyring .x: 1\n0000000a I 1 perm 1 0 0 keyring .y: 1\n"); len(keys) != 1 || keys[10].description != ".y: 1" {
		t.Errorf("lines that are not keys: %+v", keys)
	}
	if got := lockdownMode("none"); got != "" {
		t.Errorf("no mode marked: %q", got)
	}
}
