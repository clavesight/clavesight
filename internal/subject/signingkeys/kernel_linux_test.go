package signingkeys

import (
	"bytes"
	"compress/gzip"
	"os"
	"testing"
)

func TestReadKernelKeysFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "proc/sys/kernel/osrelease", "6.12.118+deb13-amd64\n")
	write(t, root, "boot/config-6.12.118+deb13-amd64", "CONFIG_MODULE_SIG=y\nCONFIG_MODULE_SIG_HASH=\"sha256\"\n")
	write(t, root, "sys/module/module/parameters/sig_enforce", "N\n")
	write(t, root, "sys/kernel/security/lockdown", "[none] integrity confidentiality\n")
	k := ReadKernelKeys(root)
	if k.Release != "6.12.118+deb13-amd64" || !k.ModuleSigning || k.Hash != "sha256" || k.SigEnforce || k.Lockdown != "none" {
		t.Errorf("got %+v", k)
	}
	if ReadKernelKeys(t.TempDir()) != nil {
		t.Error("without /proc there is no running kernel to describe")
	}
}

// The kernel's build settings can be in four places: the first found counts.
func TestKernelConfigPlaces(t *testing.T) {
	packed := &bytes.Buffer{}
	w := gzip.NewWriter(packed)
	w.Write([]byte("CONFIG_MODULE_SIG=y\nCONFIG_MODULE_SIG_FORCE=y\nCONFIG_MODULE_SIG_HASH=\"proc\"\n"))
	w.Close()
	config := func(hash string) string { return "CONFIG_MODULE_SIG=y\nCONFIG_MODULE_SIG_HASH=\"" + hash + "\"\n" }
	places := []struct{ path, text, hash string }{
		{"proc/config.gz", packed.String(), "proc"},
		{"lib/modules/6.1/config", config("lib"), "lib"},
		{"usr/lib/modules/6.1/config", config("usr"), "usr"},
		{"boot/config-6.1", config("boot"), "boot"},
	}
	root := t.TempDir()
	write(t, root, "proc/sys/kernel/osrelease", "6.1\n")
	write(t, root, "sys/module/module/parameters/sig_enforce", "Y\n")
	if k := ReadKernelKeys(root); k.Settings || k.Hash != "" || !k.SigEnforce || k.Lockdown != "" {
		t.Errorf("no settings: %+v", k)
	}
	for _, place := range places { // each comes before the one added last
		write(t, root, place.path, place.text)
		if k := ReadKernelKeys(root); !k.Settings || !k.ModuleSigning || k.Hash != place.hash || k.Forced != (place.hash == "proc") {
			t.Errorf("%s: %+v", place.path, k)
		}
	}
	// A damaged config.gz is as none.
	root = t.TempDir()
	write(t, root, "proc/sys/kernel/osrelease", "6.1\n")
	write(t, root, "proc/config.gz", "not packed")
	if k := ReadKernelKeys(root); k.Settings {
		t.Errorf("damaged: %+v", k)
	}
}

// On the machine the test runs on, whatever it is, the keys are read or the
// reason is given.
func TestThisKernel(t *testing.T) {
	k := ReadKernelKeys("/")
	if k == nil {
		t.Skip("no /proc here")
	}
	if len(k.Keys) == 0 && k.NotRead == "" && os.Getuid() != 0 {
		t.Errorf("no keys and no reason: %+v", k)
	}
	if members := keyringMembers(0x7fffffff); len(members) != 0 {
		t.Errorf("a keyring that is not there: %v", members)
	}
}
