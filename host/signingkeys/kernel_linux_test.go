package signingkeys

import "testing"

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
