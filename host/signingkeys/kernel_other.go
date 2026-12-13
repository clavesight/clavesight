//go:build !linux

package signingkeys

// ReadKernelKeys is for Linux only: other systems' kernels sign their
// modules differently (FreeBSD does not check them at all), and are not
// read.
func ReadKernelKeys(root string) *KernelKeys {
	return nil
}
