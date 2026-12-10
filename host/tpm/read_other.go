//go:build !linux && !windows && !freebsd

package tpm

// Read is not done on other systems.
func Read(root string) *Info { return nil }
