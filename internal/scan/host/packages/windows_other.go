//go:build !windows

package packages

// WindowsPrograms returns nothing: this is not Windows.
func WindowsPrograms() ([]Package, error) { return nil, nil }
