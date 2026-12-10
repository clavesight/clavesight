//go:build !windows

package wincrypto

// SystemFiles returns nothing: this is not Windows.
func SystemFiles() ([]SystemFile, []string) { return []SystemFile{}, nil }

// Algorithms returns nothing: this is not Windows.
func Algorithms() ([]Algorithm, error) { return nil, nil }
