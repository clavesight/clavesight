//go:build !windows

package sysconfig

// The registry exists only on Windows: elsewhere there is nothing to read.

// SystemRegistry returns nil: this is not Windows.
func SystemRegistry() Registry { return nil }

// ReadSystemWindowsFIPS returns FIPSUnknown: this is not Windows.
func ReadSystemWindowsFIPS() string { return FIPSUnknown }
