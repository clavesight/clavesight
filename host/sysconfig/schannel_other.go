//go:build !windows

package sysconfig

// SChannel exists only on Windows: elsewhere there is nothing to read.

// ReadSystemSChannel returns nil: this is not Windows.
func ReadSystemSChannel(build int) *SChannel { return nil }

// ReadSystemWindowsFIPS returns FIPSUnknown: this is not Windows.
func ReadSystemWindowsFIPS() string { return FIPSUnknown }

// ReadSystemDotNet: there is no .NET Framework to read here.
func ReadSystemDotNet(is64 bool) *DotNet { return nil }

// ReadSystemWinHTTP: there is no WinHTTP to read here.
func ReadSystemWinHTTP(is64 bool) []WinHTTPSetting { return nil }
