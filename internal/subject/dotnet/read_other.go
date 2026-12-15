//go:build !windows

package dotnet

// readSystem returns nil: there is no .NET Framework to read here.
func readSystem(is64 bool) *Settings { return nil }
