//go:build !windows

package winhttp

// readSystem returns nothing: there is no WinHTTP to read here.
func readSystem(is64 bool) []Setting { return nil }
