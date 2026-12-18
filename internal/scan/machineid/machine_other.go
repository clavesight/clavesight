//go:build !linux && !windows && !darwin && !freebsd

package machineid

// systemMachineID: on other systems (OpenBSD, NetBSD and so on) no machine ID is
// read, so the network card's address or the host name is used instead.
func systemMachineID() string { return "" }
