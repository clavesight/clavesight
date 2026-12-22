//go:build !windows

package running

// EnableDebugPrivilege is for Windows, the only system with that privilege.
func EnableDebugPrivilege() error { return ErrNotSupported }
