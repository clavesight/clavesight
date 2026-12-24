//go:build !linux && !windows && !freebsd

package running

// Read is not supported on this system.
func Read(settings []StartSetting) (Result, error) { return Result{}, ErrNotSupported }

// ReadContainer is not supported on this system.
func ReadContainer(int, []StartSetting) (Result, error) { return Result{}, ErrNotSupported }
