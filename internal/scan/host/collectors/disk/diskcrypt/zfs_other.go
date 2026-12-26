//go:build !linux && !freebsd

package diskcrypt

// ReadZFS finds nothing: ZFS is read on Linux and FreeBSD.
func ReadZFS() ([]Volume, error) { return nil, nil }
