//go:build !windows

package diskcrypt

import "errors"

// ReadBitLocker only works on Windows.
func ReadBitLocker() (Result, error) {
	return Result{}, errors.New("BitLocker is read only on Windows")
}
