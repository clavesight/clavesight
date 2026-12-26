//go:build !freebsd

package diskcrypt

import "errors"

// ReadGELI only works on FreeBSD.
func ReadGELI() (Result, error) {
	return Result{}, errors.New("GELI is read only on FreeBSD")
}
