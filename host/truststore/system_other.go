//go:build !windows

package truststore

// ReadSystemWindows reads nothing on systems other than Windows.
func ReadSystemWindows() *Result {
	return nil
}
