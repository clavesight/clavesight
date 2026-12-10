//go:build !windows

package certificates

// ReadSystem finds nothing: only Windows' certificate stores are read so
// far.
func ReadSystem() *Result { return &Result{} }
