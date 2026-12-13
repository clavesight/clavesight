//go:build !windows

package certificates

// ReadSystem finds nothing: only Windows' certificate stores are read so
// far.
func ReadSystem() *Result { return &Result{} }

// ReadOtherSystemStores finds nothing: there are no certificate stores.
func ReadOtherSystemStores() ([]StoreCertificate, []string) { return nil, nil }
