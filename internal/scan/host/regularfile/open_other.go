//go:build !unix

package regularfile

// nonBlocking is not needed here: Windows' named pipes are not files that
// are met in folders.
const nonBlocking = 0
