//go:build unix

package regularfile

import "syscall"

// nonBlocking makes opening a named pipe return at once instead of waiting.
const nonBlocking = syscall.O_NONBLOCK
