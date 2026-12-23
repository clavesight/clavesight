package containers

import "golang.org/x/sys/unix"

// attribute reads a short extended attribute of a file, "" if it has none or
// it cannot be read. A link is not followed.
func attribute(path, name string) string {
	value := make([]byte, 16) // the ones asked for are one letter
	n, err := unix.Lgetxattr(path, name, value)
	if err != nil || n < 0 || n > len(value) {
		return ""
	}
	return string(value[:n])
}
