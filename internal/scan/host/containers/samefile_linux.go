package containers

import (
	"io/fs"
	"syscall"
)

// inode gives a file's inode number, 0 if it is not known.
func inode(info fs.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Ino
	}
	return 0
}
