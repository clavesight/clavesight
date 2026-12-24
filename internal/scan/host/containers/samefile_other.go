//go:build !linux

package containers

import "io/fs"

// inode: only Linux has overlayfs, for which it is asked.
func inode(fs.FileInfo) uint64 { return 0 }
