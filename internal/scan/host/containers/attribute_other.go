//go:build !linux

package containers

// attribute: only Linux has overlayfs, whose attributes are asked for.
func attribute(path, name string) string { return "" }
