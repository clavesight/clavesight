// Package licences holds the licences of Clavesight and of the libraries built
// into it. Those libraries' licences ask that their text goes with every copy
// of the program, so it is part of the program ("clavesight licences"), and a
// release offers the same file beside its downloads.
//
// licences.txt is made from the licence files of the libraries themselves.
// After adding or updating a library, run
//
//	go test ./internal/licences -update
//
// The package's test fails until the file matches.
package licences

import (
	_ "embed"
	"strings"
)

//go:embed licences.txt
var text string

// Text gives every licence, as one page of plain text.
func Text() string {
	// A checkout on Windows may have changed the line endings.
	return strings.ReplaceAll(text, "\r\n", "\n")
}
