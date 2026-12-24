package servicesettings

// The OpenSSL commands that a directive of nginx, Apache or lighttpd can hand on.

import (
	"slices"
	"strings"
)

// commandRestriction judges an OpenSSL command handed on by a directive: its
// name and value ("Groups prime256v1").
func commandRestriction(text string) (why, fix string) {
	command, value, _ := strings.Cut(text, " ")
	if strings.Contains(value, "$") {
		return "", ""
	}
	switch strings.ToLower(command) {
	case "groups", "curves":
		return groupList(value)
	case "maxprotocol":
		if slices.Contains(belowTLS13, strings.ToLower(value)) {
			return noTLS13, "set it to `TLSv1.3`, or remove the line"
		}
	}
	return "", ""
}
