// Package wording holds small helpers for the sentences clavesight writes,
// so that every report says things the same way.
package wording

import (
	"strconv"
	"strings"
)

// Count writes a number with a noun that agrees with it: "1 server",
// "3 servers", "0 servers". The plural is the noun with "s" added, or "es"
// after a noun ending in "s" ("3 processes"), which is right for every
// noun clavesight counts; one that is not would need its own case here.
func Count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "s") {
		return strconv.Itoa(n) + " " + noun + "es"
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// Were is "was" for one and "were" for any other number, to go after
// Count: "1 line was", "3 lines were".
func Were(n int) string {
	if n == 1 {
		return "was"
	}
	return "were"
}

// Are is "is" for one and "are" for any other number, to go after Count:
// "1 line is", "3 lines are".
func Are(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}
