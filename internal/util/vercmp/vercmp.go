// Package vercmp compares the version numbers software gives itself.
//
// Versions come from library files, package managers and programs, each
// with its own habits: "1.1.1k", "3.6.0-alpha1", "3.5.1+quic", "9.9p1",
// "go1.24rc1" (the caller takes the "go" off). Only the numbers a version
// starts with are compared, so a pre-release counts as its release.
//
// AtLeast and Before are both false for a version that cannot be read, so
// that "not known to be new enough" is never taken for "old". A caller for
// which the difference matters asks Readable first.
package vercmp

import "strconv"

// Parse reads the dot-separated numbers a version starts with: "3.6.0-rc1"
// gives 3, 6, 0. It fails for a version that does not start with a number,
// and for one with a distribution's epoch ("1:3.5.0"), whose first number
// is not the software's.
func Parse(version string) (numbers []int, ok bool) {
	rest := version
	for {
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end == 0 {
			break
		}
		n, err := strconv.Atoi(rest[:end])
		if err != nil {
			return nil, false // too long to be a version number
		}
		numbers = append(numbers, n)
		rest = rest[end:]
		if rest == "" || rest[0] != '.' {
			break
		}
		rest = rest[1:]
	}
	if len(numbers) == 1 && rest != "" && rest[0] == ':' {
		return nil, false
	}
	return numbers, len(numbers) > 0
}

// Readable says whether the version can be compared.
func Readable(version string) bool {
	_, ok := Parse(version)
	return ok
}

// AtLeast says whether the version is known to be the one given or later.
// Numbers the version does not have count as 0 ("3.5" is at least 3.5.0).
func AtLeast(version string, want ...int) bool {
	numbers, ok := Parse(version)
	return ok && !less(numbers, want)
}

// Before says whether the version is known to be earlier than the one
// given.
func Before(version string, want ...int) bool {
	numbers, ok := Parse(version)
	return ok && less(numbers, want)
}

// Major is the number the version starts with, or 0 if it cannot be read.
func Major(version string) int {
	numbers, ok := Parse(version)
	if !ok {
		return 0
	}
	return numbers[0]
}

func less(numbers, want []int) bool {
	for i, w := range want {
		n := 0
		if i < len(numbers) {
			n = numbers[i]
		}
		if n != w {
			return n < w
		}
	}
	return false
}
