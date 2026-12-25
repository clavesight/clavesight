package containerpaths

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// MaxNames is how many images a report names in one place.
const MaxNames = 3

// nameless recognises an image that has only a number: what a build leaves behind, or an
// image whose name a newer one took. (Docker's in its two stores, and Podman's.)
var nameless = regexp.MustCompile(` \(untagged\)$|(^| )moby-dangling@| image [0-9a-f]{12}$`)

// SortNames puts names in order, with images that have only a number last: they say
// little to a reader, and a long list is cut off.
func SortNames(names []string) {
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a, b))
	})
}

func rank(name string) int {
	if nameless.MatchString(name) {
		return 1
	}
	return 0
}

// ListNames sorts names and joins them, a few at most, with how many more there are.
func ListNames(names []string) string {
	SortNames(names)
	switch more := len(names) - MaxNames; {
	case more == 1:
		return strings.Join(names[:MaxNames], ", ") + ", 1 other"
	case more > 1:
		return fmt.Sprintf("%s, %d others", strings.Join(names[:MaxNames], ", "), more)
	}
	return strings.Join(names, ", ")
}
