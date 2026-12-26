package disk

import (
	"strings"
	"testing"
)

func TestFirstFew(t *testing.T) {
	names := strings.Split("a b c d e f g", " ")
	if got := firstFew(names); got != "a, b, c, d, e and 2 more" {
		t.Error(got)
	}
	if got := firstFew(names[:6]); got != "a, b, c, d, e, f" {
		t.Error(got)
	}
}
