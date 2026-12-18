package vercmp

import (
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		version string
		want    []int
	}{
		{"3.5.0", []int{3, 5, 0}},
		{"3.5", []int{3, 5}},
		{"18", []int{18}},
		{"3.6.0-alpha1", []int{3, 6, 0}},
		{"3.5.1+quic", []int{3, 5, 1}},
		{"3.5.0.1", []int{3, 5, 0, 1}},
		{"1.1.1k", []int{1, 1, 1}},
		{"9.9p1", []int{9, 9}},
		{"10.0.p1", []int{10, 0}},
		{"1.24rc1", []int{1, 24}},
		{"3.5.0-1ubuntu2", []int{3, 5, 0}},
		{"", nil},
		{"v3.5.0", nil},
		{" 3.5.0", nil},
		{"1:3.5.0", nil},
		{"99999999999999999999", nil},
	} {
		got, ok := Parse(c.version)
		if ok != (c.want != nil) || !slices.Equal(got, c.want) {
			t.Errorf("Parse(%q) = %v, %v; want %v", c.version, got, ok, c.want)
		}
	}
}

func TestAtLeastAndBefore(t *testing.T) {
	for _, c := range []struct {
		version         string
		atLeast, before bool
	}{
		{"3.5", true, false},
		{"3.5.0", true, false},
		{"3.6.0-alpha1", true, false},
		{"4", true, false},
		{"3.4.9", false, true},
		{"3", false, true},
		{"", false, false},
		{"unknown", false, false},
	} {
		if got := AtLeast(c.version, 3, 5, 0); got != c.atLeast {
			t.Errorf("AtLeast(%q) = %v", c.version, got)
		}
		if got := Before(c.version, 3, 5, 0); got != c.before {
			t.Errorf("Before(%q) = %v", c.version, got)
		}
	}
	if Major("18.1") != 18 || Major("x") != 0 {
		t.Error("Major is wrong")
	}
}

// A version that can be read is either before or at least any other; one
// that cannot is neither.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{"3.5.0", "9.9p1", "1:2", "1..2", "-1", "3.5.0\x00"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, version string) {
		atLeast, before := AtLeast(version, 3, 5), Before(version, 3, 5)
		if readable := Readable(version); atLeast == before && (atLeast || readable) {
			t.Errorf("%q: readable %v, at least %v, before %v", version, readable, atLeast, before)
		}
	})
}
