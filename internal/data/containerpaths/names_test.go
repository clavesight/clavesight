package containerpaths

import "testing"

// Images with a name come before those with a number, and the rest are counted.
func TestListNames(t *testing.T) {
	for _, test := range []struct {
		names []string
		want  string
	}{
		{nil, ""},
		{[]string{"Docker image b", "Docker image a"}, "Docker image a, Docker image b"},
		{[]string{"Podman image 08b265e91e3b", "Podman image web:1"}, "Podman image web:1, Podman image 08b265e91e3b"},
		{[]string{"Docker image 08b265e91e3b (untagged)", "Docker image web:1"}, "Docker image web:1, Docker image 08b265e91e3b (untagged)"},
		{[]string{"moby-dangling@sha256:0", "web:1"}, "web:1, moby-dangling@sha256:0"},
		{[]string{"d", "c", "b", "a"}, "a, b, c, 1 other"},
		{[]string{"e", "d", "c", "b", "a"}, "a, b, c, 2 others"},
	} {
		if got := ListNames(test.names); got != test.want {
			t.Errorf("%q, want %q", got, test.want)
		}
	}
}
