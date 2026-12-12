package wording

import "testing"

func TestCount(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{{0, "0 servers"}, {1, "1 server"}, {2, "2 servers"}}
	for _, c := range cases {
		if got := Count(c.n, "server"); got != c.want {
			t.Errorf("Count(%d) = %q, want %q", c.n, got, c.want)
		}
	}
	if Were(1) != "was" || Were(2) != "were" || Are(1) != "is" || Are(0) != "are" {
		t.Error("Were does not agree with the number")
	}
}

func TestCountAddsEsAfterS(t *testing.T) {
	if got := Count(3, "process"); got != "3 processes" {
		t.Errorf("Count(3, process) = %q, want 3 processes", got)
	}
	if got := Count(1, "process"); got != "1 process" {
		t.Errorf("Count(1, process) = %q, want 1 process", got)
	}
}
