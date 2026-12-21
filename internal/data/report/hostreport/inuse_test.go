package hostreport

import "testing"

// A scan that could not see every program must not say "not running".
func TestIdle(t *testing.T) {
	var none *RunningPrograms
	for running, want := range map[*RunningPrograms]string{
		none: "not running", {Complete: true}: "not running", {Complete: false}: "not seen running",
	} {
		if got := running.Idle(); got != want {
			t.Errorf("%+v: %q, want %q", running, got, want)
		}
	}
}

func TestNoUser(t *testing.T) {
	complete, partial := &RunningPrograms{Complete: true}, &RunningPrograms{}
	if got := complete.NoUser(); got != "no running program uses it" {
		t.Errorf("complete: %q", got)
	}
	if got := partial.NoUser(); got != "no running program was seen using it" {
		t.Errorf("partial: %q", got)
	}
}
