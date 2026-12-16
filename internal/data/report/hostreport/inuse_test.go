package hostreport

import "testing"

// A scan that could not see every program must not say "not running".
func TestIdle(t *testing.T) {
	var none *RunningPrograms
	for running, want := range map[*RunningPrograms]string{
		none: "not running", {Complete: true}: "not running", {Complete: false}: "not seen",
	} {
		if got := running.Idle(); got != want {
			t.Errorf("%+v: %q, want %q", running, got, want)
		}
	}
}
