package dotnetrules

import "testing"

func TestOlder(t *testing.T) {
	for version, want := range map[string]bool{"3.5 or older": true, "2.0": true, "4.0": true, "4.6.2": true, "4.7": false, "4.8.1": false, "5.0": false, "": false, "4": false, "4.x": false, "x.1": false} {
		if Older(version, 7) != want {
			t.Errorf("%q older than 4.7: %v", version, !want)
		}
	}
}
