package main

import (
	"flag"
	"testing"
)

func TestCheckFlagUse(t *testing.T) {
	tests := []struct {
		name string
		use  flagUse
		bad  bool
	}{
		{"nothing given", flagUse{}, false},
		{"compact with json", flagUse{given: map[string]bool{"compact": true}, format: formatJSON, report: true}, false},
		{"compact with cbom", flagUse{given: map[string]bool{"compact": true}, format: formatCBOM, report: true}, false},
		{"compact with no report", flagUse{given: map[string]bool{"compact": true}}, true},
		{"compact with html", flagUse{given: map[string]bool{"compact": true}, format: formatHTML}, true},
		{"compact alone", flagUse{given: map[string]bool{"compact": true}}, true},
		{"count when listening", flagUse{given: map[string]bool{"count": true}, listen: true}, false},
		{"count alone", flagUse{given: map[string]bool{"count": true}}, true},
		{"parallel with targets", flagUse{given: map[string]bool{"parallel": true}, target: true}, false},
		{"parallel alone", flagUse{given: map[string]bool{"parallel": true}}, true},
	}
	for _, test := range tests {
		if err := checkFlagUse(test.use); (err != nil) != test.bad {
			t.Errorf("%s: %v", test.name, err)
		}
	}
}

// Only flags typed on the command line count, not those left at their
// default.
func TestFlagsGiven(t *testing.T) {
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	flags.Bool("compact", false, "")
	flags.Int("count", 1, "")
	if err := flags.Parse([]string{"-count", "1"}); err != nil {
		t.Fatal(err)
	}
	given := flagsGiven(flags)
	if !given["count"] || given["compact"] {
		t.Errorf("%v", given)
	}
}
