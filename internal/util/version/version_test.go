package version

import (
	"strings"
	"testing"
)

func TestStampedVersionWins(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "v1.2.3"
	if got := String(); got != "v1.2.3" {
		t.Errorf("String() = %q, want v1.2.3", got)
	}
	if got := Full(); !strings.HasPrefix(got, "clavesight v1.2.3 (go") {
		t.Errorf("Full() = %q", got)
	}
}

func TestDevelopmentBuild(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = ""
	// Under "go test" there is no version and perhaps no commit: either way
	// the answer says it is a development build.
	if got := String(); !strings.HasPrefix(got, "dev") && !strings.HasPrefix(got, "v") {
		t.Errorf("String() = %q", got)
	}
}
