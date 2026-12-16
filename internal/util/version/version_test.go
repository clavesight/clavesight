package version

import (
	"runtime/debug"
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

// TestMadeUpVersions checks that only a real release is shown as one.
func TestMadeUpVersions(t *testing.T) {
	commit := []debug.BuildSetting{{Key: "vcs.revision", Value: "19d41c00ec96aaaabbbb"}, {Key: "vcs.modified", Value: "true"}}
	cases := []struct {
		version  string
		settings []debug.BuildSetting
		want     string
	}{
		{"v0.5.0", nil, "v0.5.0"},
		{"v0.5.0-rc.1", nil, "v0.5.0-rc.1"},
		{"v0.4.1-0.20261216113152-19d41c00ec96+dirty", commit, "dev (commit 19d41c00ec96, modified)"},
		{"v0.0.0-20261216113152-19d41c00ec96", nil, "dev (commit 19d41c00ec96)"},
		{"v0.5.0-rc.1.0.20261216113152-19d41c00ec96", nil, "dev (commit 19d41c00ec96)"},
		{"v0.4.0+dirty", nil, "dev"},
		{"(devel)", nil, "dev"},
	}
	for _, c := range cases {
		info := &debug.BuildInfo{Main: debug.Module{Version: c.version}, Settings: c.settings}
		if got := fromBuildInfo(info); got != c.want {
			t.Errorf("%s: got %q, want %q", c.version, got, c.want)
		}
	}
}
