//go:build !windows

package hostscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Java inside a container is judged by the container's files, even where
// they are reached through absolute links, never by the host's.
func TestContainerJavaReadsItsOwnSettings(t *testing.T) {
	root := t.TempDir()
	top := "/var/lib/docker/overlay2/abc/diff"
	write := func(path, text string) {
		full := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/java/java.security", "jdk.tls.disabledAlgorithms=FromTheHost\n")
	write(top+"/etc/java/java.security", "jdk.tls.disabledAlgorithms=FromTheContainer\n")
	write(top+"/opt/jdk/bin/java", "")
	write(top+"/opt/jdk/release", `JAVA_VERSION="21.0.1"`)
	os.MkdirAll(filepath.Join(root, top, "opt/jdk/conf/security"), 0o755)
	if err := os.Symlink("/etc/java/java.security", filepath.Join(root, top, "opt/jdk/conf/security/java.security")); err != nil {
		t.Fatal(err)
	}

	report := Scan(Options{root: root})
	if len(report.Java) != 1 {
		t.Fatalf("found %d Java installations, want 1: %v", len(report.Java), report.Problems)
	}
	got := strings.Join(report.Java[0].TLSDisabledAlgorithms, ",")
	if got != "FromTheContainer" {
		t.Errorf("settings read: %q, want the container's", got)
	}
}
