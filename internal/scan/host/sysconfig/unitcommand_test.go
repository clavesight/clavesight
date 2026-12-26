package sysconfig

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The unit is found from the control group, and its command read as systemd does.
func TestUnitCommand(t *testing.T) {
	root := t.TempDir()
	for file, text := range map[string]string{
		"/usr/lib/systemd/system/plain.service":          "[Service]\nWorkingDirectory=/var/lib/x\nExecStart=/usr/bin/redis-server /etc/a.conf --daemonize no $OPTIONS\n",
		"/etc/systemd/system/plain.service.d/x.conf":     "[Service]\nLimitNOFILE=10\n",
		"/usr/lib/systemd/system/changed.service":        "[Service]\nExecStart=/usr/bin/redis-server /etc/a.conf\n",
		"/etc/systemd/system/changed.service.d/x.conf":   "[Service]\nExecStart=\nExecStart=-/usr/bin/redis-server \"/etc/b c.conf\" \\\n  --port 1\n",
		"/usr/lib/systemd/system/many@.service":          "[Service]\nExecStart=/usr/bin/redis-server /etc/redis-%i.conf 50%%\n",
		"/usr/lib/systemd/system/unknown.service":        "[Service]\nExecStart=/usr/bin/redis-server $FILE --port 1\n",
		"/home/me/.config/systemd/user/plain.service":    "[Service]\nExecStart=/home/me/redis-server\n",
		"/usr/lib/systemd/system/starts-nothing.service": "[Service]\nType=oneshot\n",
	} {
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for group, want := range map[string]struct {
		command []string
		folder  string
	}{
		"0::/system.slice/plain.service\n":                               {[]string{"/usr/bin/redis-server", "/etc/a.conf", "--daemonize", "no"}, "/var/lib/x"},
		"1:name=systemd:/system.slice/changed.service\n":                 {[]string{"/usr/bin/redis-server", "/etc/b c.conf", "--port", "1"}, "/"},
		"0::/system.slice/system-many.slice/many@one.service\n":          {[]string{"/usr/bin/redis-server", "/etc/redis-one.conf", "50%"}, "/"},
		"0::/system.slice/unknown.service\n":                             {nil, ""},
		"0::/system.slice/missing.service\n":                             {nil, "/"},
		"0::/system.slice/starts-nothing.service\n":                      {nil, "/"},
		"0::/user.slice/user-1.slice/user@1.service/app/plain.service\n": {nil, ""},
		"0::/system.slice/docker-abc.scope\n":                            {nil, ""},
	} {
		if command, folder := UnitCommand(root, group); !slices.Equal(command, want.command) || folder != want.folder {
			t.Errorf("%s: got %q in %q, want %q in %q", group, command, folder, want.command, want.folder)
		}
	}
}
