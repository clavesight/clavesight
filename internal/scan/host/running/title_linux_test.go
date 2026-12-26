package running

import (
	"os"
	"slices"
	"testing"
)

// The server's own command is taken out of the one that led to it.
func TestCommandOf(t *testing.T) {
	for _, c := range []struct{ words, want []string }{
		{[]string{"/usr/bin/redis-server", "/r.conf"}, []string{"/usr/bin/redis-server", "/r.conf"}},
		{[]string{"tini", "--", "docker-entrypoint.sh", "redis-server", "/r.conf"}, []string{"redis-server", "/r.conf"}},
		{[]string{"docker-entrypoint.sh", "/r.conf", "--port", "1"}, []string{"redis-server", "/r.conf", "--port", "1"}},
		{[]string{"docker-entrypoint.sh", "--port", "1"}, []string{"redis-server", "--port", "1"}},
		{[]string{"docker-entrypoint.sh", "/start.sh"}, nil},
		{[]string{"tini", "--", "sh", "-c", "exec redis-server /r.conf"}, []string{"redis-server", "/r.conf"}},
		{[]string{"sh", "-c", "redis-server $FILE"}, nil},
		{[]string{"/start.sh"}, nil},
		{nil, nil},
	} {
		if got := commandOf(c.words, "redis-server"); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q", c.words, got)
		}
	}
}

// A command line that is the program's own is left as it is, and so is a text of which
// nothing else is known.
func TestBehindTitle(t *testing.T) {
	folder := t.TempDir()
	if err := os.WriteFile(folder+"/cgroup", []byte("0::/system.slice/clavesight-none.service\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, command := range [][]string{{"redis-server", "/r.conf"}, {"redis-server"}, {"redis-server *:6379"}, nil} {
		if got, cwd := behindTitle(folder, "/usr/bin/redis-server", command, "/here"); !slices.Equal(got, command) || cwd != "/here" {
			t.Errorf("%q: got %q in %q", command, got, cwd)
		}
	}
}
