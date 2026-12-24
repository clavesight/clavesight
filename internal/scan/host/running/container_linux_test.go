package running

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// readCommand splits a command line at its zero bytes, stops at its limit,
// and gives nothing for a file that cannot be read.
func TestReadCommand(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cmdline")
	if err := os.WriteFile(file, []byte("java\x00-jar\x00my app.jar\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readCommand(file); !slices.Equal(got, []string{"java", "-jar", "my app.jar"}) {
		t.Errorf("got %q", got)
	}
	if got := readCommand(file + "-missing"); got != nil {
		t.Errorf("a missing file: %q", got)
	}
	if err := os.WriteFile(file, []byte(strings.Repeat("x", 2*maxCommandLine)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readCommand(file); len(got) != 1 || len(got[0]) != maxCommandLine {
		t.Errorf("a very long command line was not cut at %d bytes", maxCommandLine)
	}
}

// ReadContainer lists those who share a process's view of the file system.
// The test asks about its own parent, so it needs no container.
func TestReadContainer(t *testing.T) {
	result, err := ReadContainer(os.Getppid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.Readlink("/proc/" + strconv.Itoa(os.Getppid()) + "/exe")
	if err != nil {
		t.Skip("the parent's program cannot be read")
	}
	found := false
	for _, process := range result.Processes {
		found = found || process.Program == parent
	}
	if !found {
		t.Errorf("the parent (%s) was not found among %d processes", parent, len(result.Processes))
	}
}

// Only the processes that share the first one's file system are in its
// container, the ports are those of its network, and Clavesight leaves out
// itself.
func TestReadContainerOnly(t *testing.T) {
	tcp := func(port string) string {
		return netHeader + "   0: 00000000:" + port + " 00000000:0000 0A" + netRest + "501 1\n"
	}
	proc := fakeProc(t, map[string]string{
		"net/tcp":   tcp("0016"),
		"7/net/tcp": tcp("01BB"), "7/ns/mnt": "->mnt:[7]", "7/exe": "->/srv", "7/maps": mapped("/srv"), "7/fd/3": "->socket:[501]",
		"8/ns/mnt": "->mnt:[7]", "8/exe": "->/worker", "8/maps": mapped("/worker"),
		"9/ns/mnt": "->mnt:[7]", "9/exe": "->/clavesight", "9/maps": mapped("/clavesight"),
		"10/ns/mnt": "->mnt:[1]", "10/exe": "->/usr/sbin/sshd", "10/maps": mapped("/usr/sbin/sshd"),
		"11/exe": "->/unknown", "11/maps": mapped("/unknown"),
	})
	result, err := readContainer(proc, 7, 9, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, process := range result.Processes {
		got = append(got, process.Program+" "+fmt.Sprint(process.Ports))
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"/srv [443]", "/worker []"}) {
		t.Errorf("got %q", got)
	}
	if result, err := readContainer(proc, 99, 9, nil); err != nil || len(result.Processes) != 0 {
		t.Errorf("a container that has ended: %+v %v", result, err)
	}
	if _, err := readContainer(proc+"/gone", 7, 9, nil); err == nil {
		t.Error("no /proc: no error")
	}
}

// A setting that can be on the command line gets it for any program, in a
// container too, and nothing else of it is kept.
func TestReadContainerSettings(t *testing.T) {
	proc := fakeProc(t, map[string]string{
		"7/ns/mnt": "->mnt:[7]", "7/exe": "->/proxy", "7/maps": mapped("/proxy"), "7/cmdline": "/proxy\x00--file=/a.yml\x00--password=hunter2\x00",
		"8/ns/mnt": "->mnt:[7]", "8/exe": "->/worker", "8/maps": mapped("/worker"), "8/cmdline": "/worker\x00--file=/b.yml\x00",
	})
	settings := []StartSetting{{Name: "file", Arguments: true,
		UsedBy: func(p processreport.Program) bool { return p.Name == "proxy" },
		Value: func(s processreport.Start) string {
			return strings.TrimPrefix(s.Arguments[1], "--file=")
		}}}
	result, err := readContainer(proc, 7, 9, settings)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, process := range result.Processes {
		got = append(got, process.Program+" "+fmt.Sprint(process.Settings))
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"/proxy map[file:/a.yml]", "/worker map[]"}) {
		t.Errorf("got %q", got)
	}
}
