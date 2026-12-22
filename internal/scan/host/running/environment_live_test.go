//go:build linux || windows || freebsd

package running

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"testing"
)

// A setting in a real process's environment is read, by whichever means this system has. The
// process is this test program, run again to wait until it is told to end.
func TestSettingOfARunningProcess(t *testing.T) {
	if os.Getenv("CLAVESIGHT_TEST_WAIT") != "" {
		os.Stdout.WriteString("ready\n")
		io.Copy(io.Discard, os.Stdin)
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(self, "-test.run=^TestSettingOfARunningProcess$")
	child.Stderr = os.Stderr
	child.Env = append(os.Environ(), "CLAVESIGHT_TEST_WAIT=1", "OTHER=MODE=no", "MODE=tlsmlkem=1,http2server=0")
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		child.Wait()
	}()
	if _, err := bufio.NewReader(output).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	got, unread := readProcessMode(child.Process.Pid, self)
	if got != "tlsmlkem=1,http2server=0" || unread {
		t.Errorf("got %q, unread %v", got, unread)
	}
}
