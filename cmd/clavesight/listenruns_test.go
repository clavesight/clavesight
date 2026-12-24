package main

// The listen command as it is typed, with real clients on this machine.

import (
	"os"
	"os/signal"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/results"
)

// listenFor runs the command for count clients, who connect one by one.
func listenFor(t *testing.T, count string, clients int, args ...string) outcome {
	t.Helper()
	address := freeAddress(t)
	go connectClients(address, clients)
	return runAll(t, append([]string{"listen", address, "--count", count, "--timeout", "2s"}, args...)...)
}

func TestListenRuns(t *testing.T) {
	t.Chdir(t.TempDir())
	o := listenFor(t, "1", 1, "--site", "london")
	if o.code != 0 {
		t.Fatalf("exit code %d: %s", o.code, o.message)
	}
	wantAll(t, "one client", o.message, "Listening on 127.0.0.1:", " for 1 client...")
	wantAll(t, "one client", o.out, "To read the full report:\n", " report --site london --name 127.0.0.1\n")
	records, _, err := results.Read(defaultSaveFile)
	if err != nil || len(records) != 1 || records[0].Site != "london" || records[0].Client == nil {
		t.Errorf("saved %+v, %v", records, err)
	}

	o = listenFor(t, "2", 2, "--full", "--no-save")
	if strings.HasPrefix(o.out, "\n") || strings.Count(o.out, "CLAVESIGHT CLIENT REPORT\n") != 2 || !strings.Contains(o.out, "\n\nCLAVESIGHT CLIENT REPORT\n") {
		t.Errorf("two reports as text: %.300q", o.out)
	}
	wantNone(t, "two reports", o.out, "Nothing was saved")

	// JSON: indented for one client, a line each for several.
	if o = listenFor(t, "1", 1, "--format", "json", "--no-save"); strings.Count(o.out, "\n") < 20 {
		t.Errorf("one client as JSON: %.300s", o.out)
	}
	if o = listenFor(t, "1", 1, "--format", "json", "--compact", "--no-save"); strings.Count(o.out, "\n") != 1 {
		t.Errorf("one client as compact JSON: %.300s", o.out)
	}
	if o = listenFor(t, "2", 2, "--format", "json", "--save", "two.jsonl"); len(jsonLines(t, o.out)) != 2 {
		t.Errorf("two clients as JSON: %.300s", o.out)
	}
	wantAll(t, "the notes of a report", o.message, "Saved to two.jsonl. To compare them:")
	if o = listenFor(t, "2", 2, "--format", "cbom", "--no-save"); strings.Count(o.out, `"bomFormat"`) != 2 || strings.Contains(o.out, "\n\n") {
		t.Errorf("two clients as CBOM: %.300s", o.out)
	}
	// One client's page is a report of its own, not a page of several.
	if o = listenFor(t, "1", 1, "--format", "html", "--no-save"); !strings.Contains(o.out, "<!DOCTYPE html>") || strings.Contains(o.message, "Client 1:") {
		t.Errorf("one client as a page: %q, %.300s", o.message, o.out)
	}
}

// Ctrl-C while clients are being collected for one page ends the wait, and the
// page is made of those seen so far.
func TestListenStopped(t *testing.T) {
	t.Chdir(t.TempDir())
	// Taken here too, so that one sent early or late does not end the tests.
	caught := make(chan os.Signal, 100)
	signal.Notify(caught, os.Interrupt)
	defer signal.Stop(caught)
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := self.Signal(os.Interrupt); err != nil {
		t.Skipf("no Ctrl-C can be sent here: %v", err)
	}
	// Each one is waited for: a late one would stop the next listener as soon
	// as it starts.
	arrived := func() {
		select {
		case <-caught:
		case <-time.After(10 * time.Second):
			t.Error("a Ctrl-C did not arrive")
		}
	}
	arrived()

	for clients, want := range map[int]string{0: "No client connected, so there is nothing to report.", 1: "Client 1: 127.0.0.1 port "} {
		address := freeAddress(t)
		ended, sent := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(sent)
			connectClients(address, clients)
			// Until it stops: the first may come before it listens for them.
			for {
				select {
				case <-ended:
					return
				case <-time.After(300 * time.Millisecond):
					if self.Signal(os.Interrupt) == nil {
						arrived()
					}
				}
			}
		}()
		o := runAll(t, "listen", address, "--count", "0", "--format", "html", "--no-save")
		close(ended)
		<-sent
		if o.code != 0 {
			t.Errorf("%d clients: exit code %d", clients, o.code)
		}
		wantAll(t, "the notes", o.message, " until stopped with Ctrl-C...", "Stopped.\n", want)
		if strings.Contains(o.out, "<!DOCTYPE html>") != (clients > 0) {
			t.Errorf("%d clients: printed %.200q", clients, o.out)
		}
	}
}
