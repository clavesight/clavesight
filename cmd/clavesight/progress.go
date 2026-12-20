package main

// The lines that show a machine scan is working: one for each part of the
// scan, the current one redrawn each second with the time it has taken and,
// during the disk search, the number of files reached. No total is known in
// advance, so there is no percentage. They are shown only when a person is
// watching (watched), so that scripts and scheduled scans stay quiet.

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/clavesight/clavesight/internal/util/wording"
)

// scanProgress shows how far a scan has got. It is a hostscan.Progress.
type scanProgress struct {
	files atomic.Int64 // reached in this stage

	// mu guards what follows, which the scan and the timer both use.
	mu           sync.Mutex
	stage        string    // "" before the first
	began, since time.Time // of the whole scan, and of this stage
	width        int       // of the stage's line as last drawn

	stop    chan struct{} // closed to stop the timer
	stopped chan struct{} // closed when it has stopped
}

// startProgress says that a scan is starting, and redraws the current stage's
// line every interval until finish is called.
func startProgress(interval time.Duration) *scanProgress {
	p := &scanProgress{began: time.Now(), stop: make(chan struct{}), stopped: make(chan struct{})}
	fmt.Fprintln(stderr, "Scanning this machine. This can take several minutes.")
	go func() {
		defer close(p.stopped)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-ticker.C:
				p.mu.Lock()
				p.draw()
				p.mu.Unlock()
			}
		}
	}()
	return p
}

// Stage leaves the last stage's line as it ended, and starts the next.
func (p *scanProgress) Stage(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.end()
	p.stage, p.since = name, time.Now()
	p.files.Store(0)
	p.draw()
}

// File counts a file; the timer shows the count.
func (p *scanProgress) File() { p.files.Add(1) }

// finish ends the last line and says how long the scan took.
func (p *scanProgress) finish() {
	close(p.stop)
	<-p.stopped
	p.mu.Lock()
	defer p.mu.Unlock()
	p.end()
	p.stage = ""
	fmt.Fprintf(stderr, "Scan finished in %s.\n\n", elapsed(p.began))
}

// draw writes the current stage's line over itself. p.mu must be held.
func (p *scanProgress) draw() {
	if p.stage == "" {
		return
	}
	var details []string
	if files := p.files.Load(); files > 0 {
		details = append(details, wording.Count(int(files), "file"))
	}
	if time.Since(p.since) >= time.Second {
		details = append(details, elapsed(p.since))
	}
	line := "  " + p.stage + "..."
	if len(details) > 0 {
		line += " " + strings.Join(details, ", ")
	}
	// Spaces cover what is left of a longer line drawn before.
	redraw(fmt.Sprintf("%-*s", p.width, line))
	p.width = len(line)
}

// end draws the stage's line a last time and moves past it. p.mu must be held.
func (p *scanProgress) end() {
	if p.stage == "" {
		return
	}
	p.draw()
	fmt.Fprintln(stderr)
	p.width = 0
}

// elapsed is the time since then, to the second: "48s", "2m5s".
func elapsed(then time.Time) string {
	return time.Since(then).Truncate(time.Second).String()
}
