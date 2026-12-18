package main

import (
	"math"
	"runtime/debug"
	"testing"
)

// TestSetMemoryTarget: a host scan sets its memory target, but leaves alone a
// target the user chose with GOMEMLIMIT.
func TestSetMemoryTarget(t *testing.T) {
	before := debug.SetMemoryLimit(-1) // -1 only reads it
	defer debug.SetMemoryLimit(before)

	debug.SetMemoryLimit(math.MaxInt64)
	t.Setenv("GOMEMLIMIT", "1GiB")
	setMemoryTarget()
	if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
		t.Errorf("with GOMEMLIMIT set, the target changed to %d", got)
	}

	t.Setenv("GOMEMLIMIT", "")
	setMemoryTarget()
	if got := debug.SetMemoryLimit(-1); got != hostMemoryTarget {
		t.Errorf("target %d, want %d", got, hostMemoryTarget)
	}
}
