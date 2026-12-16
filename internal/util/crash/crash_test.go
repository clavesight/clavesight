package crash

import (
	"io"
	"log"
	"os"
	"strings"
	"testing"
)

func TestCatch(t *testing.T) {
	log.SetOutput(io.Discard) // the trace of the panic made here
	defer log.SetOutput(os.Stderr)

	if err := Catch(func() {}); err != nil {
		t.Errorf("no panic: %v", err)
	}
	var list []int
	err := Catch(func() { _ = list[3] })
	if err == nil || !strings.Contains(err.Error(), "index out of range") {
		t.Errorf("a panic: %v", err)
	}
}
