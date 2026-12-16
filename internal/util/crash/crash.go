// Package crash keeps a fault in reading one server or client from ending a
// run over many of them.
//
// Much of what the scanner reads comes from the other side of a network. A
// mistake in one of those readers would otherwise stop the program, losing the
// results not yet written and the targets not yet scanned.
package crash

import (
	"fmt"
	"log"
	"runtime/debug"
)

// Catch runs work and gives an error if it panicked. Where it happened is
// written to the error output, as that is needed to mend it.
//
// It cannot catch a panic in a goroutine that work starts.
func Catch(work func()) (err error) {
	defer func() {
		if fault := recover(); fault != nil {
			log.Printf("internal error: %v\n%s", fault, debug.Stack())
			err = fmt.Errorf("an internal error stopped this one (a fault in clavesight): %v", fault)
		}
	}()
	work()
	return nil
}
