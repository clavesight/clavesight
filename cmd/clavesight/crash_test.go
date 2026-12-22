package main

import (
	"io"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/scanner"
)

// TestOneFaultDoesNotEndTheList: a panic while scanning one target is that
// target's error, and the others are still scanned.
func TestOneFaultDoesNotEndTheList(t *testing.T) {
	log.SetOutput(io.Discard) // the trace of the panic made here
	old := scan
	defer func() { scan = old; log.SetOutput(os.Stderr) }()
	scan = func(options scanner.Options) (*netreport.Server, error) {
		if options.Host == "bad.example" {
			panic("made up")
		}
		return &netreport.Server{}, nil
	}

	results := map[string]error{}
	targets := []target{{Host: "bad.example", Port: "443"}, {Host: "good.example", Port: "443"}}
	scanTargets(targets, scanner.Options{}, policy.Default(subjects), 1, func(_ int, t target, _ *netreport.Server, err error) {
		results[t.Host] = err
	})
	if len(results) != 2 || results["good.example"] != nil {
		t.Fatalf("results: %v", results)
	}
	if err := results["bad.example"]; err == nil || !strings.Contains(err.Error(), "made up") {
		t.Errorf("the faulty target: %v", err)
	}
}
