package main

// Fuzz tests for reading a results file (clavesight report): they make results files
// that are damaged, hand-edited or written by another version of
// clavesight, and check that every report made from them (text, HTML, CSV,
// Markdown, JSON and the environment CBOM) is written without a crash
// (a "panic"). A results file is a plain text file that people keep, copy
// and edit, so it may hold anything.
//
// "go test" runs each fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./cmd/clavesight -run '^$' -fuzz '^FuzzDamagedRecord$' -fuzztime 5m

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// fromFormats are the formats clavesight report writes.
var fromFormats = []string{"text", "html", "csv", "markdown", "json", "cbom"}

// FuzzResultsFile checks reading a results file of any bytes at all. It
// starts from records with every field filled in, one of each kind.
func FuzzResultsFile(f *testing.F) {
	for _, kind := range []string{results.KindServer, results.KindClient, results.KindHost, results.KindError} {
		f.Add(recordLine(f, kind, nil))
	}
	f.Fuzz(func(t *testing.T, file []byte) {
		writeEveryReport(t, file)
	})
}

// FuzzDamagedRecord checks records that lack some of their parts: the
// fuzzed bytes say, part by part, which parts are filled in (see filler).
// This is how a record from an older or newer version of clavesight, or one
// edited by hand, differs from a whole one, and changing the bytes of a
// file at random seldom leaves valid JSON with a part missing.
func FuzzDamagedRecord(f *testing.F) {
	for kind := range 4 {
		f.Add(uint8(kind), []byte{})                 // everything filled in
		f.Add(uint8(kind), []byte{0x55, 0xAA, 0x0F}) // every other part left out, at first
	}
	f.Fuzz(func(t *testing.T, kind uint8, keep []byte) {
		kinds := []string{results.KindServer, results.KindClient, results.KindHost, results.KindError}
		writeEveryReport(t, recordLine(t, kinds[int(kind)%len(kinds)], keep))
	})
}

// writeEveryReport saves file as a results file, reads it as clavesight report does,
// and writes every report from it.
func writeEveryReport(t *testing.T, file []byte) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	records, _, err := results.Read(path)
	if err != nil {
		return
	}
	for _, site := range []string{"", "x"} {
		chosen := records
		if site != "" {
			chosen = results.BySite(records, site)
		}
		servers, clients, hosts, failed := results.Latest(chosen)
		for _, format := range fromFormats {
			writeFromResults(io.Discard, servers, clients, hosts, failed, path, false, format, false, policy.Default(list.All()))
			if format != formatCSV { // --full refuses it
				writeFromResults(io.Discard, servers, clients, hosts, failed, path, true, format, false, policy.Default(list.All()))
			}
		}
	}
}

// recordLine makes one line of a results file: a record of the given kind
// with its parts filled in as keep says (see filler).
func recordLine(t testing.TB, kind string, keep []byte) []byte {
	parts := &filler{keep: keep}
	var record results.Record
	record.Kind = kind
	parts.fill(reflect.ValueOf(&record.ScannedFrom).Elem())
	parts.fill(reflect.ValueOf(&record.MachineID).Elem())
	parts.fill(reflect.ValueOf(&record.Site).Elem())
	// The report the kind needs is always there: without it the line is
	// skipped as "not a clavesight record", and nothing is tested. Only
	// what is inside it follows keep.
	switch kind {
	case results.KindServer:
		record.Server = &netreport.Server{}
		parts.fill(reflect.ValueOf(record.Server).Elem())
	case results.KindClient:
		record.Client = &netreport.Client{}
		parts.fill(reflect.ValueOf(record.Client).Elem())
	case results.KindHost:
		record.Host = &hostreport.Report{}
		parts.fill(reflect.ValueOf(record.Host).Elem())
	case results.KindError:
		record.Target = &results.FailedTarget{}
		parts.fill(reflect.ValueOf(record.Target).Elem())
		parts.fill(reflect.ValueOf(&record.Error).Elem())
	}
	line, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

// filler fills in a value, part by part, whatever its type: it is how the
// fuzz tests make records without listing every field of every report
// (which would go out of date as the reports grow).
//
// Each part that may be missing in a record (a pointer, a list, a map, a
// text, a number or a yes/no) is filled in or left out according to the
// next bit of keep, from the lowest bit of the first byte on; once the bits
// run out, everything is filled in. A list gets one entry, a text "x" and a
// number 1. A report that can hold another of its own kind (a server
// report holds the one a redirect led to) is filled in only once.
type filler struct {
	keep   []byte
	used   int                   // how many bits of keep have been used
	inside map[reflect.Type]bool // the kinds of report being filled in
}

// wanted reads the next bit of keep: whether to fill in the next part.
func (f *filler) wanted() bool {
	if f.used >= len(f.keep)*8 {
		return true
	}
	bit := f.keep[f.used/8]>>(f.used%8)&1 == 1
	f.used++
	return bit
}

// fill fills in value (see filler).
func (f *filler) fill(value reflect.Value) {
	switch value.Kind() {
	case reflect.Pointer:
		if f.wanted() {
			value.Set(reflect.New(value.Type().Elem()))
			f.fill(value.Elem())
		}
	case reflect.Struct:
		if f.inside[value.Type()] {
			return // already filling one in: leave this one empty
		}
		if f.inside == nil {
			f.inside = map[reflect.Type]bool{}
		}
		f.inside[value.Type()] = true
		defer delete(f.inside, value.Type())
		for i := range value.NumField() {
			if value.Type().Field(i).IsExported() {
				f.fill(value.Field(i))
			}
		}
	case reflect.Slice:
		if f.wanted() {
			list := reflect.MakeSlice(value.Type(), 1, 1)
			f.fill(list.Index(0))
			value.Set(list)
		}
	case reflect.Map:
		if f.wanted() {
			key := reflect.New(value.Type().Key()).Elem()
			entry := reflect.New(value.Type().Elem()).Elem()
			f.fill(key)
			f.fill(entry)
			value.Set(reflect.MakeMap(value.Type()))
			value.SetMapIndex(key, entry)
		}
	case reflect.String:
		if f.wanted() {
			value.SetString("x")
		}
	case reflect.Bool:
		value.SetBool(f.wanted())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if f.wanted() {
			value.SetInt(1)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if f.wanted() {
			value.SetUint(1)
		}
	case reflect.Float32, reflect.Float64:
		if f.wanted() {
			value.SetFloat(1)
		}
	}
}
