package jsonreport

// docs/schema/record.schema.json is the formal description of a record of the
// current format, as a results file holds it and as --format json prints it. This
// file makes it from the Go types, so that it cannot drift from them, and checks
// records of both kinds against it. The descriptions, and the words a text field may hold, come from
// schema_descriptions.txt; every field needs a line there. After changing what
// a record holds, write it again with
//
//	go test ./internal/render/jsonreport -run TestSchema -update
//
// and read the difference before committing it: within one format a field is
// only ever added (see results.CurrentFormat).

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/subject/list"
)

var update = flag.Bool("update", false, "write docs/schema again from the Go types")

const schemaFile = "../../../docs/schema/record.schema.json"

// node is one schema, or part of one.
type node = map[string]any

// typeName names a type as the schema's definitions do, for example
// "hostreport.Library".
func typeName(t reflect.Type) string {
	return path.Base(t.PkgPath()) + "." + t.Name()
}

// generator builds the definitions of the named struct types as it meets them.
type generator struct {
	definitions node
}

// orNull allows null as well as what the schema describes.
func orNull(s node) node {
	return node{"anyOf": []any{s, node{"type": "null"}}}
}

// value describes how encoding/json writes a value of type t. leftOut says
// that the field has omitempty, so that a nil pointer or map is left out
// rather than written as null.
func (g *generator) value(t reflect.Type, leftOut bool) node {
	switch t {
	case reflect.TypeFor[time.Time]():
		return node{"type": "string", "format": "date-time"}
	case reflect.TypeFor[scalar.Port]():
		return node{"type": []any{"integer", "null"}, "minimum": 1, "maximum": 65535}
	case reflect.TypeFor[scalar.Tri]():
		return node{"type": []any{"boolean", "null"}}
	case reflect.TypeFor[scalar.Bits]():
		return node{"type": []any{"integer", "null"}}
	}
	// A type that writes itself in its own way needs a case above.
	if t.Implements(reflect.TypeFor[json.Marshaler]()) {
		panic(fmt.Sprintf("the schema does not know how %s is written", t))
	}
	switch t.Kind() {
	case reflect.Bool:
		return node{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return node{"type": "integer"}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return node{"type": "integer", "minimum": 0}
	case reflect.Float32, reflect.Float64:
		return node{"type": "number"}
	case reflect.String:
		return node{"type": "string"}
	case reflect.Interface:
		return node{}
	case reflect.Pointer:
		s := g.value(t.Elem(), false)
		if leftOut {
			return s
		}
		return orNull(s)
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 && t.Kind() == reflect.Slice {
			return node{"type": "string", "contentEncoding": "base64"}
		}
		// Never null: see fillLists.
		return node{"type": "array", "items": g.value(t.Elem(), false)}
	case reflect.Map:
		item := t.Elem()
		if item.Kind() == reflect.Pointer {
			item = item.Elem() // a map never holds a nil one
		}
		s := node{"type": "object", "additionalProperties": g.value(item, false)}
		if leftOut {
			return s
		}
		return orNull(s)
	case reflect.Struct:
		if t.Name() == "" {
			return g.object(t)
		}
		name := typeName(t)
		if _, seen := g.definitions[name]; !seen {
			g.definitions[name] = node{} // stops a type that holds itself
			g.definitions[name] = g.object(t)
		}
		return node{"$ref": "#/$defs/" + name}
	}
	panic(fmt.Sprintf("the schema does not know the type %s", t))
}

// object describes a struct.
func (g *generator) object(t reflect.Type) node {
	properties, required := node{}, []string{}
	g.fields(t, properties, &required)
	slices.Sort(required)
	s := node{"type": "object", "properties": properties}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// fields adds the fields of a struct, and of the structs embedded in it, to
// an object's properties. A field without omitempty is always written, so it
// is required.
func (g *generator) fields(t reflect.Type, properties node, required *[]string) {
	for i := range t.NumField() {
		field := t.Field(i)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if field.Anonymous && name == "" {
			embedded := field.Type
			if embedded.Kind() == reflect.Pointer {
				panic(fmt.Sprintf("the schema does not handle the embedded pointer in %s", t))
			}
			g.fields(embedded, properties, required)
			continue
		}
		if !field.IsExported() {
			continue
		}
		if name == "" {
			name = field.Name
		}
		// encoding/json never leaves a struct out for omitempty.
		leftOut := strings.Contains(options, "omitzero") ||
			strings.Contains(options, "omitempty") && field.Type.Kind() != reflect.Struct
		properties[name] = g.value(field.Type, leftOut)
		if !leftOut {
			*required = append(*required, name)
		}
	}
}

// about is what schema_descriptions.txt says of a field or a type.
type about struct {
	text  string
	words []any
}

// readDescriptions reads schema_descriptions.txt, keyed by "type.field", or
// by the type's name alone for the type itself.
func readDescriptions() map[string]about {
	data, err := os.ReadFile("schema_descriptions.txt")
	if err != nil {
		panic(err)
	}
	all, current := map[string]about{}, ""
	for number, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var key, text string
		if rest, ok := strings.CutPrefix(line, "== "); ok {
			current, text, _ = strings.Cut(rest, ": ")
			key = current
			if current == "*" {
				continue
			}
		} else {
			var name string
			name, text, ok = strings.Cut(line, ": ")
			if !ok || current == "" {
				panic(fmt.Sprintf("schema_descriptions.txt line %d is not understood", number+1))
			}
			key = current + "." + name
		}
		entry := about{text: text}
		if start := strings.LastIndex(text, " {"); start >= 0 && strings.HasSuffix(text, "}") {
			entry.text = text[:start]
			for _, word := range strings.Split(text[start+2:len(text)-1], "|") {
				entry.words = append(entry.words, word)
			}
		}
		if _, twice := all[key]; twice {
			panic("schema_descriptions.txt describes " + key + " twice")
		}
		all[key] = entry
	}
	return all
}

// describe adds the descriptions and words to the object of one type, and
// gives the fields with none. It notes in used the lines it needed.
//
// The words go under "examples", not "enum": a later clavesight may add one,
// and a collector must not reject the record for it.
func describe(name string, object node, all map[string]about, used map[string]bool) (missing []string) {
	if entry, ok := all[name]; ok {
		object["description"] = entry.text
		used[name] = true
	}
	for field, property := range object["properties"].(node) {
		key := name + "." + field
		entry, ok := all[key]
		if !ok {
			key = "*." + field
			entry, ok = all[key]
		}
		if !ok {
			missing = append(missing, name+"."+field)
			continue
		}
		used[key] = true
		// A copy, as two fields can share one node.
		described := maps.Clone(property.(node))
		if _, has := described["description"]; !has {
			described["description"] = entry.text
		}
		if entry.words != nil {
			if items, list := described["items"].(node); list {
				items = maps.Clone(items)
				items["examples"] = entry.words
				described["items"] = items
			} else {
				described["examples"] = entry.words
			}
		}
		object["properties"].(node)[field] = described
	}
	return missing
}

// describeAll describes every type of the schema, and gives what is wrong
// with schema_descriptions.txt: fields it lacks and lines no field uses.
func describeAll(s node) (problems []string) {
	all, used := readDescriptions(), map[string]bool{}
	problems = describe("jsonreport.Document", s, all, used)
	for name, object := range s["$defs"].(node) {
		problems = append(problems, describe(name, object.(node), all, used)...)
	}
	for i := range problems {
		problems[i] += " has no description"
	}
	for key := range all {
		if !used[key] {
			problems = append(problems, key+" is described but is not in the schema")
		}
	}
	slices.Sort(problems)
	return problems
}

// TestSchemaDescriptions: every field is described, and nothing else is.
func TestSchemaDescriptions(t *testing.T) {
	for _, problem := range describeAll(recordSchema()) {
		t.Errorf("schema_descriptions.txt: %s", problem)
	}
}

// publishedSchema is recordSchema with the descriptions and words added.
func publishedSchema() node {
	s := recordSchema()
	description := s["description"]
	describeAll(s)
	s["description"] = description
	return s
}

// recordSchema is the schema of one record, saved or printed.
func recordSchema() node {
	g := &generator{definitions: node{}}
	s := g.object(reflect.TypeFor[Document]())
	properties := s["properties"].(node)
	// The kinds are examples, as every fixed word is: a later version may add
	// one, and a reader must pass over what it does not know.
	properties["record"] = node{"type": "string", "examples": []any{results.KindServer, results.KindClient, results.KindHost, results.KindError, results.KindReadiness}}
	properties["format"] = node{"const": results.CurrentFormat}
	// The ids are missing from a report printed from an old results file, whose
	// records had none, and from the overview, which is no record.
	s["required"] = []string{"format", "record", "run_targets", "saved_at"}

	// Each kind of record has its own body.
	allOf := []any{}
	for _, kind := range [][2]string{{results.KindServer, "server_report"}, {results.KindClient, "client_report"}, {results.KindHost, "host_report"}, {results.KindError, "target"}, {results.KindReadiness, "readiness_report"}} {
		allOf = append(allOf, node{
			"if":   node{"properties": node{"record": node{"const": kind[0]}}, "required": []any{"record"}},
			"then": node{"required": []any{kind[1]}},
		})
	}
	s["allOf"] = allOf

	s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	s["title"] = fmt.Sprintf("clavesight record, format %d", results.CurrentFormat)
	s["description"] = "One line of a clavesight results file, or one report as --format json prints it, which adds \"judged\". A later version may add fields, so a reader must allow ones not listed here."
	s["$defs"] = g.definitions
	return s
}

// TestSchemaFile fails when the published schema no longer matches the types.
func TestSchemaFile(t *testing.T) {
	want, err := json.MarshalIndent(publishedSchema(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.WriteFile(schemaFile, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	// A checkout on Windows may have CRLF line endings.
	if strings.ReplaceAll(string(got), "\r\n", "\n") != string(want) {
		t.Errorf("%s is out of date: run go test ./internal/render/jsonreport -run TestSchema -update", schemaFile)
	}
}

// checker checks a decoded JSON value against the schema. It knows only the
// parts of JSON Schema that recordSchema uses. It is stricter than the schema
// in two ways: a field the schema does not list is an error, and so, with
// words set, is a word that is not among a field's examples.
type checker struct {
	definitions node
	words       bool
}

func (c checker) check(s node, value any, where string) []string {
	if reference, ok := s["$ref"].(string); ok {
		return c.check(c.definitions[strings.TrimPrefix(reference, "#/$defs/")].(node), value, where)
	}
	if choices, ok := s["anyOf"].([]any); ok {
		// Always a schema or null.
		if value == nil {
			return nil
		}
		return c.check(choices[0].(node), value, where)
	}
	wrong := func(format string, args ...any) []string {
		return []string{where + ": " + fmt.Sprintf(format, args...)}
	}
	if want, ok := s["const"]; ok && fmt.Sprint(want) != fmt.Sprint(value) {
		return wrong("%v, not %v", value, want)
	}
	if allowed, ok := s["enum"].([]any); ok && !slices.Contains(allowed, value) {
		return wrong("%v is not one of %v", value, allowed)
	}
	var types []any
	switch t := s["type"].(type) {
	case string:
		types = []any{t}
	case []any:
		types = t
	default:
		return nil
	}
	got := "null"
	switch v := value.(type) {
	case bool:
		got = "boolean"
	case string:
		got = "string"
	case []any:
		got = "array"
	case map[string]any:
		got = "object"
	case float64:
		got = "number"
		if v == math.Trunc(v) && slices.Contains(types, any("integer")) {
			got = "integer"
		}
	}
	if !slices.Contains(types, any(got)) {
		return wrong("is %s, not %v", got, types)
	}

	if words, ok := s["examples"].([]any); ok && c.words && value != "" && !slices.Contains(words, value) {
		return wrong("%q is not one of the words listed", value)
	}

	problems := []string{}
	switch v := value.(type) {
	case []any:
		for i, item := range v {
			problems = append(problems, c.check(s["items"].(node), item, fmt.Sprintf("%s[%d]", where, i))...)
		}
	case map[string]any:
		properties, _ := s["properties"].(node)
		required, _ := s["required"].([]string)
		for _, name := range required {
			if _, ok := v[name]; !ok {
				problems = append(problems, where+"."+name+": missing")
			}
		}
		for name, item := range v {
			property, listed := properties[name].(node)
			if !listed {
				property, listed = s["additionalProperties"].(node)
			}
			if !listed {
				problems = append(problems, where+"."+name+": not in the schema")
				continue
			}
			problems = append(problems, c.check(property, item, where+"."+name)...)
		}
	}
	return problems
}

// checkRecord checks a record as the results file holds it, and as a report of
// it prints it, judged. words says that the record is from a real scan, whose
// words must be listed.
func checkRecord(t *testing.T, name string, record results.Record, words bool) {
	t.Helper()
	checkJSON(t, name+", saved", record, words)
	pol := policy.Default(list.All())
	switch record.Kind {
	case results.KindServer:
		pol.JudgeSavedServer(record.Server)
	case results.KindClient:
		record.Client.Verdicts = pol.JudgeClient(record.Client)
	case results.KindHost:
		readiness.AssessSaved(list.All(), record.Host)
		record.Host.Verdicts = pol.JudgeHost(record.Host)
	}
	checkJSON(t, name+", printed", New(list.All(), record), words)
}

func checkJSON(t *testing.T, name string, document any, words bool) {
	t.Helper()
	line, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var value any
	if err := json.Unmarshal(line, &value); err != nil {
		t.Fatal(err)
	}
	s := publishedSchema()
	problems := checker{s["$defs"].(node), words}.check(s, value, "record")
	slices.Sort(problems)
	if len(problems) > 10 {
		problems = append(problems[:10], fmt.Sprintf("and %d more", len(problems)-10))
	}
	for _, problem := range problems {
		t.Errorf("%s: %s", name, problem)
	}
}

// fill gives every field a value that is not empty. Some reports hold a report
// of their own kind, such as the one for the server a redirect points to, so a
// type is filled inside itself once and no further.
func fill(v reflect.Value, open map[reflect.Type]int) {
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1) // also Yes, for a Tri
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	case reflect.String:
		v.SetString("x")
	case reflect.Pointer:
		if open[v.Type().Elem()] < 2 {
			v.Set(reflect.New(v.Type().Elem()))
			fill(v.Elem(), open)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), open)
	case reflect.Map:
		key, item := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(key, open)
		fill(item, open)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, item)
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
			return
		}
		open[v.Type()]++
		defer func() { open[v.Type()]-- }()
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i), open)
			}
		}
	}
}

// TestSchemaMatchesRecords checks records of every kind with nothing filled in
// and with everything filled in, so that every field is seen both ways.
func TestSchemaMatchesRecords(t *testing.T) {
	for _, filled := range []bool{false, true} {
		var server netreport.Server
		var client netreport.Client
		var host hostreport.Report
		for _, report := range []any{&server, &client, &host} {
			if filled {
				fill(reflect.ValueOf(report).Elem(), map[reflect.Type]int{})
			}
		}
		from := results.Origin{Name: "laptop", ID: "3f2a9c0d41b7e865", IDSource: "system"}
		for _, record := range []results.Record{
			results.NewServerRecord(&server, from, "london"),
			results.NewClientRecord(&client, from, ""),
			results.NewHostRecord(&host, from, ""),
			results.NewErrorRecord("web01", "443", os.ErrDeadlineExceeded, from, ""),
		} {
			checkRecord(t, fmt.Sprintf("%s record, filled %t", record.Kind, filled), record, false)
		}
	}
}

var records = flag.String("records", "", "results files (a pattern) for TestSchemaMatchesFiles to check")

// TestSchemaMatchesFiles checks the records of other results files, for trying
// the schema, and above all its lists of words, against more real scans:
//
//	go test ./internal/render/jsonreport -run TestSchemaMatchesFiles -records '/path/*.jsonl'
func TestSchemaMatchesFiles(t *testing.T) {
	if *records == "" {
		t.Skip("no -records files given")
	}
	checkFiles(t, *records)
}

// TestSchemaMatchesOldScans checks real reports: those in the releases' files.
func TestSchemaMatchesOldScans(t *testing.T) {
	checkFiles(t, "../../data/results/testdata/*.jsonl")
}

// checkFiles reads results files of any format, records each report again in
// the current one, and checks it.
func checkFiles(t *testing.T, pattern string) {
	t.Helper()
	files, err := filepath.Glob(pattern)
	if err != nil || len(files) == 0 {
		t.Fatalf("no files match %s: %v", pattern, err)
	}
	for _, file := range files {
		records, _, err := results.Read(file)
		if err != nil {
			t.Fatal(err)
		}
		for i, old := range records {
			from := results.Origin{Name: old.ScannedFrom, ID: old.MachineID, IDSource: old.MachineIDSource}
			var record results.Record
			switch old.Kind {
			case results.KindServer:
				record = results.NewServerRecord(old.Server, from, old.Site)
			case results.KindClient:
				record = results.NewClientRecord(old.Client, from, old.Site)
			case results.KindHost:
				record = results.NewHostRecord(old.Host, from, old.Site)
			case results.KindError:
				record = results.NewErrorRecord(old.Target.Host, old.Target.Port.String(), fmt.Errorf("%s", old.Error), from, old.Site)
			}
			checkRecord(t, fmt.Sprintf("%s record %d", file, i+1), record, true)
		}
	}
}
