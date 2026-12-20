package licences

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write licences.txt again")

// The program's own module, and the systems that a release is built for.
const ownModule = "github.com/clavesight/clavesight"

var systems = []string{"linux", "windows", "darwin", "freebsd"}

// A section is one licence text of licences.txt and what it covers.
type section struct {
	title   string
	modules []string // the libraries under this text, by module path
}

// goSection covers Go's standard library and runtime, which are in every Go
// program, and the golang.org/x libraries: the Go project publishes them all
// under the same two files.
var goSection = section{
	title: "Go (its standard library and runtime), and golang.org/x/crypto, net, sys and term",
	modules: []string{"golang.org/x/crypto", "golang.org/x/net",
		"golang.org/x/sys", "golang.org/x/term"},
}

// The other libraries, each with its own text.
var otherSections = []section{
	{"Cobra, github.com/spf13/cobra (Copyright The Cobra Authors)", []string{"github.com/spf13/cobra"}},
	{"pflag, github.com/spf13/pflag", []string{"github.com/spf13/pflag"}},
	{"mousetrap, github.com/inconshreveable/mousetrap (in the Windows program only)", []string{"github.com/inconshreveable/mousetrap"}},
}

// licences.txt holds the licence of every library that is built into the
// program on any system, as the library has it.
func TestLicencesAreComplete(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command, to ask which libraries the program has")
	}
	folders := linkedModules(t)

	listed := slices.Clone(goSection.modules)
	for _, s := range otherSections {
		listed = append(listed, s.modules...)
	}
	for module := range folders {
		if !slices.Contains(listed, module) {
			t.Errorf("%s is built into the program but has no section: add one to licences_test.go, then run with -update", module)
		}
	}
	for _, module := range listed {
		if folders[module] == "" {
			t.Errorf("%s has a section but is not built into the program: remove it from licences_test.go", module)
		}
	}
	if t.Failed() {
		return
	}

	want := build(t, folders)
	if *update {
		if err := os.WriteFile("licences.txt", []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if Text() != want {
		t.Error("licences.txt is out of date: run \"go test ./internal/licences -update\", and read what changed")
	}
}

// linkedModules asks Go which libraries the program is made of on each
// system, and where each one's files are.
func linkedModules(t *testing.T) map[string]string {
	folders := map[string]string{}
	for _, system := range systems {
		command := exec.Command("go", "list", "-deps", "-f",
			"{{if and (not .Standard) .Module}}{{.Module.Path}}\t{{.Module.Dir}}{{end}}",
			ownModule+"/cmd/clavesight")
		command.Env = append(os.Environ(), "GOOS="+system, "GOARCH=amd64", "CGO_ENABLED=0")
		var problems bytes.Buffer
		command.Stderr = &problems
		output, err := command.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v\n%s", system, err, problems.String())
		}
		for _, line := range strings.Split(string(output), "\n") {
			if module, folder, found := strings.Cut(strings.TrimSpace(line), "\t"); found && module != ownModule {
				folders[module] = folder
			}
		}
	}
	return folders
}

// build makes the whole of licences.txt.
func build(t *testing.T, folders map[string]string) string {
	// Go's own text is taken from golang.org/x/sys, as some systems'
	// packages of Go leave the files out. The others under it must be the
	// same, and so must Go's where it is there to compare.
	goText := libraryText(t, folders["golang.org/x/sys"])
	for _, module := range goSection.modules {
		if libraryText(t, folders[module]) != goText {
			t.Fatalf("%s no longer has the same licence files as golang.org/x/sys: give it a section of its own", module)
		}
	}
	if root, err := exec.Command("go", "env", "GOROOT").Output(); err == nil {
		folder := strings.TrimSpace(string(root))
		if _, err := os.Stat(filepath.Join(folder, "LICENSE")); err == nil && libraryText(t, folder) != goText {
			t.Fatal("Go's licence files differ from golang.org/x/sys's: give Go a section of its own")
		}
	}

	titles := []string{"Clavesight", goSection.title}
	texts := []string{read(t, "../../LICENSE"), goText}
	for _, s := range otherSections {
		titles = append(titles, s.title)
		texts = append(texts, libraryText(t, folders[s.modules[0]]))
	}

	var page strings.Builder
	page.WriteString("Licences\n\n" +
		"Clavesight is under the Apache License 2.0 (part 1). The program also\n" +
		"contains the libraries in the other parts, each under its own licence.\n\n")
	for i, title := range titles {
		fmt.Fprintf(&page, "  %d. %s\n", i+1, title)
	}
	rule := strings.Repeat("=", 79)
	for i, title := range titles {
		fmt.Fprintf(&page, "\n%s\n%d. %s\n%s\n\n%s", rule, i+1, title, rule, texts[i])
	}
	return page.String()
}

// libraryText is a library's licence, followed by its notice and its grant of
// patents where it has them.
func libraryText(t *testing.T, folder string) string {
	var parts []string
	for _, names := range [][]string{{"LICENSE", "LICENSE.txt"}, {"NOTICE", "NOTICE.txt"}, {"PATENTS"}} {
		for _, name := range names {
			if _, err := os.Stat(filepath.Join(folder, name)); err == nil {
				parts = append(parts, read(t, filepath.Join(folder, name)))
				break
			}
		}
		if len(parts) == 0 {
			t.Fatalf("no licence file in %s", folder)
		}
	}
	return strings.Join(parts, "\n")
}

// read gives a file's text, with one line ending at its end and no blank
// lines before it.
func read(t *testing.T, path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	return strings.TrimRight(strings.TrimLeft(text, "\n"), " \t\n") + "\n"
}
