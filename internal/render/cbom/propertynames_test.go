package cbom

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestPropertyNamesAreDocumented holds docs/CBOM-PROPERTIES.md to the code: a
// reader of a CBOM looks its property names up there. Every name written in the
// program is in the page, and the page has no other.
func TestPropertyNamesAreDocumented(t *testing.T) {
	// Names put together from parts, which the search below cannot see whole.
	written := map[string]bool{"ssh-encryption-direction": true, "ssh-mac-direction": true}
	whole := regexp.MustCompile(`"clavesight:([a-z0-9-]*[a-z0-9])"`)
	ofSession := regexp.MustCompile(`\b(?:add|offered)\("([a-z-]+)"`) // session.go
	err := filepath.WalkDir(filepath.Join("..", ".."), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		names := whole.FindAllSubmatch(text, -1)
		if entry.Name() == "session.go" {
			names = append(names, ofSession.FindAllSubmatch(text, -1)...)
		}
		for _, name := range names {
			written[string(name[1])] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(written) < 100 {
		t.Fatalf("only %d names found in the code: has the way they are written changed?", len(written))
	}

	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "CBOM-PROPERTIES.md"))
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	inFirstCell := regexp.MustCompile("`([a-z0-9-]+)`")
	for _, line := range strings.Split(string(page), "\n") {
		if cells := strings.Split(line, "|"); len(cells) > 2 {
			for _, name := range inFirstCell.FindAllStringSubmatch(cells[1], -1) {
				if documented[name[1]] {
					t.Errorf("%s is in the page twice", name[1])
				}
				documented[name[1]] = true
			}
		}
	}
	for name := range written {
		if !documented[name] {
			t.Errorf("clavesight:%s is not in docs/CBOM-PROPERTIES.md", name)
		}
	}
	for name := range documented {
		if !written[name] {
			t.Errorf("docs/CBOM-PROPERTIES.md has %s, which the program does not write", name)
		}
	}
}
