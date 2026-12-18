package doccheck

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The layout of a page in docs/:
//
//   - a title, then a short introduction;
//   - "## Contents", listing every section, on a page of over contentsWords;
//   - the sections, those in sectionOrder in that order;
//   - "## Next" last, with one to maxNext links;
//   - at most maxWords words, except the pages in longPages.
const (
	contentsWords = 1000
	maxWords      = 3000
	maxNext       = 3
)

// sectionOrder lists the section names that have a fixed place. A page need
// not have them all, and may have other sections between them.
var sectionOrder = []string{"Quick start", "Reading the results", "Limits", "Reference", "Next"}

// longPages may be longer than maxWords: they are records to look things up
// in, not pages to read through.
var longPages = map[string]bool{"INTERNALS.md": true, "TESTED.md": true}

var (
	headingLine = regexp.MustCompile(`^(#{1,6}) +(.*)$`)
	markdownURL = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	linkSyntax  = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	notInAnchor = regexp.MustCompile(`[^\p{L}\p{N}_\- ]`)
)

// section is one "## " part of a page.
type section struct {
	title string
	links []string // the link targets in it
}

// page is what the checks need to know about one Markdown file.
type page struct {
	hasTitle bool
	hasIntro bool
	words    int
	sections []section
	anchors  map[string]bool // every heading, as GitHub names it
	links    []string        // every link target
}

// readPage takes a Markdown file apart. Lines inside ``` blocks are sample
// output and commands, so they hold no headings or links.
func readPage(content string) page {
	p := page{anchors: map[string]bool{}}
	seen := map[string]int{}
	inBlock := false
	// A page edited on Windows may have Windows line endings.
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for number, line := range lines {
		p.words += len(strings.Fields(line))
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inBlock = !inBlock
			continue
		}
		if inBlock {
			continue
		}
		if m := headingLine.FindStringSubmatch(line); m != nil {
			anchor := anchorOf(m[2])
			// GitHub numbers a repeated heading: name, name-1, name-2.
			if n := seen[anchor]; n > 0 {
				p.anchors[fmt.Sprintf("%s-%d", anchor, n)] = true
			} else {
				p.anchors[anchor] = true
			}
			seen[anchor]++
			switch len(m[1]) {
			case 1:
				p.hasTitle = p.hasTitle || number == 0
			case 2:
				p.sections = append(p.sections, section{title: m[2]})
			}
			continue
		}
		if len(p.sections) == 0 && strings.TrimSpace(line) != "" {
			p.hasIntro = true
		}
		for _, m := range markdownURL.FindAllStringSubmatch(line, -1) {
			p.links = append(p.links, m[1])
			if n := len(p.sections); n > 0 {
				p.sections[n-1].links = append(p.sections[n-1].links, m[1])
			}
		}
	}
	return p
}

// anchorOf gives the name GitHub links a heading by.
func anchorOf(heading string) string {
	text := linkSyntax.ReplaceAllString(heading, "$1")
	text = notInAnchor.ReplaceAllString(strings.ToLower(strings.TrimSpace(text)), "")
	return strings.ReplaceAll(text, " ", "-")
}

// layoutProblems says where a page does not follow the layout above. long is
// whether it may be over maxWords.
func layoutProblems(p page, long bool) []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	if !p.hasTitle {
		add("does not start with a \"# \" title")
	}
	if !p.hasIntro {
		add("has no introduction before its first section")
	}
	if p.words > maxWords && !long {
		add("has %d words; the limit is %d", p.words, maxWords)
	}

	var contents *section
	for i := range p.sections {
		if p.sections[i].title == "Contents" {
			contents = &p.sections[i]
		}
	}
	if contents == nil && p.words > contentsWords {
		add("has over %d words and no \"## Contents\"", contentsWords)
	}
	if contents != nil {
		for _, s := range p.sections {
			if s.title != "Contents" && !slices.Contains(contents.links, "#"+anchorOf(s.title)) {
				add("Contents does not list %q", s.title)
			}
		}
	}

	last := -1
	for _, s := range p.sections {
		place := slices.Index(sectionOrder, s.title)
		if place < 0 {
			continue
		}
		if place < last {
			add("%q comes after %q", s.title, sectionOrder[last])
		}
		last = place
	}

	if n := len(p.sections); n == 0 || p.sections[n-1].title != "Next" {
		add("does not end with \"## Next\"")
	} else if links := len(p.sections[n-1].links); links < 1 || links > maxNext {
		add("\"Next\" has %d links; give 1 to %d", links, maxNext)
	}
	return problems
}

// root is the top of the repository, seen from this package's folder.
const root = "../.."

func load(t *testing.T, path string) page {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return readPage(string(content))
}

func matches(t *testing.T, pattern string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(root, pattern))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no files match %s (%v)", pattern, err)
	}
	return paths
}

func TestPagesFollowTheLayout(t *testing.T) {
	for _, path := range matches(t, "docs/*.md") {
		name := filepath.Base(path)
		for _, problem := range layoutProblems(load(t, path), longPages[name]) {
			t.Errorf("docs/%s: %s", name, problem)
		}
	}
}

// Links between pages, and to their sections, must lead somewhere. Links to
// web sites are not followed, as the tests need no network.
func TestPageLinksResolve(t *testing.T) {
	var paths []string
	for _, pattern := range []string{"*.md", "docs/*.md", "docs/*/*.md"} {
		paths = append(paths, matches(t, pattern)...)
	}
	for _, path := range paths {
		// Files that git ignores may sit beside the published ones.
		if filepath.Dir(path) == filepath.Clean(root) &&
			!slices.Contains([]string{"README.md", "SECURITY.md"}, filepath.Base(path)) {
			continue
		}
		from := load(t, path)
		for _, link := range from.links {
			if strings.Contains(link, "://") || strings.HasPrefix(link, "mailto:") {
				continue
			}
			file, anchor, _ := strings.Cut(link, "#")
			target := path
			if file != "" {
				target = filepath.Join(filepath.Dir(path), file)
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s: link %q: no such file", path, link)
				continue
			}
			if anchor != "" && strings.HasSuffix(target, ".md") && !load(t, target).anchors[anchor] {
				t.Errorf("%s: link %q: no such section", path, link)
			}
		}
	}
}

// The checks themselves: a good page passes, and each fault is noticed.
func TestLayoutProblems(t *testing.T) {
	const good = "# Title\n\nIntroduction.\n\n## Quick start\n\n```sh\n# not a heading\n```\n\n## Next\n\n- [a](a.md)\n"
	long := strings.Repeat("word ", contentsWords)

	for name, test := range map[string]struct {
		page string
		want string // part of the one problem expected; "" for none
	}{
		"good":              {good, ""},
		"Windows endings":   {strings.ReplaceAll(good, "\n", "\r\n"), ""},
		"no title":          {strings.Replace(good, "# Title", "Title", 1), "title"},
		"no introduction":   {strings.Replace(good, "Introduction.", "", 1), "introduction"},
		"no Next":           {strings.Replace(good, "## Next", "## Other", 1), "end with"},
		"empty Next":        {strings.Replace(good, "- [a](a.md)", "", 1), "0 links"},
		"wrong order":       {strings.Replace(good, "## Quick start", "## Reference\n\n## Quick start", 1), "comes after"},
		"no Contents":       {strings.Replace(good, "Introduction.", long, 1), "no \"## Contents\""},
		"Contents too thin": {strings.Replace(good, "## Quick start", "## Contents\n\n- [Next](#next)\n\n## Quick start", 1), "does not list"},
		"too long":          {strings.Replace(good, "- [a]", strings.Repeat(long, 3)+"[a]", 1), "limit"},
	} {
		got := layoutProblems(readPage(test.page), false)
		if name == "too long" {
			// Such a page has no Contents either.
			got = slices.DeleteFunc(got, func(s string) bool { return strings.Contains(s, "Contents") })
		}
		switch {
		case test.want == "" && len(got) != 0:
			t.Errorf("%s: unexpected problems %q", name, got)
		case test.want != "" && (len(got) != 1 || !strings.Contains(got[0], test.want)):
			t.Errorf("%s: problems %q, want one about %q", name, got, test.want)
		}
	}
}

func TestAnchorOf(t *testing.T) {
	for heading, want := range map[string]string{
		"HTTP/3":                                 "http3",
		"Scanning a machine (`clavesight host`)": "scanning-a-machine-clavesight-host",
		"A missing result is not a \"no\"":       "a-missing-result-is-not-a-no",
	} {
		if got := anchorOf(heading); got != want {
			t.Errorf("anchorOf(%q) = %q, want %q", heading, got, want)
		}
	}
}
