package subject_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/subject"
)

// needyHost is a host subject with a name and needs, and nothing else.
type needyHost struct {
	subject.Host
	name  string
	needs []string
}

func (h needyHost) Name() string    { return h.name }
func (h needyHost) Needs() []string { return h.needs }

// needyFinder is a finder likewise.
type needyFinder struct {
	subject.Finder
	needs []string
}

func (needyFinder) Name() string      { return "finder" }
func (f needyFinder) Needs() []string { return f.needs }

func TestCollectingOrder(t *testing.T) {
	host := func(name string, needs ...string) subject.Host { return needyHost{name: name, needs: needs} }
	for _, test := range []struct {
		name          string
		finderNeeds   []string
		hosts         []subject.Host
		before, after string
		fault         string // part of the one fault, or "" for none
	}{
		{name: "nobody needs anything: the list's order",
			hosts: []subject.Host{host("a"), host("b"), host("c")}, after: "a b c"},
		{name: "what is needed comes first, the rest stay in order",
			hosts: []subject.Host{host("a", "c"), host("b"), host("c", "d"), host("d")}, after: "d c a b"},
		{name: "a finder's need, with its own, comes before the search",
			finderNeeds: []string{"c"},
			hosts:       []subject.Host{host("a"), host("b"), host("c", "a")}, before: "a c", after: "b"},
		{name: "a name nobody has",
			hosts: []subject.Host{host("a", "lost"), host("b")}, after: "a b", fault: "a needs lost"},
		{name: "a finder's need that nobody has",
			finderNeeds: []string{"lost"},
			hosts:       []subject.Host{host("a")}, after: "a", fault: "finder needs lost"},
		{name: "two that need each other are still both collected",
			hosts: []subject.Host{host("a", "b"), host("b", "a")}, after: "b a", fault: "need each other: a, b, a"},
		{name: "one that needs itself",
			hosts: []subject.Host{host("a", "a")}, after: "a", fault: "need each other: a, a"},
	} {
		t.Run(test.name, func(t *testing.T) {
			set := subject.Set{Finders: []subject.Finder{needyFinder{needs: test.finderNeeds}}, Hosts: test.hosts}
			before, after, faults := set.CollectingOrder()
			names := func(hosts []subject.Host) string {
				found := []string{}
				for _, h := range hosts {
					found = append(found, h.Name())
				}
				return strings.Join(found, " ")
			}
			if names(before) != test.before || names(after) != test.after {
				t.Errorf("before the search %q, after it %q; want %q and %q", names(before), names(after), test.before, test.after)
			}
			switch {
			case test.fault == "" && len(faults) > 0:
				t.Errorf("faults: %q", faults)
			case test.fault != "" && (len(faults) != 1 || !strings.Contains(faults[0], test.fault)):
				t.Errorf("faults %q, want one with %q", faults, test.fault)
			}
		})
	}
}

func TestWorkspace(t *testing.T) {
	work := subject.NewWorkspace()
	work.Note("lists", "/b")
	work.Note("lists", "/a")
	if got := work.Notes("lists"); !slices.Equal(got, []string{"/b", "/a"}) {
		t.Errorf("notes: %q", got)
	}
	if got := work.Notes("others"); len(got) != 0 {
		t.Errorf("notes of a topic with none: %q", got)
	}

	// Two slots with one name but different types do not meet.
	number, words := subject.NewSlot[int]("same"), subject.NewSlot[[]string]("same")
	if _, kept := number.Kept(work); kept {
		t.Error("something was kept before Keep")
	}
	number.Keep(work, 1)
	number.Keep(work, 2)
	if got, kept := number.Kept(work); !kept || got != 2 {
		t.Errorf("kept %d (%v), want 2", got, kept)
	}
	if got, kept := words.Kept(work); kept || got != nil {
		t.Errorf("the other slot gave %q", got)
	}
}
