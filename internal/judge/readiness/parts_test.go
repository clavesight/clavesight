package readiness

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestImageAnswers: an image is judged on what is in its own layers, as a
// container made from it would see it.
func TestImageAnswers(t *testing.T) {
	yes, no, none := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyNone
	parts := []hostreport.PQPart{
		{Protocol: "TLS", What: "OpenSSL 3.5", Path: "/store/a/usr/lib/libssl.so", In: "image a", Bundled: true, PostQuantum: yes},
		{Protocol: "TLS", What: "OpenSSL 1.1", Path: "/store/base/usr/lib/libssl.so", PostQuantum: no},
		{Protocol: "TLS", What: "OpenSSL 1.0", Path: "/usr/lib/libssl.so", PostQuantum: no},          // the machine's own
		{Protocol: "TLS", What: "OpenSSL 0.9", Path: "/store/a2/usr/lib/libssl.so", PostQuantum: no}, // a folder whose name starts the same
	}
	got := ImageAnswers(parts, []hostreport.ContainerImage{
		{Name: "zeta", Layers: []string{"/store/a", "/store/base"}, Hidden: []string{"/store/base/usr/lib/libssl.so"}},
		{Name: "both", Layers: []string{"/store/a", "/store/base"}},
		{Name: "empty image", Layers: []string{"/store/empty"}},
		{Name: "empty container", Layers: []string{"/store/empty"}, Container: true},
		{Name: "a container", Layers: []string{"/store/base"}, Container: true},
	})
	want := []struct{ name, tls string }{{"a container", no}, {"both", hostreport.ReadyPartly}, {"empty image", none}, {"zeta", yes}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, w := range want {
		if got[i].Name != w.name || got[i].Answers.Of(hostreport.AnswerTLS) != w.tls {
			t.Errorf("%d: %s is %s, want %s %s", i, got[i].Name, got[i].Answers.Of(hostreport.AnswerTLS), w.name, w.tls)
		}
	}
	if part := got[3].Parts[0]; part.Path != "/usr/lib/libssl.so" || part.In != "" || part.Bundled {
		t.Errorf("as the container sees it: %+v", part)
	}
}

// One library has the answer of each image it is in, and the usual one in an image
// that has none of its own. Nothing makes ready what is not.
func TestImageAnswersThatDiffer(t *testing.T) {
	yes, no := hostreport.ReadyYes, hostreport.ReadyNo
	base, top, other := []string{"/store/base"}, []string{"/store/base", "/store/top"}, []string{"/store/base", "/store/other"}
	inImages := []hostreport.AnswerInImage{{Layers: base, PostQuantum: no, Why: "forbidden"}, {Layers: top, PostQuantum: yes, Why: "allowed"}}
	images := []hostreport.ContainerImage{{Name: "base", Layers: base}, {Name: "other", Layers: other}, {Name: "top", Layers: top}}
	for library, want := range map[string][3]string{
		yes: {no + " forbidden", yes + " usual", yes + " allowed"},
		no:  {no + " usual", no + " usual", no + " usual"},
	} {
		got := ImageAnswers([]hostreport.PQPart{{Protocol: "TLS", Path: "/store/base/lib", PostQuantum: library, Why: "usual", InImages: inImages}}, images)
		for i, image := range got {
			if is := image.Answers.Of(hostreport.AnswerTLS) + " " + image.Parts[0].Why; is != want[i] {
				t.Errorf("a library that is %q, in %s: %q, want %q", library, image.Name, is, want[i])
			}
		}
	}
}

// TestUnusedCopies: an old copy that nothing runs does not spoil the answer,
// but only if every program was seen, and something else is in use.
func TestUnusedCopies(t *testing.T) {
	part := func(answer, use string) hostreport.PQPart {
		return hostreport.PQPart{Protocol: "TLS", PostQuantum: answer, Use: use}
	}
	yes, no, partly, unknown := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyPartly, hostreport.ReadyUnknown
	unused := part(no, hostreport.UseNotSeen)
	for name, c := range map[string]struct {
		parts    []hostreport.PQPart
		complete bool
		want     string
	}{
		"listening":            {[]hostreport.PQPart{part(yes, hostreport.UseListening), unused}, true, yes},
		"running":              {[]hostreport.PQPart{part(yes, hostreport.UseRunning), unused}, true, yes},
		"linked":               {[]hostreport.PQPart{part(yes, hostreport.UseLinked), unused}, true, yes},
		"not every program":    {[]hostreport.PQPart{part(yes, hostreport.UseRunning), unused}, false, partly},
		"nothing in use":       {[]hostreport.PQPart{part(yes, hostreport.UseNotSeen), unused}, true, partly},
		"not known if used":    {[]hostreport.PQPart{part(yes, hostreport.UseRunning), part(no, "")}, true, partly},
		"another protocol's":   {[]hostreport.PQPart{{Protocol: "SSH", Use: hostreport.UseRunning}, unused}, true, no},
		"ready and not known":  {[]hostreport.PQPart{part(yes, ""), part(unknown, "")}, true, partly},
		"not ready, not known": {[]hostreport.PQPart{part(no, ""), part(unknown, "")}, true, no},
		"not known":            {[]hostreport.PQPart{part(unknown, "")}, true, unknown},
		"nothing":              {nil, true, hostreport.ReadyNone},
	} {
		if got := Overall(c.parts, "TLS", c.complete); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// TestReplacedLibraries: an old copy still running is judged by what was read
// from its programs' memory, or is unknown.
func TestReplacedLibraries(t *testing.T) {
	const path = "/usr/lib/libcrypto.so.3"
	for name, c := range map[string]struct {
		was                     hostreport.ReplacedLibrary
		answer, what, use, says string
	}{
		"not read":       {hostreport.ReplacedLibrary{Path: path, Programs: []string{"nginx"}}, hostreport.ReadyUnknown, "old copy of OpenSSL still running", hostreport.UseRunning, "could not be read"},
		"no version":     {hostreport.ReplacedLibrary{Path: path, Name: "OpenSSL"}, hostreport.ReadyUnknown, "old copy of OpenSSL still running", hostreport.UseRunning, "could not be read"},
		"old":            {hostreport.ReplacedLibrary{Path: path, Name: "OpenSSL", Version: "3.0.2"}, hostreport.ReadyNo, "old OpenSSL 3.0.2 still running", hostreport.UseRunning, "has no ML-KEM"},
		"new, listening": {hostreport.ReplacedLibrary{Path: path, Name: "OpenSSL", Version: "3.5.0", Capabilities: []string{catalogue.MLKEM}, Programs: []string{"nginx"}, Ports: []int{443}}, hostreport.ReadyYes, "old OpenSSL 3.5.0 still running", hostreport.UseListening, "supports ML-KEM"},
	} {
		got := replacedParts(list.All(), []hostreport.ReplacedLibrary{c.was, {Path: "/usr/lib/libother.so"}})
		if len(got) != 1 {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		part := got[0]
		if part.PostQuantum != c.answer || part.What != c.what || part.Use != c.use || !strings.Contains(part.Why, c.says) || part.Version != c.was.Version ||
			len(part.Programs) != len(c.was.Programs) {
			t.Errorf("%s: %+v", name, part)
		}
	}
}
