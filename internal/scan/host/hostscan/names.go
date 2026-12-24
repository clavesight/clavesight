package hostscan

// This file lists a file once however many names it has. A system can give
// one program many names (hard links): FreeBSD's /rescue has 149 for one
// program with OpenSSL built in, and each would otherwise be listed as a
// program of its own.
//
// Every name is still read, as a file's name can decide how it is read; the
// entries that turn out to be one file are merged afterwards. What was
// learnt under any of the names (which programs run it or need it) is kept
// with the one entry. It applies to the finds that list programs and
// libraries. Files inside containers and images are left alone, since a
// later layer can replace one name and not another.

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// mergeNames merges the entries of the report that are further names of one
// file. It needs the files to be where the report says, and runs after the
// package owners and the use of each file are known.
func mergeNames(report *hostreport.Report, root string) {
	report.Libraries = listedOnce(root, report.Libraries, entry[softwarereport.Library]{
		path:     func(l *softwarereport.Library) string { return l.Path },
		packaged: func(l *softwarereport.Library) bool { return l.Package != nil },
		// One file can hold two libraries, which stay two entries.
		alike: func(a, b *softwarereport.Library) bool {
			return a.FoundBy == "disk search" && b.FoundBy == a.FoundBy && a.Name == b.Name &&
				a.UpstreamVersion == b.UpstreamVersion && a.Description == b.Description
		},
		merge: func(kept *softwarereport.Library, others []*softwarereport.Library) {
			for _, other := range others {
				kept.OtherPaths = append(kept.OtherPaths, other.Path)
				kept.LinkedBy = union(kept.LinkedBy, other.LinkedBy)
				// Unused for TLS only if that was shown under every name.
				kept.TLSUnused = kept.TLSUnused && other.TLSUnused
			}
			shareUse(report, kept.Path, kept.OtherPaths)
		},
	})
	report.GoPrograms = listedOnce(root, report.GoPrograms, entry[goreport.Program]{
		path:     func(g *goreport.Program) string { return g.Path },
		packaged: func(g *goreport.Program) bool { return g.Package != nil },
		alike:    func(a, b *goreport.Program) bool { return true },
		merge: func(kept *goreport.Program, others []*goreport.Program) {
			for _, other := range others {
				kept.OtherPaths = append(kept.OtherPaths, other.Path)
			}
			shareUse(report, kept.Path, kept.OtherPaths)
		},
	})
}

// entry says what listedOnce needs to know about one kind of find.
type entry[E any] struct {
	path     func(*E) string
	packaged func(*E) bool              // a package owns it
	alike    func(a, b *E) bool         // the same find, if their files are the same
	merge    func(kept *E, others []*E) // adds to kept what the others know
}

// listedOnce gives entries with those for further names of one file merged
// into one, which takes the place of the first.
func listedOnce[E any](root string, entries []E, of entry[E]) []E {
	type file struct {
		info  fs.FileInfo // nil: never merged
		names []*E
	}
	files := []*file{}
	for i := range entries {
		e := &entries[i]
		var info fs.FileInfo
		if path := of.path(e); containerpaths.Top(path) == "" {
			info, _ = os.Lstat(inRoot(root, path)) // an error leaves it on its own
		}
		at := slices.IndexFunc(files, func(f *file) bool {
			return info != nil && f.info != nil && of.alike(f.names[0], e) && os.SameFile(f.info, info)
		})
		if at < 0 {
			files = append(files, &file{info: info, names: []*E{e}})
			continue
		}
		files[at].names = append(files[at].names, e)
	}

	merged := make([]E, 0, len(files))
	for _, f := range files {
		best := bestName(f.names, of)
		kept := *f.names[best]
		if others := slices.Delete(f.names, best, best+1); len(others) > 0 {
			of.merge(&kept, others)
		}
		merged = append(merged, kept)
	}
	return merged
}

// bestName picks the name to show: one a package owns, or else one that
// matches its folder ("/rescue/rescue"), or else the first found.
func bestName[E any](names []*E, of entry[E]) int {
	if at := slices.IndexFunc(names, of.packaged); at >= 0 {
		return at
	}
	return max(0, slices.IndexFunc(names, func(e *E) bool {
		path := of.path(e)
		return filepath.Base(path) == filepath.Base(filepath.Dir(path))
	}))
}

// shareUse records under kept the programs seen using a file by any of its
// names. The other names' records stay, as another list of finds may show
// one of them.
func shareUse(report *hostreport.Report, kept string, others []string) {
	if report.ReadinessFacts == nil {
		return
	}
	together := newUsage()
	files := []hostreport.FileUse{}
	for _, file := range report.ReadinessFacts.Files {
		if file.Path == kept || slices.Contains(others, file.Path) {
			for _, program := range file.Programs {
				together.add(program, nil, nil)
			}
			if len(file.ProgramPorts) == 0 {
				together.addPorts(file.Ports, file.UDPPorts) // an earlier version: no more is known
			}
			for _, own := range file.ProgramPorts {
				together.add(own.Program, own.Ports, own.UDPPorts)
			}
		}
		if file.Path != kept {
			files = append(files, file)
		}
	}
	if programs := together.Programs(); len(programs) > 0 {
		files = append(files, hostreport.FileUse{Path: kept, Programs: programs, Ports: together.Ports(), UDPPorts: together.UDPPorts(), ProgramPorts: together.ByProgram()})
	}
	report.ReadinessFacts.Files = files
}

// union is the paths in either list, sorted. An empty result stays an empty
// list, not nil, as the report's lists do.
func union(a, b []string) []string {
	all := append(append([]string{}, a...), b...)
	sort.Strings(all)
	return slices.Compact(all)
}
