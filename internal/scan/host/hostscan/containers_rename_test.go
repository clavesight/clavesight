package hostscan

import (
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
)

// Every mention of a mount folder is renamed, the unsaved fields are kept,
// and ".../1" does not change ".../10".
func TestRenameMounted(t *testing.T) {
	mounted := []containers.Mounted{}
	for _, name := range []string{"web", "db"} {
		mounted = append(mounted, containers.Mounted{
			Dataset: containers.Dataset{Container: name, Pool: "tank-incus"},
			Folder:  map[string]string{"web": "/run/clavesight-mount-x/1", "db": "/run/clavesight-mount-x/10"}[name],
		})
	}
	web, db := mounted[0].Path(), mounted[1].Path()
	report := &hostreport.Report{
		Libraries:  []softwarereport.Library{{Path: "/run/clavesight-mount-x/1/lib/libssl.so.3"}},
		DiskSearch: &hostreport.DiskSearch{Started: []string{"/", "/run/clavesight-mount-x/1"}},
		Problems:   []string{"could not read /run/clavesight-mount-x/10/etc/shadow"},
	}

	renameMounted(report, mounted)

	for _, c := range []struct{ got, want string }{
		{report.Libraries[0].Path, web + "/lib/libssl.so.3"},
		{report.DiskSearch.Started[0], "/"},
		{report.Problems[0], "could not read " + db + "/etc/shadow"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	if len(report.DiskSearch.Started) != 1 {
		t.Errorf("folders searched: %q", report.DiskSearch.Started)
	}
}

// TestReplaceStringsInAMap: a map's keys and values are both changed. The
// report holds no map now, but a field added to it may.
func TestReplaceStringsInAMap(t *testing.T) {
	held := map[string]string{"/mnt/1/a": "/mnt/1/b"}
	replaceStrings(reflect.ValueOf(&held).Elem(), strings.NewReplacer("/mnt/1/", "/web/"))
	if len(held) != 1 || held["/web/a"] != "/web/b" {
		t.Errorf("got %v", held)
	}
}
