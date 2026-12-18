package hostscan

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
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
		Libraries:    []hostreport.Library{{Path: "/run/clavesight-mount-x/1/lib/libssl.so.3", OpenSSLDir: "/run/clavesight-mount-x/10/etc/ssl"}},
		DiskSearch:   &hostreport.DiskSearch{Started: []string{"/", "/run/clavesight-mount-x/1"}},
		Problems:     []string{"could not read /run/clavesight-mount-x/10/etc/shadow"},
		ServiceCheck: &hostreport.ServiceCheck{Services: []hostreport.Service{{Home: "/run/clavesight-mount-x/1/opt/tomcat"}}},
		PQReadiness: &hostreport.PQReadiness{
			Other: map[string]string{"/run/clavesight-mount-x/1/a": "/run/clavesight-mount-x/10/b"},
		},
	}

	renameMounted(report, mounted)

	for _, c := range []struct{ got, want string }{
		{report.Libraries[0].Path, web + "/lib/libssl.so.3"},
		{report.Libraries[0].OpenSSLDir, db + "/etc/ssl"},
		{report.DiskSearch.Started[0], "/"},
		{report.Problems[0], "could not read " + db + "/etc/shadow"},
		{report.ServiceCheck.Services[0].Home, web + "/opt/tomcat"},
		{report.PQReadiness.Other[web+"/a"], db + "/b"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	if len(report.DiskSearch.Started) != 1 {
		t.Errorf("folders searched: %q", report.DiskSearch.Started)
	}
}
