package libraries

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/libraries"
)

// The scan must watch the very folder of an Erlang that its readiness part names, and
// not that of its SSH, which has no part.
func TestErlang(t *testing.T) {
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "OpenSSL", Path: "/usr/lib/libcrypto.so.3"}, {Name: "NSS"},
		{Name: catalogue.ErlangTLS, UpstreamVersion: "11.7", Path: "/usr/lib/erlang/lib/ssl-1/ebin/ssl.app", FoundBy: "disk search"},
		{Name: catalogue.ErlangSSH, UpstreamVersion: "5.4", Path: "/opt/erlang/lib/ssh-1/ebin/ssh.app", FoundBy: "disk search"},
	}}
	folders := Collector{}.Folders(report)
	if !slices.Equal(folders, []string{"/usr/lib/erlang"}) {
		t.Errorf("folders %q", folders)
	}
	parts := libraries.Finder{}.Stacks(report)
	if !slices.ContainsFunc(parts, func(p subject.StackPart) bool { return p.Folder && p.File == folders[0] }) {
		t.Errorf("no part names %q: %+v", folders, parts)
	}
	// A library without a path has no file to watch.
	if files := (Collector{}).Files(report); len(files) != 3 || files[0] != "/usr/lib/libcrypto.so.3" {
		t.Errorf("files %q", files)
	}
	if packageVersionIsLibrarys(catalogue.ErlangTLS, "erlang") {
		t.Error("the version of Erlang is not that of its ssl")
	}
}
