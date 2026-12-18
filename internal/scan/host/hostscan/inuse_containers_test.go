package hostscan

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// A file in a container's folder is never "not seen": programs inside
// containers are not looked into.
func TestContainerFilesAlwaysCount(t *testing.T) {
	parts := []subject.StackPart{}
	for _, path := range []string{
		"/var/lib/incus/storage-pools/p/containers/c/rootfs/usr/lib/libcrypto.so.3",
		"/home/a/.local/share/containers/storage/overlay/x/diff/usr/lib/libcrypto.so.3",
		"/var/lib/docker/overlay2/x/diff/usr/lib/libcrypto.so.3",
		"/opt/unused/libcrypto.so.3",
	} {
		parts = append(parts, subject.StackPart{PQPart: hostreport.PQPart{Protocol: "TLS", Path: path}, File: path})
	}
	got := markUse(&hostreport.Report{}, parts, running.Result{})
	for i, part := range got {
		want := ""
		if i == len(got)-1 {
			want = hostreport.UseNotSeen
		}
		if part.Use != want {
			t.Errorf("%s: %q", part.Path, part.Use)
		}
	}
}

// markUse records the use of the parts' files as a scan would, then marks
// the parts from what was recorded, as reading a report does.
func markUse(report *hostreport.Report, parts []subject.StackPart, result running.Result) []hostreport.PQPart {
	files := []watchedFile{}
	for _, part := range parts {
		if part.File != "" {
			files = append(files, watchedFile{part.File, part.Folder})
		}
	}
	recordUse(report, files, result)
	return readiness.ApplyUse(list.All(), report, parts)
}

// plain gives the report's parts of stack parts.
func plain(parts []subject.StackPart) []hostreport.PQPart {
	result := []hostreport.PQPart{}
	for _, part := range parts {
		result = append(result, part.PQPart)
	}
	return result
}
