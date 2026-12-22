package hostscan

import (
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
)

// A later layer's file replaces the one below it.
func TestImageAnswers(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "l/top/usr/lib/libcrypto.so.3"), "new")
	names := &containers.Names{Images: []containers.Image{
		{Name: "old", Layers: []string{"/l/base"}},
		{Name: "updated", Layers: []string{"/l/base", "/l/top"}},
		{Name: "empty", Layers: []string{"/l/other"}},
	}}
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Path: "/l/base/usr/lib/libcrypto.so.3"}, {Path: "/l/top/usr/lib/libcrypto.so.3"},
	}}
	recordImages(report, names, root)
	got := readiness.ImageAnswers([]hostreport.PQPart{
		{Protocol: "TLS", PostQuantum: hostreport.ReadyNo, Path: "/l/base/usr/lib/libcrypto.so.3"},
		{Protocol: "TLS", PostQuantum: hostreport.ReadyYes, Path: "/l/top/usr/lib/libcrypto.so.3"},
	}, report.ReadinessFacts.Images)
	answers := map[string]string{}
	for _, image := range got {
		answers[image.Name] = image.Answers.Of(hostreport.AnswerTLS)
	}
	if answers["old"] != hostreport.ReadyNo || answers["updated"] != hostreport.ReadyYes || answers["empty"] != hostreport.ReadyNone {
		t.Errorf("%v", answers)
	}
}
