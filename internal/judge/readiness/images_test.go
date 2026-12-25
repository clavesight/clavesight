package readiness

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// The images named beside a file are those that use it.
func TestWhereUsed(t *testing.T) {
	const layer, file = "/store/base", "/store/base/etc/ssl/openssl.cnf"
	type images = []hostreport.ContainerImage
	uses := func(name string) hostreport.ContainerImage {
		return hostreport.ContainerImage{Name: name, Layers: []string{layer, "/store/" + name}}
	}
	hides := func(name string) hostreport.ContainerImage {
		image := uses(name)
		image.Hidden = []string{file}
		return image
	}
	const docker, containerd = "Docker image a, Docker image b", "a layer of images a, b"
	for name, test := range map[string]struct {
		is     string
		images images
		want   string
	}{
		"no facts":              {docker, nil, docker},
		"all use it":            {docker, images{uses("Docker image a"), uses("Docker image b")}, docker},
		"one does":              {docker, images{hides("Docker image a"), uses("Docker image b")}, "Docker image b"},
		"none does":             {docker, images{hides("Docker image a"), hides("Docker image b")}, docker + "; not used there"},
		"containerd, one":       {containerd, images{hides("containerd image a"), uses("containerd image b")}, "a layer of image b"},
		"containerd, two":       {"a layer of images a, b, c", images{uses("containerd image c"), hides("containerd image a"), uses("containerd image b")}, "a layer of images b, c"},
		"another's file":        {docker, images{{Name: "Docker image c", Layers: []string{"/store/other"}, Hidden: []string{file}}}, docker},
		"a container's own":     {"Docker container web", images{{Name: "Docker container web (its own files)", Container: true, Layers: []string{layer}}}, "Docker container web"},
		"one name twice":        {docker, images{uses("Docker image a"), uses("Docker image a"), hides("Docker image b")}, "Docker image a"},
		"more than are named":   {docker, images{hides("x"), uses("e"), uses("d"), uses("c"), uses("b"), uses("a")}, "a, b, c, 2 others"},
		"more, with containerd": {containerd, images{hides("x"), uses("d"), uses("c"), uses("b"), uses("a")}, "a layer of images a, b, c and others"},
	} {
		report := &hostreport.Report{ContainerFolders: []hostreport.ContainerFolder{{Folder: "/store", Is: "the store"}, {Folder: layer, Is: test.is}}}
		if test.images != nil {
			report.ReadinessFacts = &hostreport.ReadinessFacts{Images: test.images}
		}
		if got := whereUsed(report, file); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
		if got := whereUsed(report, "/etc/ssl/openssl.cnf"); got != "" {
			t.Errorf("%s: this machine's own file is in %q", name, got)
		}
	}
}
