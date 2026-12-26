//go:build linux

package containers

import (
	"encoding/json"
	"fmt"
	"testing"
)

// Which file OpenSSL reads.
func TestOpenSSLConfig(t *testing.T) {
	for _, test := range []struct {
		start Start
		want  string
		sure  bool
	}{
		{Start{}, "/etc/ssl/openssl.cnf", true},
		{Start{HasOpenSSLConf: true}, "", true},
		{Start{HasOpenSSLConf: true, OpenSSLConf: "/a/../b.cnf"}, "/b.cnf", true},
		{Start{HasOpenSSLConf: true, OpenSSLConf: "b.cnf", Folder: "/srv"}, "/srv/b.cnf", false},
		{Start{HasOpenSSLConf: true, OpenSSLConf: "../../b.cnf"}, "/b.cnf", false},
	} {
		if got, sure := test.start.OpenSSLConfig("/etc/ssl/openssl.cnf"); got != test.want || sure != test.sure {
			t.Errorf("%+v: %q, %t", test.start, got, sure)
		}
	}
}

// One variable is kept, the last of that name, and nothing of the others.
func TestEnvironment(t *testing.T) {
	for text, want := range map[string]string{
		`{"Env":["PASSWORD=secret","OPENSSL_CONF=/a","OPENSSL_CONF=/b=c","OPENSSL_CONF_INCLUDE=/x"],"WorkingDir":"/w"}`: `{/b=c true /x true /w true}`,
		`{"Env":null}`:                 `{ false  false  true}`,
		`{"Env":{"a":1}}`:              `{ false  false  true}`,
		`{"Env":["OPENSSL_CONF"]}`:     `{ false  false  true}`,
		`{"Env":["XOPENSSL_CONF=/a"]}`: `{ false  false  true}`,
	} {
		var config startConfig
		if err := json.Unmarshal([]byte(text), &config); err != nil {
			t.Errorf("%s: %v", text, err)
		}
		if got := fmt.Sprint(config.start()); got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
}

// Docker's images and containers. The one that nothing is known of has what its image has,
// if that is certain.
func TestStartOfDocker(t *testing.T) {
	root := t.TempDir()
	const d = "var/lib/docker/image/overlay2/"
	tree(t, root, map[string]string{
		d + "imagedb/content/sha256/one":                 `{"config":{"Env":["OPENSSL_CONF=/one"]},"rootfs":{"diff_ids":["sha256:aaa"]}}`,
		d + "imagedb/content/sha256/two":                 `{"config":{},"rootfs":{"diff_ids":["sha256:aaa"]}}`,
		d + "imagedb/content/sha256/six":                 `{"config":{"Env":["OPENSSL_CONF=/six"]},"rootfs":{"diff_ids":["sha256:bbb"]}}`,
		d + "layerdb/sha256/aaa/cache-id":                "a",
		d + "layerdb/sha256/bbb/cache-id":                "b",
		d + "layerdb/mounts/known/mount-id":              "k",
		d + "layerdb/mounts/known/parent":                "sha256:bbb",
		"var/lib/docker/containers/known/config.v2.json": `{"Name":"/known","Config":{"Env":["OPENSSL_CONF=/own"]}}`,
		d + "layerdb/mounts/unknown/mount-id":            "u",
		d + "layerdb/mounts/unknown/parent":              "sha256:bbb",
		d + "layerdb/mounts/doubtful/mount-id":           "d",
		d + "layerdb/mounts/doubtful/parent":             "sha256:aaa",
	})
	got := map[string]string{}
	for _, image := range Read(root).Images {
		got[image.Name] = image.Start.OpenSSLConf
	}
	want := map[string]string{"Docker image one (untagged)": "/one", "Docker image two (untagged)": "", "Docker image six (untagged)": "/six",
		"Docker container known" + ownFiles: "/own", "Docker container unknown" + ownFiles: "/six", "Docker container doubtful" + ownFiles: ""}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// Where the short names in OpenSSL's configuration start.
func TestOpenSSLIncludes(t *testing.T) {
	for _, test := range []struct {
		start            Start
		variable, folder string
	}{
		{Start{}, "", "/"},
		{Start{Folder: "/w"}, "", "/w"},
		{Start{HasOpenSSLInclude: true, Folder: "/w"}, "/", "/w"},
		{Start{HasOpenSSLInclude: true, OpenSSLInclude: "/a/", Folder: "/w"}, "/a", "/w"},
		{Start{HasOpenSSLInclude: true, OpenSSLInclude: "a", Folder: "/w"}, "/w/a", "/w"},
	} {
		if variable, folder := test.start.OpenSSLIncludes(); variable != test.variable || folder != test.folder {
			t.Errorf("%+v: %q, %q", test.start, variable, folder)
		}
	}
}
