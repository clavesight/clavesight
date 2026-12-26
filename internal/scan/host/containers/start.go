package containers

// What an image or a container has set for the programs started in it. Of the
// environment only OPENSSL_CONF and OPENSSL_CONF_INCLUDE are looked at: the other variables can hold passwords, and
// are dropped as the file is read.

import (
	"encoding/base64"
	"encoding/json"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// openSSLConf is the variable that names the file OpenSSL reads in place of its own, and
// openSSLInclude the one with the folder where short names in that file start.
const (
	openSSLConf    = "OPENSSL_CONF"
	openSSLInclude = "OPENSSL_CONF_INCLUDE"
)

// Start is what an image or a container has set.
type Start struct {
	// OpenSSLConf is the value of OPENSSL_CONF, and HasOpenSSLConf whether it is set: an
	// empty one counts too.
	OpenSSLConf    string
	HasOpenSSLConf bool
	// OpenSSLInclude and HasOpenSSLInclude are the same for OPENSSL_CONF_INCLUDE.
	OpenSSLInclude    string
	HasOpenSSLInclude bool
	// Folder is where programs start, "" for "/".
	Folder string

	known bool
}

// OpenSSLConfig gives the file that OpenSSL reads, "" for none. usual is its own. sure is
// false for a name that starts from the folder a program is in, which it can have left.
//
// Tried 2026-12-25 with OpenSSL 3.5 in images: the file named is read and its own is not. With
// an empty value, or a file that is not there, it reads none.
func (s Start) OpenSSLConfig(usual string) (name string, sure bool) {
	switch {
	case !s.HasOpenSSLConf:
		return usual, true
	case s.OpenSSLConf == "":
		return "", true
	case path.IsAbs(s.OpenSSLConf):
		return path.Clean(s.OpenSSLConf), true
	}
	return path.Join("/", s.Folder, s.OpenSSLConf), false
}

// OpenSSLIncludes gives the folders where short names in OpenSSL's configuration start: that
// of the variable, "" if it is not set, and the one that programs start in.
func (s Start) OpenSSLIncludes() (variable, folder string) {
	folder = path.Join("/", s.Folder)
	switch {
	case !s.HasOpenSSLInclude:
	case s.OpenSSLInclude == "":
		variable = "/"
	case path.IsAbs(s.OpenSSLInclude):
		variable = path.Clean(s.OpenSSLInclude)
	default:
		variable = path.Join(folder, s.OpenSSLInclude)
	}
	return variable, folder
}

// environment is a list of variables in a JSON file ("NAME=value"), of which only two are
// kept, by name.
type environment map[string]string

// UnmarshalJSON picks the variables out. The last one of a name counts.
func (e *environment) UnmarshalJSON(data []byte) error {
	var all []string
	if json.Unmarshal(data, &all) != nil {
		return nil // not a list: nothing is known, and the rest of the file still counts
	}
	for _, one := range all {
		if name, value, is := strings.Cut(one, "="); is && (name == openSSLConf || name == openSSLInclude) {
			if *e == nil {
				*e = environment{}
			}
			(*e)[name] = value
		}
	}
	return nil
}

// startConfig is how images, and Docker's containers, have it in their files.
type startConfig struct {
	Env        environment
	WorkingDir string
}

func (c startConfig) start() Start {
	start := Start{Folder: c.WorkingDir, known: true}
	start.OpenSSLConf, start.HasOpenSSLConf = c.Env[openSSLConf]
	start.OpenSSLInclude, start.HasOpenSSLInclude = c.Env[openSSLInclude]
	return start
}

// podmanImageStart reads what an image of Podman's or CRI-O's has set. The image's
// configuration is a file named after its digest, which is the image's number.
func podmanImageStart(root, base, id string) Start {
	var image struct{ Config startConfig }
	name := "=" + base64.StdEncoding.EncodeToString([]byte("sha256:"+id))
	if !readJSON(filepath.Join(root, base, "overlay-images", id, name), &image) {
		return Start{}
	}
	return image.Config.start()
}

// inherit gives each container of which nothing is known what its image has set, unless
// two images with the same layers differ. (A variable adds no layer.)
func (n *Names) inherit() {
	for i := range n.Images {
		container := &n.Images[i]
		if !container.Container || container.Start.known || len(container.Below) == 0 {
			continue
		}
		starts := []Start{}
		for _, image := range n.Images {
			if !image.Container && slices.Equal(image.Layers, container.Below) && !slices.Contains(starts, image.Start) {
				starts = append(starts, image.Start)
			}
		}
		if len(starts) == 1 {
			container.Start = starts[0]
		}
	}
}
