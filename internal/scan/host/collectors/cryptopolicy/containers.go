package cryptopolicy

// The crypto policies of images and containers. An image of the Red Hat family has
// one of its own, which its libraries follow whatever the machine's is. A running
// container's can be another than its image's: on a machine in FIPS mode Podman
// mounts the policy FIPS over it.
//
// Package libraries says what follows for the libraries.

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
)

const (
	policyConfigFile = "/etc/crypto-policies/config" // the policy asked for
	openSSLConfig    = "/etc/pki/tls/openssl.cnf"    // the Red Hat family's
)

// StartSettings asks for none: MarkStarted is for the running containers.
func (Collector) StartSettings() []processreport.StartSetting { return nil }

// MarkStarted reads the policies of the images that the disk search found
// libraries in, and then those of the running containers.
func (Collector) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	if started.System == "windows" {
		return nil
	}
	collectImages(report, "/")
	for _, container := range started.Containers {
		addRunning(report, container)
	}
	return nil
}

// collectImages reads the policy of each image that has a library which follows it.
// root is "/" except in tests.
//
// A container has its image's policy unless it has set one itself, which writes the
// file that names it. That one is added with the container's name, whether or not the
// container runs. addRunning puts what a running one really has in its place.
func collectImages(report *hostreport.Report, root string) {
	paths := []string{}
	for _, library := range report.Libraries {
		if containerpaths.Top(library.Path) != "" && slices.Contains(cryptopolicyreport.Followers, library.Name) {
			paths = append(paths, library.Path)
		}
	}
	if len(paths) == 0 {
		return
	}
	at := map[string]int{} // by the file that names the policy
	for _, image := range containers.Read(root).ImagesWith(paths) {
		if image.Container {
			addChanged(report, root, image, paths)
			continue
		}
		if !slices.ContainsFunc(paths, func(path string) bool { return slices.Contains(image.Layers, containerpaths.Top(path)) }) {
			continue
		}
		view := image.View(root)
		name := onMachine(root, view.Place(cryptopolicyreport.StateFile))
		if name == "" {
			continue // no crypto policy
		}
		i, known := at[name]
		if !known {
			policy, err := policyfiles.ReadFrom(view.Locate)
			if err != nil {
				report.Problems = append(report.Problems, "could not read the crypto policy of an image: "+err.Error())
			}
			if policy == nil {
				continue
			}
			i = len(report.ContainerCryptoPolicies)
			at[name] = i
			report.ContainerCryptoPolicies = append(report.ContainerCryptoPolicies,
				cryptopolicyreport.InContainers{Path: name, Libraries: []string{}, OpenSSLConfigs: []string{}, Policy: describe(policy)})
		}
		p := &report.ContainerCryptoPolicies[i]
		read, _ := image.Start.OpenSSLConfig(openSSLConfig)
		config := onMachine(root, view.Place(read))
		switch {
		case !bringsIn(view, read):
			if image.Start.HasOpenSSLConf {
				p.NotFollowedIn = append(p.NotFollowedIn, containerpaths.Image{Name: image.Name, Layers: image.Layers})
			}
		case !slices.Contains(p.OpenSSLConfigs, config):
			p.OpenSSLConfigs = append(p.OpenSSLConfigs, config)
		}
	}
}

// addChanged adds the policy that a container has set itself, if it has a library
// that follows it. paths are those of all the libraries.
func addChanged(report *hostreport.Report, root string, container containers.Image, paths []string) {
	view := container.View(root)
	name := onMachine(root, view.Place(cryptopolicyreport.StateFile))
	if len(container.Below) == 0 || !slices.Contains(container.Layers, containerpaths.Top(name)) {
		return
	}
	libraries := []string{}
	read, _ := container.Start.OpenSSLConfig(openSSLConfig)
	for _, library := range report.Libraries {
		top := containerpaths.Top(library.Path)
		if !slices.Contains(paths, library.Path) || !slices.Contains(container.Layers, top) && !slices.Contains(container.Below, top) ||
			onMachine(root, view.Locate(strings.TrimPrefix(library.Path, top))) != library.Path || // replaced or deleted above
			library.Name == "OpenSSL" && !bringsIn(view, read) || slices.Contains(libraries, library.Name) {
			continue
		}
		libraries = append(libraries, library.Name)
	}
	if len(libraries) == 0 {
		return
	}
	policy, err := policyfiles.ReadFrom(view.Locate)
	if err != nil {
		report.Problems = append(report.Problems, "could not read the crypto policy of "+container.ContainerName()+": "+err.Error())
	}
	if policy == nil {
		return
	}
	slices.Sort(libraries)
	report.ContainerCryptoPolicies = append(report.ContainerCryptoPolicies, cryptopolicyreport.InContainers{
		Path: name, Container: container.ContainerName(), Libraries: libraries, OpenSSLConfigs: []string{}, Policy: describe(policy)})
}

// bringsIn says whether the file that OpenSSL reads in a view, "" for none, includes the
// crypto policy.
func bringsIn(view *containers.View, file string) bool {
	if file == "" {
		return false
	}
	config, err := sysconfig.ReadOpenSSLConfigIn(view, file)
	return err == nil && config != nil && config.UsesCryptoPolicy
}

// onMachine gives a place under root as the machine's own path, "" for none.
func onMachine(root, place string) string {
	if place == "" || root == "/" {
		return filepath.ToSlash(place)
	}
	return strings.TrimPrefix(filepath.ToSlash(place), filepath.ToSlash(filepath.Clean(root)))
}

// addRunning reads the policy of a running container as it is there, and adds it if
// it is not an image's that is in the report already.
func addRunning(report *hostreport.Report, container subject.StartedContainer) {
	view := containers.Rooted(container.Root)
	libraries := loaded(container.Result.Processes, bringsIn(view, openSSLConfig))
	if len(libraries) == 0 {
		return
	}
	policy, err := policyfiles.ReadFrom(view.Locate)
	if err != nil || policy == nil {
		return
	}
	if report.FIPSMode.IsYes() && asksForFIPS(view) {
		// What is mounted is the settings and this file, and not the file that
		// names the policy in force.
		policy.Name, policy.Base, policy.SubPolicies = "FIPS", "FIPS", nil
	}
	described := describe(policy)
	for i := range report.ContainerCryptoPolicies {
		// One it has set itself is in the report by now, but something may be mounted
		// over it.
		p := &report.ContainerCryptoPolicies[i]
		if container.Layer != "" && p.Container != "" && containerpaths.Top(p.Path) == container.Layer {
			p.Libraries, p.Policy = libraries, described
			return
		}
	}
	if slices.ContainsFunc(report.ContainerCryptoPolicies, func(p cryptopolicyreport.InContainers) bool {
		return p.Container == "" && container.Is(cryptopolicyreport.StateFile, p.Path) && reflect.DeepEqual(p.Policy, described)
	}) {
		return
	}
	report.ContainerCryptoPolicies = append(report.ContainerCryptoPolicies, cryptopolicyreport.InContainers{
		Path: cryptopolicyreport.StateFile, Container: container.Name, Libraries: libraries, OpenSSLConfigs: []string{}, Policy: described})
}

// loaded gives the libraries that follow the policy and that some program has
// loaded. OpenSSL is one only if its openssl.cnf brings the policy in.
func loaded(processes []processreport.Process, openSSL bool) []string {
	found := []string{}
	for _, one := range []struct{ name, file string }{{"OpenSSL", "libssl.so"}, {"GnuTLS", "libgnutls.so"}, {"NSS", "libssl3.so"}, {"libssh", "libssh.so"}} {
		if one.name == "OpenSSL" && !openSSL {
			continue
		}
		if slices.ContainsFunc(processes, func(p processreport.Process) bool { return processreport.Program{Files: p.Files}.Uses(one.file) }) {
			found = append(found, one.name)
		}
	}
	return found
}

// asksForFIPS says whether the file that says which policy to set names FIPS.
func asksForFIPS(view *containers.View) bool {
	data, err := regularfile.Read(view.Locate(policyConfigFile))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			return line == "FIPS"
		}
	}
	return false
}
