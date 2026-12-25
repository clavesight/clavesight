package opensslsettings

// The openssl.cnf files of images and containers that have settings for every TLS
// connection, each file an entry of its own.

import (
	"slices"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.Pathed = Subject{}

// Paths are the files in images: the scan says which image each is in, and whether
// a layer above hides it (subject.Pathed).
func (Subject) Paths(report *hostreport.Report) []string {
	paths := []string{}
	for _, c := range report.ContainerOpenSSLConfigs {
		if c.Container == "" {
			paths = append(paths, c.Path)
		}
	}
	return paths
}

var _ subject.Unused = Subject{}

// UnusedIn gives the files that this image has, and does not read.
func (Subject) UnusedIn(report *hostreport.Report, name string, layers []string) []string {
	paths := []string{}
	for _, c := range report.ContainerOpenSSLConfigs {
		if slices.ContainsFunc(c.UnusedIn, func(image containerpaths.Image) bool { return image.Is(name, layers) }) {
			paths = append(paths, c.Path)
		}
	}
	return paths
}

// containerParts gives a part for each file that rules post-quantum key exchange
// out.
func containerParts(report *hostreport.Report) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, c := range report.ContainerOpenSSLConfigs {
		restriction, found := opensslrules.Restricts(c.DefaultSettings)
		if !found {
			continue
		}
		what := "OpenSSL configuration"
		if c.Container != "" {
			what = configOf(c.Programs, c.Container)
		}
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "OpenSSL configuration", What: what, Path: c.Path, Item: c.Container,
			PostQuantum: hostreport.ReadyNo, Why: restriction.Why + ", for programs that do not set their own" + subject.ToFix(report.Trust, "remove the line, or "+restriction.Fix)})
	}
	return parts
}

// containerProperties gives a property of the machine for each of them, in the CBOM.
func containerProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, c := range report.ContainerOpenSSLConfigs {
		if restriction, found := opensslrules.Restricts(c.DefaultSettings); found {
			properties = append(properties, subject.Property{Name: "clavesight:openssl-container-config", Value: c.Path + inContainer(c.Container) + ": " + restriction.Why})
		}
	}
	return properties
}
