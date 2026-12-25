package cryptopolicy

// The crypto policies of images and containers in the CBOM. What they mean for the
// libraries there is judged by package libraries.

import (
	"reflect"
	"slices"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// place is an image or a container with a crypto policy.
type place struct {
	name    string // "Docker image almalinux:9"
	openSSL bool   // its OpenSSL follows the policy
}

// placesOf gives the images that have a policy, or the container that it is of. There are
// none if no image that is still there uses it.
func placesOf(report *hostreport.Report, p cryptopolicyreport.InContainers) []place {
	if p.Container != "" {
		return []place{{p.Container, slices.Contains(p.Libraries, "OpenSSL")}}
	}
	places := []place{}
	if report.ReadinessFacts == nil {
		return places
	}
	for _, image := range report.ReadinessFacts.Images {
		if image.Container || !image.Holds(p.Path) {
			continue
		}
		one := place{image.Name, slices.ContainsFunc(p.OpenSSLConfigs, image.Holds)}
		if !slices.Contains(places, one) {
			places = append(places, one)
		}
	}
	return places
}

// containerProperties gives a property of the machine for each image and container with a
// policy: its name, and whether OpenSSL goes by it there.
func containerProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, p := range report.ContainerCryptoPolicies {
		if p.Policy == nil {
			continue
		}
		for _, in := range placesOf(report, p) {
			value := p.Policy.Name + " in " + in.name + " (" + p.Path + ")"
			if !in.openSSL {
				value += "; not followed by an OpenSSL there"
			}
			properties = append(properties, subject.Property{Name: "clavesight:container-crypto-policy", Value: value})
		}
	}
	return properties
}

// addContainers adds what the policies of images and containers let OpenSSL use. Images
// often have the same policy, and share the components then. A policy that no OpenSSL
// follows gets none, as they would say what is not so. Nor does SSH: few images have a
// server, and its own component has what was set for it (package openssh).
func addContainers(report *hostreport.Report, b subject.CBOM) {
	type shared struct {
		first *cryptopolicyreport.InContainers
		names []string
	}
	policies := []shared{}
	for i := range report.ContainerCryptoPolicies {
		p := &report.ContainerCryptoPolicies[i]
		if p.Policy == nil {
			continue
		}
		names := []string{}
		for _, in := range placesOf(report, *p) {
			if in.openSSL {
				names = append(names, in.name)
			}
		}
		if len(names) == 0 {
			continue
		}
		at := slices.IndexFunc(policies, func(s shared) bool { return sameForOpenSSL(s.first.Policy, p.Policy) })
		if at < 0 {
			at, policies = len(policies), append(policies, shared{first: p})
		}
		for _, name := range names {
			if !slices.Contains(policies[at].names, name) {
				policies[at].names = append(policies[at].names, name)
			}
		}
	}
	for _, s := range policies {
		containerpaths.SortNames(s.names)
		in := []subject.Property{}
		for _, name := range s.names {
			in = append(in, subject.Property{Name: "clavesight:crypto-policy-in", Value: name})
		}
		addTLS(s.first.Policy, s.first.Container+s.first.Path+":", " in "+containerpaths.ListNames(slices.Clone(s.names)), in, b)
	}
}

// sameForOpenSSL says whether two policies have the same name and let OpenSSL use the same.
func sameForOpenSSL(a, b *cryptopolicyreport.Policy) bool {
	return a.Name == b.Name && a.TLSGroupsNote == b.TLSGroupsNote && reflect.DeepEqual(a.TLSVersions, b.TLSVersions) &&
		reflect.DeepEqual(a.TLSGroups, b.TLSGroups) && reflect.DeepEqual(a.TLSSignatureSchemes, b.TLSSignatureSchemes)
}
