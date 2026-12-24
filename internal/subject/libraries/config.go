package libraries

// The OpenSSL configuration files the libraries read (openssl.cnf), which
// can change what programs using OpenSSL offer: their own section of the
// host report, and properties of the machine in the CBOM.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/subject"
)

var (
	_ subject.Drawn     = Finder{}
	_ subject.Placed    = Finder{}
	_ subject.Described = Finder{}
)

// Place says the OPENSSL CONFIGURATION section comes after the other
// subjects' usual sections, before the trust stores (see subject.Placed).
func (Finder) Place() subject.Place { return subject.PlaceConfigs }

// Draw describes each openssl.cnf: the libraries using it, whether it brings
// in the system's crypto policy, and what it changes. Nothing is drawn if
// there is none.
func (Finder) Draw(report *hostreport.Report, _ *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	if len(report.OpenSSLConfigs) == 0 {
		return
	}
	d.Heading("OPENSSL CONFIGURATION")
	d.Explain("OpenSSL reads this settings file, which can change what programs using OpenSSL offer.")
	for _, config := range report.OpenSSLConfigs {
		d.Subheading(config.Path)
		usesPolicy := "no"
		if config.UsesCryptoPolicy {
			usesPolicy = "yes"
		}
		rows := [][]string{
			{"Used by:", strings.Join(config.Libraries, ", ")},
			{"Uses the crypto policy:", usesPolicy},
			{"Providers switched on:", d.NoneIfEmpty(strings.Join(config.Providers, ", "))},
		}
		if len(config.AutomaticProviders) > 0 {
			rows = append(rows, []string{"Loaded automatically:", strings.Join(config.AutomaticProviders, ", ") +
				" (the system is in FIPS mode, and this OpenSSL then loads them itself and uses only the fips provider's algorithms)"})
		}
		rows = append(rows,
			[]string{"Includes:", d.NoneIfEmpty(strings.Join(config.Includes, ", "))},
			[]string{"Own TLS settings:", d.NoneIfEmpty(strings.Join(config.Settings, "; "))})
		if places := settingPlaces(config); places != "" {
			rows = append(rows, []string{"Set in included files:", places})
		}
		d.Table(4, rows)
	}
}

// settingPlaces says which of the settings are in files that the configuration
// includes, "" for none.
func settingPlaces(config opensslreport.Config) string {
	places := []string{}
	for _, one := range config.IncludedSettings {
		places = append(places, one.Setting+" ("+one.Path+")")
	}
	return strings.Join(places, "; ")
}

// MachineProperties gives a property of the machine for each openssl.cnf.
// (A finder's properties are asked for whether or not it is Present.)
func (Finder) MachineProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, config := range report.OpenSSLConfigs {
		text := config.Path + ": providers " + orNone(strings.Join(config.Providers, ", "))
		if len(config.AutomaticProviders) > 0 {
			text += "; loaded automatically in FIPS mode: " + strings.Join(config.AutomaticProviders, ", ")
		}
		if config.UsesCryptoPolicy {
			text += "; uses the crypto policy"
		}
		if len(config.Settings) > 0 {
			text += "; own settings: " + strings.Join(config.Settings, "; ")
		}
		properties = append(properties, subject.Property{Name: "clavesight:openssl-config", Value: text})
	}
	return properties
}

// orNone shows "(none)" for an empty value.
func orNone(value string) string {
	if value == "" {
		return "(none)"
	}
	return value
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Finder) Section() subject.Section { return subject.SectionTLS }
