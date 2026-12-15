package cbom

// This file writes a TLS connection's session features (extended master
// secret, secure renegotiation, encrypt-then-MAC, compression, session
// tickets and OCSP stapling; see tlsscan's sessionfeatures.go) as
// properties. CycloneDX has no fields for them.
//
// For a server they go on the protocol component of the version they were
// tested with, as "yes" or "no". For a client they go on the client's
// component, as "offered" or "not offered".

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// sessionFeatureProperties gives the properties of a server's session
// features that were tested with this version ("TLS 1.2"), or none.
func sessionFeatureProperties(f *tlsreport.SessionFeatures, version string) []Property {
	properties := []Property{}
	if f == nil {
		return properties
	}
	add := func(name string, value *bool) {
		if value == nil {
			return
		}
		text := "no"
		if *value {
			text = "yes"
		}
		properties = append(properties, Property{"clavesight:" + name, text})
	}
	if f.TestedWith == version {
		add("extended-master-secret", f.ExtendedMasterSecret)
		add("secure-renegotiation", f.SecureRenegotiation)
		add("encrypt-then-mac", f.EncryptThenMAC)
		if f.Compression != "" {
			properties = append(properties, Property{"clavesight:compression", f.Compression})
		}
		add("session-tickets", f.SessionTickets)
	}
	if f.OCSPTestedWith == version {
		add("ocsp-stapling", f.OCSPStapling)
	}
	return properties
}

// clientSessionFeatureProperties gives the properties of what a client
// offered.
func clientSessionFeatureProperties(f tlsreport.ClientSessionFeatures) []Property {
	offered := func(name string, value bool) Property {
		if value {
			return Property{"clavesight:" + name, "offered"}
		}
		return Property{"clavesight:" + name, "not offered"}
	}
	properties := []Property{
		offered("extended-master-secret", f.ExtendedMasterSecret),
		offered("secure-renegotiation", f.SecureRenegotiation),
		offered("encrypt-then-mac", f.EncryptThenMAC),
		offered("session-tickets", f.SessionTickets),
		offered("ocsp-stapling", f.OCSPStapling),
	}
	if len(f.Compression) > 0 {
		properties = append(properties, Property{"clavesight:compression", "offered: " + strings.Join(f.Compression, ", ")})
	}
	return properties
}
