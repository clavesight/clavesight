// Package kerberosreport is the part of a machine's report about the encryption types that
// Kerberos's own settings allow, and what those types are made of.
package kerberosreport

import "github.com/clavesight/clavesight/internal/data/report/settingreport"

// The settings that are read (Setting.Name).
const (
	Permitted = "permitted_enctypes"   // all that a client or a server may use
	Login     = "default_tkt_enctypes" // what a client asks for when it logs in
	Service   = "default_tgs_enctypes" // what it asks for to use a service
	Keys      = "supported_enctypes"   // the keys that a server makes for its accounts
	MasterKey = "master_key_type"      // the key that a server's database is encrypted with
)

// Setting is one setting that names encryption types.
type Setting struct {
	Name string `json:"name"`
	File string `json:"file"`
	// Realm is the part of the network that a server's setting is for, "" for the others.
	Realm string `json:"realm,omitempty"`
	// Server is true for a setting that only a server goes by, not the rest of the machine.
	Server bool `json:"server"`
	// Container is the container or image whose setting it is, "" for the machine's own.
	Container string                    `json:"container,omitempty"`
	Types     []settingreport.Algorithm `json:"types"`
}
