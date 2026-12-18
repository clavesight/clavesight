// Package coverage holds what a report says about the scan itself: whether it
// finished, what it did not look at, and the options that decided what it
// looked at. With it, a reader can tell "nothing was found" from "nothing was
// looked for".
//
// The words are fixed, so that a program can count them. The sentences that
// explain them stay in the report's problems and notes.
package coverage

import "slices"

// Why a network scan or a listening session is not complete.
const (
	Blocked            = "blocked"              // the server started refusing the scanner
	ConnectionFailed   = "connection failed"    // a connection could not be made or was lost
	NoAnswer           = "no answer"            // some offers got no answer
	NoHandshake        = "no handshake"         // no handshake succeeded
	NotTested          = "not tested"           // part of the scan could not be run
	HostKeyNotFetched  = "host key not fetched" // an SSH host key is missing
	CertificateNotRead = "certificate not read"
	NotReadInFull      = "not read in full" // listening: the client's offer
)

// Why a host scan is not complete.
const (
	NotAdministrator       = "not administrator"
	FoldersNotRead         = "folders not read"
	ProgramsNotSeen        = "programs not seen"
	SettingsNotRead        = "settings not read"
	DisksNotRead           = "disks not read"
	ServiceCheckFailed     = "service check failed"
	ServiceCheckIncomplete = "service check incomplete"
	Problems               = "problems" // see the report's problems
)

// Server is the coverage of a server scan.
type Server struct {
	Complete    bool          `json:"complete"`
	Incomplete  []string      `json:"incomplete"`
	NotLookedAt []string      `json:"not_looked_at"`
	Options     ServerOptions `json:"options"`
}

// ServerOptions are the options that change what a server scan looks at.
type ServerOptions struct {
	TimeoutSeconds  float64 `json:"timeout_seconds"`
	FollowRedirects bool    `json:"follow_redirects"`
	RedirectCheck   string  `json:"redirect_check"`
	QUICCheck       string  `json:"quic_check"`
}

// Client is the coverage of one client seen in listening mode.
type Client struct {
	Complete   bool          `json:"complete"`
	Incomplete []string      `json:"incomplete"`
	Options    ClientOptions `json:"options"`
}

// ClientOptions are the listening options that change what is read.
type ClientOptions struct {
	TimeoutSeconds float64 `json:"timeout_seconds"`
}

// Host is the coverage of a host scan. The folders searched and left out are
// in the report's disk_search.
type Host struct {
	Complete    bool        `json:"complete"`
	Incomplete  []string    `json:"incomplete"`
	NotLookedAt []string    `json:"not_looked_at"`
	Options     HostOptions `json:"options"`
}

// HostOptions are the options that change what a host scan looks at.
type HostOptions struct {
	ProbeServices bool `json:"probe_services"`
	IncludeCaches bool `json:"include_caches"`
}

// Add adds words to a list, each once.
func Add(list []string, words ...string) []string {
	for _, word := range words {
		if !slices.Contains(list, word) {
			list = append(list, word)
		}
	}
	return list
}
