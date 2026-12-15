package sysconfig

import "github.com/clavesight/clavesight/internal/data/report/hostreport"

// The policy's rule names for OpenSSH itself; see hostreport.
const (
	PrimitiveSSHServerPQ   = hostreport.PrimitiveSSHServerPQ
	PrimitiveSSHServerNoPQ = hostreport.PrimitiveSSHServerNoPQ
	PrimitiveSSHClientPQ   = hostreport.PrimitiveSSHClientPQ
	PrimitiveSSHClientNoPQ = hostreport.PrimitiveSSHClientNoPQ
)

// AllPrimitives lists the primitives only this package gives (the others
// are the TLS scan's), for the policy coverage test: OpenSSH's.
func AllPrimitives() []string {
	return []string{PrimitiveSSHServerPQ, PrimitiveSSHServerNoPQ, PrimitiveSSHClientPQ, PrimitiveSSHClientNoPQ}
}
