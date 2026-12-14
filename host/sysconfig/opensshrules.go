package sysconfig

import "github.com/clavesight/clavesight/report/hostreport"

// The policy's rule names for OpenSSH itself; see hostreport.
const (
	PrimitiveSSHServerPQ   = hostreport.PrimitiveSSHServerPQ
	PrimitiveSSHServerNoPQ = hostreport.PrimitiveSSHServerNoPQ
	PrimitiveSSHClientPQ   = hostreport.PrimitiveSSHClientPQ
	PrimitiveSSHClientNoPQ = hostreport.PrimitiveSSHClientNoPQ
)
