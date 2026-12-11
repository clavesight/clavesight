package sysconfig

// The policy's rule names for OpenSSH itself: the sshd server and the ssh
// client. They are judged on the key exchanges they really use, whether
// OpenSSH's built-in list or what their settings make of it, so no version
// rules are needed: an old OpenSSH, or a setting that leaves out the
// post-quantum key exchanges, gets the "no-post-quantum" rule.
const (
	PrimitiveSSHServerPQ   = "SSH-server-post-quantum"
	PrimitiveSSHServerNoPQ = "SSH-server-no-post-quantum"
	// The client's rules are the ones other SSH clients (PuTTY, WinSCP
	// and so on) are given too.
	PrimitiveSSHClientPQ   = "SSH-client-post-quantum"
	PrimitiveSSHClientNoPQ = "SSH-client-no-post-quantum"
)
