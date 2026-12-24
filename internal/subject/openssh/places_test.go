package openssh

// Where the settings of the client and the two servers are: FreeBSD's port has its own.
const (
	clientConfig = "/etc/ssh/ssh_config"
	etcConfig    = "/etc/ssh/sshd_config"
	portConfig   = "/usr/local/etc/ssh/sshd_config"
)
