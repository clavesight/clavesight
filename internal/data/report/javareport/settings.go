package javareport

// The names of the Java settings that change its TLS. The scan reads them, and the
// notes on an installation name the one that switches ML-KEM off.

// Two settings of java.security, which list the algorithms that Java refuses.
const (
	// TLSSetting is for TLS connections.
	TLSSetting = "jdk.tls.disabledAlgorithms"
	// CertPathSetting is for certificate chains.
	CertPathSetting = "jdk.certpath.disabledAlgorithms"
)

// Three properties that a program can be started with (-D...).
const (
	// NamedGroupsProperty chooses the key exchange groups.
	NamedGroupsProperty = "jdk.tls.namedGroups"
	// ClientProtocolsProperty and ServerProtocolsProperty choose the TLS versions.
	ClientProtocolsProperty = "jdk.tls.client.protocols"
	ServerProtocolsProperty = "jdk.tls.server.protocols"
)
