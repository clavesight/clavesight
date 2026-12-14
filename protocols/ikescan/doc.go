// Package ikescan finds out what an IKE server or client supports: IKE is
// how IPsec VPNs set up their keys.
//
// For a server (Scanner.Scan) it sends many narrow offers over UDP and reads
// which are accepted, without ever making real keys (see scan.go). For a
// client that connects to clavesight's listening mode (ScanClient) it reads
// the client's first message, which lists its proposals. registry.go names
// every algorithm, with the building blocks ("primitives") a security policy
// classifies. Start reading at scan.go.
package ikescan
