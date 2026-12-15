package sshscan

import "github.com/clavesight/clavesight/internal/data/report/sshreport"

// This file describes the symmetric part of SSH: the ciphers that encrypt
// the connection, the MACs that check each message has not been changed,
// and compression.
//
// They do not decide whether a connection is post-quantum (only the key
// exchange does), but they are part of the cryptography a server or
// client uses, so the reports, the JSON and the CBOM list them all, and
// the policy rates them as it rates the ciphers of TLS cipher suites.
//
// The KEXINIT message gives each list twice: once for data sent from the
// client to the server, once for the other way. They are almost always
// the same. The report has one list of each, in the order given for
// client to server, with anything offered in one direction only added at
// the end and marked (see mergeDirections).

// Directions, for an algorithm offered one way only.
const (
	directionClientToServer = "client to server only"
	directionServerToClient = "server to client only"
)

// describeSymmetric turns the cipher, MAC and compression lists of a
// KEXINIT message into the report's lists. It is used for servers and, in
// listening mode, clients.
func describeSymmetric(kex *kexInit) (encryption, macs, compression []sshreport.AlgorithmReport) {
	encryption = []sshreport.AlgorithmReport{}
	for _, entry := range mergeDirections(kex.EncryptionClientToServer, kex.EncryptionServerToClient) {
		encryption = append(encryption, sshreport.AlgorithmReport{
			Name:        entry.name,
			Description: sshreport.DescribeCipher(entry.name),
			Direction:   entry.direction,
			Primitives:  sshreport.CipherPrimitives(entry.name),
		})
	}
	macs = []sshreport.AlgorithmReport{}
	for _, entry := range mergeDirections(kex.MACClientToServer, kex.MACServerToClient) {
		macs = append(macs, sshreport.AlgorithmReport{
			Name:        entry.name,
			Description: sshreport.DescribeMAC(entry.name),
			Direction:   entry.direction,
			Primitives:  sshreport.MACPrimitives(entry.name),
		})
	}
	compression = []sshreport.AlgorithmReport{}
	for _, entry := range mergeDirections(kex.CompressionClientToServer, kex.CompressionServerToClient) {
		compression = append(compression, sshreport.AlgorithmReport{
			Name:        entry.name,
			Description: sshreport.DescribeCompression(entry.name),
			Direction:   entry.direction,
		})
	}
	return encryption, macs, compression
}

// directedName is an algorithm name with the direction it is offered in,
// or "" when it is offered both ways.
type directedName struct {
	name      string
	direction string
}

// mergeDirections makes one list from the two directions of a KEXINIT
// list: the client-to-server names in their order, then any name offered
// only from server to client. A name missing from one direction is marked
// with the direction it is offered in.
func mergeDirections(clientToServer, serverToClient []string) []directedName {
	merged := []directedName{}
	for _, name := range clientToServer {
		direction := ""
		if !contains(serverToClient, name) {
			direction = directionClientToServer
		}
		merged = append(merged, directedName{name, direction})
	}
	for _, name := range serverToClient {
		if !contains(clientToServer, name) {
			merged = append(merged, directedName{name, directionServerToClient})
		}
	}
	return merged
}
