package openssh

import (
	"strconv"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// The settings of the SSH server and client, as properties of the machine in
// the CBOM (the CBOM has no field for them). One property per configuration
// file read, in the order they were found.

var (
	_ subject.Described = Server{}
	_ subject.Described = Client{}
)

// MachineProperties gives one "clavesight:ssh-server-config" property for each
// sshd configuration read.
func (Server) MachineProperties(report *hostreport.Report) []subject.Property {
	var properties []subject.Property
	for _, server := range report.SSHServers {
		text := server.Path + ": KexAlgorithms " + server.KexSetting
		switch {
		case server.Unreadable != "":
			text = server.Path + ": not known, could not read " + server.Unreadable
		case server.KexSetting == "":
			text += "not set (sshd's default)"
		default:
			text += " (set in " + server.KexSetIn + ")"
		}
		if server.Version != "" {
			text += "; OpenSSH " + server.Version
		}
		if server.HostKeyAlgorithmsSetting != "" {
			text += "; HostKeyAlgorithms " + server.HostKeyAlgorithmsSetting + " (set in " + server.HostKeyAlgorithmsSetIn + ")"
		}
		if server.PubkeyAuthentication != "" {
			text += "; PubkeyAuthentication " + server.PubkeyAuthentication + " (set in " + server.PubkeyAuthenticationSetIn + ")"
		}
		if server.AuthenticationMethods != "" {
			text += "; AuthenticationMethods " + server.AuthenticationMethods + " (set in " + server.AuthenticationMethodsSetIn + ")"
		}
		text += signatureText(server.SignatureSettings)
		if server.CiphersSetting != "" {
			text += "; Ciphers " + server.CiphersSetting + " (set in " + server.CiphersSetIn + ")"
		}
		if server.MACsSetting != "" {
			text += "; MACs " + server.MACsSetting + " (set in " + server.MACsSetIn + ")"
		}
		properties = append(properties, subject.Property{Name: "clavesight:ssh-server-config", Value: text})
	}
	return properties
}

// MachineProperties gives one "clavesight:ssh-client-config" property for each
// ssh client configuration read.
func (Client) MachineProperties(report *hostreport.Report) []subject.Property {
	var properties []subject.Property
	for _, client := range report.SSHClients {
		text := client.Path + ": KexAlgorithms " + client.KexSetting
		switch {
		case client.Unreadable != "":
			text = client.Path + ": not known, could not read " + client.Unreadable
		case client.KexSetting == "":
			text += "not set (ssh's default)"
		default:
			text += " (set in " + client.KexSetIn + ")"
		}
		if client.Version != "" {
			text += "; OpenSSH " + client.Version
		}
		text += signatureText(client.SignatureSettings)
		if client.CiphersSetting != "" {
			text += "; Ciphers " + client.CiphersSetting + " (set in " + client.CiphersSetIn + ")"
		}
		if client.MACsSetting != "" {
			text += "; MACs " + client.MACsSetting + " (set in " + client.MACsSetIn + ")"
		}
		if len(client.Overrides) > 0 {
			text += "; " + strconv.Itoa(len(client.Overrides)) + " settings for some hosts"
		}
		properties = append(properties, subject.Property{Name: "clavesight:ssh-client-config", Value: text})
	}
	return properties
}
