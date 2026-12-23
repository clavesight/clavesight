package certificates

// Which certificates Windows services use. Two places name them, both in
// the registry and both by the certificate's SHA-1 thumbprint:
//
//   - Remote Desktop: HKLM\SYSTEM\CurrentControlSet\Control\Terminal
//     Server\WinStations\RDP-Tcp, value SSLCertificateSHA1Hash. Without it
//     Remote Desktop makes a self-signed certificate of its own (in the
//     "Remote Desktop" store, which is read like the others).
//   - HTTP.sys, the web server inside Windows that IIS, WinRM over HTTPS,
//     AD FS and others use: HKLM\SYSTEM\CurrentControlSet\Services\HTTP\
//     Parameters\SslBindingInfo (one key per address and port, such as
//     "0.0.0.0:443") and SslSniBindingInfo (per host name). Each holds the
//     certificate's hash in SslCertHash and the program's identifier in
//     AppId; IIS's is well known.
//
// Only these values are read. Whether a service is running is told in
// hostscan by the port it listens on.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// ServiceRegistry is a registry that can also read numbers.
type ServiceRegistry interface {
	SubKeys(key string) []string
	Binary(key, name string) (value []byte, found bool)
	// Number reads a REG_DWORD value.
	Number(key, name string) (value uint32, found bool)
	// Text reads a REG_SZ value.
	Text(key, name string) (value string, found bool)
}

// WindowsBinding is a service's use of a certificate, named by thumbprint.
type WindowsBinding struct {
	Service    string // "Remote Desktop", "IIS (HTTP.sys)"...
	Where      string // the registry key that says so
	Thumbprint string // SHA-1, upper case hex; "" for Remote Desktop with no certificate chosen
	Port       int    // the port it listens on, if known
	// Host is the host name of an SNI binding ("www.example.com" for
	// "www.example.com:443"): the binding answers only to that name.
	Host string
}

const (
	remoteDesktop = "Remote Desktop" // the service's name in the report

	rdpKey       = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	httpKey      = `SYSTEM\CurrentControlSet\Services\HTTP\Parameters`
	iisAppID     = "4dc3e181-e14b-4a21-b022-59fc669b0914"
	defaultRDP   = 3389
	sha1HashSize = 20
)

// ReadWindowsServices reads the thumbprints Remote Desktop and HTTP.sys are
// set to use.
func ReadWindowsServices(registry ServiceRegistry) []WindowsBinding {
	bindings := []WindowsBinding{}

	// Windows sets the port on every machine, but the hash only where someone
	// chose a certificate.
	hash, chosen := registry.Binary(rdpKey, "SSLCertificateSHA1Hash")
	chosen = chosen && len(hash) == sha1HashSize
	port, portSet := registry.Number(rdpKey, "PortNumber")
	if chosen || portSet {
		rdp := WindowsBinding{Service: remoteDesktop, Where: `HKLM\` + rdpKey, Port: defaultRDP}
		if portSet {
			rdp.Port = int(port)
		}
		if chosen {
			rdp.Thumbprint = strings.ToUpper(hex.EncodeToString(hash))
		}
		bindings = append(bindings, rdp)
	}

	for _, folder := range []string{"SslBindingInfo", "SslSniBindingInfo"} {
		parent := httpKey + `\` + folder
		for _, name := range registry.SubKeys(parent) {
			key := parent + `\` + name
			// Current Windows names an SNI binding by a GUID and keeps its
			// host name and port in a value; older ones used them as the
			// key's name.
			if text, found := registry.Text(key, "HostnamePort"); found {
				name = text
			}
			hash, found := registry.Binary(key, "SslCertHash")
			if !found || len(hash) != sha1HashSize {
				continue
			}
			binding := WindowsBinding{
				Service:    httpService(registry, key),
				Where:      `HKLM\` + key,
				Thumbprint: strings.ToUpper(hex.EncodeToString(hash)),
				Port:       portOf(name),
			}
			if folder == "SslSniBindingInfo" {
				binding.Host = hostOf(name)
			}
			bindings = append(bindings, binding)
		}
	}
	return bindings
}

// httpService names the program that owns an HTTP.sys binding, from its
// AppId (a GUID stored as 16 bytes).
func httpService(registry ServiceRegistry, key string) string {
	id, found := registry.Binary(key, "AppId")
	if !found || len(id) != 16 {
		return "HTTP.sys binding"
	}
	guid := fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(id[0:4]),
		binary.LittleEndian.Uint16(id[4:6]), binary.LittleEndian.Uint16(id[6:8]), id[8:10], id[10:16])
	if guid == iisAppID {
		return "IIS (HTTP.sys)"
	}
	return "HTTP.sys binding (application " + guid + ")"
}

// portOf takes the port off the end of a binding's name: "0.0.0.0:443",
// "[::]:443" or "www.example.com:443".
func portOf(name string) int {
	port, err := strconv.Atoi(name[strings.LastIndex(name, ":")+1:])
	if err != nil {
		return 0
	}
	return port
}

// hostOf takes the port off the end of an SNI binding's name and gives what
// is left: "www.example.com:443" is "www.example.com".
func hostOf(name string) string {
	return name[:max(strings.LastIndex(name, ":"), 0)]
}

// AttachWindowsServices adds each binding to the certificate with that
// thumbprint among the machine's own, and reports a binding whose
// certificate is not among them.
func (r *Result) AttachWindowsServices(bindings []WindowsBinding) {
	// With no thumbprint set, Remote Desktop uses the certificate in its own
	// store (the self-signed one it makes for itself).
	rdpChosen, rdpPort := false, defaultRDP
	for _, binding := range bindings {
		if binding.Service == remoteDesktop {
			rdpChosen, rdpPort = binding.Thumbprint != "", binding.Port
		}
	}
	if !rdpChosen {
		for i := range r.Certificates {
			own := &r.Certificates[i]
			if own.Owner == "machine" && strings.HasSuffix(own.Store, `\Remote Desktop`) {
				own.Services = addService(own.Services, ServiceUse{Service: remoteDesktop, Port: rdpPort,
					Config: own.Store + " (no certificate is chosen, so Remote Desktop uses the one in this store)"})
			}
		}
	}
	for _, binding := range bindings {
		if binding.Thumbprint == "" {
			continue // done above
		}
		attached := false
		for i := range r.Certificates {
			own := &r.Certificates[i]
			if own.Owner != "machine" || !strings.EqualFold(own.Thumbprint, binding.Thumbprint) {
				continue
			}
			use := ServiceUse{Service: binding.Service, Config: binding.Where, Port: binding.Port, Host: binding.Host}
			own.Services = addService(own.Services, use)
			attached = true
		}
		if !attached {
			r.Problems = append(r.Problems, binding.Service+" ("+binding.Where+") is set to use the certificate with thumbprint "+
				binding.Thumbprint+", which is not in the machine's Personal, WebHosting or Remote Desktop store")
		}
	}
}
