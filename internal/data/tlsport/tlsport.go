// Package tlsport lists the well-known ports that speak TLS from the first
// byte, or usually have a web server on them: what is usually there, and
// what Clavesight does about it. A new port is one line here.
//
// Ports that start in plain text and then change to TLS (STARTTLS) are not
// listed; who needs them keeps them by protocol.
package tlsport

import "strconv"

// Port is what is known about one port.
type Port struct {
	Number int

	// Service is what is usually there, as the report names it. Nothing in
	// TLS itself says what is behind a port, so it is a guess from the
	// number. Empty if the port suggests nothing in particular.
	Service string

	// Connect says that the host scan connects to it with TLS when it
	// finds it listening (--probe-services). A port left out here is still
	// connected to if its program is known.
	Connect bool

	// Web is a port where web servers and VPN portals usually listen: a
	// scan makes an HTTPS request there, to see a redirect.
	Web bool

	// NeverHTTP is a port that never carries HTTPS, so there is no point
	// asking it for a web page, and some would record or complain about
	// the request.
	NeverHTTP bool
}

// ports is in the order of the numbers.
var ports = []Port{
	{Number: 443, Service: "HTTPS (TLS)", Connect: true, Web: true},
	{Number: 444, Web: true},
	{Number: 465, Service: "SMTPS (TLS)", Connect: true, NeverHTTP: true},
	{Number: 563, Service: "NNTPS (TLS)", Connect: true, NeverHTTP: true},
	{Number: 636, Service: "LDAPS (TLS)", Connect: true, NeverHTTP: true},
	{Number: 853, Service: "DNS over TLS", Connect: true, NeverHTTP: true},
	{Number: 989, Service: "FTPS data (TLS)", Connect: true, NeverHTTP: true},
	{Number: 990, Service: "FTPS (TLS)", Connect: true, NeverHTTP: true},
	{Number: 993, Service: "IMAPS (TLS)", Connect: true, NeverHTTP: true},
	{Number: 995, Service: "POP3S (TLS)", Connect: true, NeverHTTP: true},
	{Number: 2484, Service: "Oracle Database TCPS (TLS)", Connect: true, NeverHTTP: true},
	{Number: 3269, Service: "LDAPS (TLS, Global Catalog)", Connect: true, NeverHTTP: true},
	{Number: 4433, Web: true},
	{Number: 4443, Web: true},
	{Number: 4460, Service: "NTS key exchange (secure time)", Connect: true, NeverHTTP: true},
	{Number: 5061, Service: "SIP over TLS", Connect: true, NeverHTTP: true},
	{Number: 5223, Service: "XMPP over TLS", Connect: true, NeverHTTP: true},
	{Number: 5671, Service: "AMQPS (TLS)", Connect: true, NeverHTTP: true},
	{Number: 5696, Service: "KMIP (key management, TLS)", Connect: true, NeverHTTP: true},
	{Number: 5986, Service: "WinRM over HTTPS (TLS)", Connect: true},
	// Redis, and MongoDB and SNMP below, are usually met without TLS, or
	// over UDP, so the host scan does not connect by the number alone.
	{Number: 6379, Service: "Redis (TLS)", NeverHTTP: true},
	{Number: 6380, Service: "Redis (TLS)", Connect: true, NeverHTTP: true},
	{Number: 6514, Service: "Syslog over TLS", Connect: true, NeverHTTP: true},
	{Number: 6697, Service: "IRC over TLS", Connect: true, NeverHTTP: true},
	{Number: 8443, Service: "HTTPS (TLS)", Connect: true, Web: true},
	{Number: 8883, Service: "MQTT over TLS", Connect: true, NeverHTTP: true},
	{Number: 9443, Web: true},
	{Number: 10161, Service: "SNMP over TLS", NeverHTTP: true},
	{Number: 10162, Service: "SNMP traps over TLS", NeverHTTP: true},
	{Number: 10443, Web: true},
	{Number: 27017, Service: "MongoDB (TLS)", NeverHTTP: true},
}

// byNumber finds a port by its number as text, as a scan has it.
var byNumber = func() map[string]Port {
	m := map[string]Port{}
	for _, p := range ports {
		m[strconv.Itoa(p.Number)] = p
	}
	return m
}()

// Lookup gives what is known about a port; for a port that is not listed, a
// Port with nothing set.
func Lookup(number string) Port { return byNumber[number] }

// Connected lists the numbers of the ports the host scan connects to.
func Connected() []int {
	numbers := []int{}
	for _, p := range ports {
		if p.Connect {
			numbers = append(numbers, p.Number)
		}
	}
	return numbers
}
