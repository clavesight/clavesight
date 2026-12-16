package main

// This file lists the ports and services that "clavesight nmap-to-list"
// leaves out of the list it writes (as comments, for the person to switch
// back on if they want them scanned).
//
// A scan opens a connection to a port and sends the first bytes of a
// protocol, to see what answers. That is harmless for a web server and is
// not for some equipment: a network printer may print whatever it is sent,
// and industrial and medical equipment can react badly to traffic it does
// not expect. nmap finds these ports open like any other, so the list the
// conversion writes does not scan them unless the person says so.
//
// This is a safety net, not a guarantee. It knows only the ports and
// service names below. The real control is what nmap is asked to scan
// (its -p option, and the networks it is pointed at).
//
// To add a port or service, add a line to the lists below. The documentation
// of "nmap-to-list" (docs/SERVERS.md) lists them too.

import "strings"

// A kind of equipment, with what can go wrong if it is probed.
const (
	kindPrinter    = "printer"
	kindIndustrial = "industrial control"
	kindMedical    = "medical equipment"
)

// whyRisky says what can go wrong with each kind, for the comment on the
// line that is left out.
var whyRisky = map[string]string{
	kindPrinter:    "may print what is sent",
	kindIndustrial: "may react badly to being probed",
	kindMedical:    "may react badly to being probed",
}

// riskyPorts are TCP ports used by printers and by industrial and medical
// equipment.
var riskyPorts = map[string]string{
	"9100": kindPrinter, "9101": kindPrinter, "9102": kindPrinter, // raw printing (HP JetDirect)
	"515":   kindPrinter,    // line printer daemon (LPD)
	"102":   kindIndustrial, // Siemens S7, and MMS (IEC 61850)
	"502":   kindIndustrial, // Modbus
	"2404":  kindIndustrial, // IEC 60870-5-104
	"20000": kindIndustrial, // DNP3
	"44818": kindIndustrial, // EtherNet/IP
	"1911":  kindIndustrial, // Niagara Fox
	"4911":  kindIndustrial, // Niagara Fox, with TLS
	"104":   kindMedical,    // DICOM
	"11112": kindMedical,    // DICOM
	"2575":  kindMedical,    // HL7
}

// riskyServices are the names nmap gives (with -sV) to those services. A
// port with one of these names is left out whatever its number: printers
// and controllers are often set up on other ports.
var riskyServices = map[string]string{
	"jetdirect": kindPrinter, "printer": kindPrinter, "lpd": kindPrinter, "pdl-datastream": kindPrinter,
	"modbus": kindIndustrial, "mbap": kindIndustrial, "s7comm": kindIndustrial, "iso-tsap": kindIndustrial,
	"dnp": kindIndustrial, "dnp3": kindIndustrial, "iec-104": kindIndustrial, "iec104": kindIndustrial,
	"ethernetip": kindIndustrial, "enip": kindIndustrial, "fox": kindIndustrial, "niagara-fox": kindIndustrial,
	"bacnet": kindIndustrial,
	"dicom":  kindMedical, "hl7": kindMedical,
}

// riskyReason says whether an open port should be left out, and why: the
// kind of equipment, and the words for the comment on the line. A port is
// left out because of its number (TCP only) or its service name.
func riskyReason(entry nmapEntry) (kind, because string) {
	if entry.Transport == "tcp" {
		if kind, ok := riskyPorts[entry.Port]; ok {
			return kind, kind + " port: " + whyRisky[kind]
		}
	}
	// nmap's names are lower case, but do not rely on it.
	if kind, ok := riskyServices[strings.ToLower(entry.Service)]; ok {
		return kind, "nmap saw the service " + quote(entry.Service) + ", a " + kind + " service: " + whyRisky[kind]
	}
	return "", ""
}

// quote puts text in double quotes, with anything that is not a plain
// printable character replaced by a space. The name comes from nmap's
// output, which the program is not to trust to be tidy.
func quote(text string) string {
	return `"` + plain(text) + `"`
}

// plain replaces control characters (including line breaks) with spaces,
// so text from nmap's output cannot start a line of its own in the list.
func plain(text string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || (r >= 0x7f && r < 0xa0) {
			return ' '
		}
		return r
	}, text)
}
