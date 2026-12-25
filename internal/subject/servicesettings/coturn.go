package servicesettings

// coturn, the relay of many video call systems. Its "ec-curve-name" takes one
// curve, and one it has a number for: an ML-KEM name is refused ("unknown curve
// name") and classical key exchange is used, so any value rules ML-KEM out.
//
// Tried with 4.19.2 (AlmaLinux 10) and FreeBSD 15.1's release. With no setting
// both accept ML-KEM, though the help says that the default is prime256v1.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var coturn = service{
	names:   []string{servicereport.Coturn},
	ciphers: listIn("cipher-list"),
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if s.Name == "ec-curve-name" {
			return "sets one classical curve, and takes no ML-KEM name", "remove the line"
		}
		return "", ""
	},
	versions: func(servicereport.Setting) []string { return nil },
}
