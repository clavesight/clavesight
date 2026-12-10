module github.com/clavesight/clavesight

go 1.27.4

// Read certificates with a negative serial number, as Java and OpenSSL do:
// some trusted roots have one (EC-ACC, still in Debian's Java cacerts),
// and a scanner reports what is there rather than refusing it. Go has
// refused them by default since Go 1.23.
godebug x509negativeserial=1

require (
	golang.org/x/crypto v0.60.0
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
)
