module github.com/clavesight/clavesight

go 1.27.5

// Read certificates with a negative serial number, as Java and OpenSSL do:
// some trusted roots have one (EC-ACC, still in Debian's Java cacerts),
// and a scanner reports what is there rather than refusing it. Go has
// refused them by default since Go 1.23.
godebug x509negativeserial=1

require (
	github.com/spf13/cobra v1.10.2
	github.com/spf13/pflag v1.1.0
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
)

require github.com/inconshreveable/mousetrap v1.1.0 // indirect
