// Package wincrypto describes Windows' own cryptography, for the host scan
// ("clavesight host") on Windows:
//
//   - the system files that hold it, with their versions: CNG ("Cryptography
//     API: Next Generation", bcrypt.dll and bcryptprimitives.dll, with the
//     kernel's copy cng.sys), its key storage (ncrypt.dll), SChannel
//     (schannel.dll and its CNG provider ncryptsslp.dll), the older
//     CryptoAPI providers (rsaenh.dll, dssenh.dll) and the certificate
//     functions (crypt32.dll). They are updated with Windows, so their
//     versions follow the Windows build and update;
//   - the public-key algorithms CNG offers, asked from CNG itself, which
//     shows directly whether this Windows has ML-KEM and ML-DSA (added to
//     CNG in Windows 11 24H2 and Windows Server 2025 updates).
//
// Nothing is changed, and no keys are made: CNG is only asked for its
// list. The Windows code is in wincrypto_windows.go; on other systems
// there is nothing to report.
package wincrypto

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
)

// SystemFile is one of Windows' cryptography files.
type SystemFile struct {
	Name        string // "bcryptprimitives.dll"
	Path        string
	Version     string // the file version, "10.0.26100.33648"
	Description string // Microsoft's description, "Windows Cryptographic Primitives Library"
	Role        string // what it does, in plain words (systemFiles in wincrypto_windows.go)
}

// Algorithm is one public-key algorithm CNG offers.
type Algorithm struct {
	Name string // as CNG names it: "RSA", "ECDH_P256", "ML-KEM"
	Kind string // "key agreement", "signature", "encryption", "key encapsulation"
}

// Capabilities picks out notable algorithms from CNG's list: the
// post-quantum ones.
func Capabilities(algorithms []windowsreport.CNGAlgorithm) []string {
	capabilities := []string{}
	for _, wanted := range []string{catalogue.MLKEM, catalogue.MLDSA, catalogue.SLHDSA} {
		for _, a := range algorithms {
			if strings.EqualFold(a.Name, wanted) || strings.HasPrefix(strings.ToUpper(a.Name), wanted+"-") {
				capabilities = append(capabilities, wanted)
				break
			}
		}
	}
	return capabilities
}
