package wincrypto

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
)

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
