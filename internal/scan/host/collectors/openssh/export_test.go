package openssh

import (
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
)

// ReadAuthorizedKeys reads the authorized keys files as a scan does, for
// the tests in package openssh_test (which cannot be in this package: they
// use the policy, which uses the list of subjects, which holds this one).
// With sorted, the keys are sorted into the lists too.
func ReadAuthorizedKeys(root, setting, command string, sorted bool) *opensshreport.AuthorizedKeys {
	a, keys := readAuthorizedKeys(root, setting, command)
	if sorted {
		sortAuthorizedKeys(map[*opensshreport.AuthorizedKeys][]authorizedKey{a: keys})
	}
	return a
}
