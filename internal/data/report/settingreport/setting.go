// Package settingreport is what a setting allows, in the form every topic of
// a machine's report uses: an algorithm it names, or a known weakness it does
// or does not refuse.
package settingreport

// Algorithm is one algorithm a setting allows.
type Algorithm struct {
	Name       string   `json:"name"`
	Primitives []string `json:"primitives"`
}

// Check is one known weakness of a program or a Java installation, and
// whether its settings refuse it.
type Check struct {
	Name       string   `json:"name"`
	Setting    string   `json:"setting"`
	Status     string   `json:"status"` // "disabled", "partly disabled" or "allowed"
	Detail     string   `json:"detail,omitempty"`
	Primitives []string `json:"primitives"`
}

// CheckItem is one check of a program or installation, as judged.
func CheckItem(path, check string) string { return path + ": " + check }
