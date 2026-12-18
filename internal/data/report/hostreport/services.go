package hostreport

import "github.com/clavesight/clavesight/internal/data/report/tlsreport"

// ServiceCheck is the result of connecting to the services listening on the
// machine, to see what they accept.
type ServiceCheck struct {
	Services []Service `json:"services"`
}

// Service is one listening TCP port and what connecting to it showed.
type Service struct {
	Port int `json:"port"`
	// Transport is "tcp": only TCP ports are connected to. It is recorded
	// so that UDP services can be added without a port's meaning changing.
	// Empty in records written before it was added, which are TCP too.
	Transport string   `json:"transport,omitempty"`
	Address   string   `json:"address"`  // the address connected to
	Programs  []string `json:"programs"` // who listens ("System" is Windows' own)

	// Container names the running container the service is in ("Docker
	// container web"), "" for one of the machine's own. Address is then the
	// container's own network address.
	Container string `json:"container,omitempty"`

	// Application is the kind of Java server the program is ("Tomcat"), where
	// it could be told; Home is the folder its configuration is under. Home
	// only passes from the choice of ports to the probing, so it is not in
	// the report.
	Application string `json:"application,omitempty"`
	Home        string `json:"-"`

	// Protocol is what the port was taken to speak: "auto" (looked at),
	// "tls" or a STARTTLS protocol. Service is the scan's name for it.
	Protocol string `json:"protocol,omitempty"`
	Service  string `json:"service,omitempty"`

	// NotChecked says why there is no result: not connected to, or no TLS
	// there.
	NotChecked string `json:"not_checked,omitempty"`

	// TLS is what the service accepted, if it speaks TLS.
	TLS *tlsreport.Report `json:"tls"`

	// Sites are the answers for other host names on this port, where a web
	// server holds several sites (virtual hosts) and one answers differently
	// from the default (TLS). A name whose answer is the same is left out.
	// Reports from before this field read as a port with no other sites.
	Sites []SiteResult `json:"sites"`

	// NamesSkipped says why some of the web server's names were not tried on
	// this port ("a wildcard name", "more than 10 names on the port").
	NamesSkipped []string `json:"names_skipped"`

	// Site is the host name an entry stands for when a service's other
	// sites are laid out as entries of their own, for the readiness parts,
	// the tables and the CBOM. It is empty for the port's default answer and
	// never in the report.
	Site string `json:"-"`

	// IsMySQLServer is set when the listener is the MySQL or MariaDB server
	// itself, on loopback, where it does not count connections. Any other
	// port that turns out to speak MySQL is not probed. It is only passed
	// from the choice of ports to the probing, so it is not in the report.
	IsMySQLServer bool `json:"-"`
}

// SiteResult is what a service accepted when a host name was sent that
// differs from the default site's answer.
type SiteResult struct {
	Name string            `json:"name"` // the server name sent, from the configuration
	TLS  *tlsreport.Report `json:"tls"`
}

// ServiceSetting is one TLS setting in a service's configuration, as written.
type ServiceSetting struct {
	Service string `json:"service"` // "nginx", "Apache"
	// Programs are the names of the service's programs.
	Programs []string `json:"programs"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Name     string   `json:"name"` // in lower case
	Value    string   `json:"value"`

	// Version is the service's version, where a setting's meaning depends
	// on it ("16", "8.4.13").
	Version string `json:"version,omitempty"`
	// Default says the setting is not in the file: Value is what the service
	// then does, and Line is 0.
	Default bool `json:"default"`
	// LocalOnly says the service takes connections from this machine only.
	LocalOnly bool `json:"local_only"`
}
