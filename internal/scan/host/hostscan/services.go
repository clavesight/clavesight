package hostscan

// This file connects to the services listening on this machine, with the
// network scanner, for the subjects that ask (subject.Probing). Which ports,
// and what to make of the results, is the subject's business.

import (
	"encoding/json"
	"errors"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/scan/scanner"
	"github.com/clavesight/clavesight/internal/subject"
)

// probeTimeout is how long each connection and reply may take. The services
// are on this machine, so they answer at once or not at all.
const probeTimeout = 3 * time.Second

// probeServices connects to the listening services and records what each
// accepted. They are done one at a time, to be gentle with them.
//
// root is where the configuration files are read from, to learn the host
// names a web server answers to on each port.
func probeServices(report *hostreport.Report, root string, processes *processreport.Result, pol *policy.Policy) {
	if processes == nil {
		report.Problems = append(report.Problems, "services were not checked: the running programs could not be read")
		return
	}
	check := &hostreport.ServiceCheck{Services: []hostreport.Service{}}
	roots := []string{}
	targets := []subject.ProbeTarget{}
	add := func(found []subject.ProbeTarget, container, folder string) {
		for _, service := range found {
			if container != "" && slices.ContainsFunc(targets, func(other subject.ProbeTarget) bool {
				return other.Address == service.Address && other.Port == service.Port
			}) {
				continue // a container on this machine's network: already there
			}
			service.Container = container
			targets = append(targets, service)
			roots = append(roots, folder)
		}
	}
	add(targetsOf(*processes), "", root)
	for _, container := range containerTargets(root, report) {
		add(container.services, container.name, container.root)
	}
	// Each folder's names are read once.
	names := map[string]map[int]*serviceconf.WebPort{}
	for i := range targets {
		service := &targets[i]
		if service.NotChecked != "" {
			continue
		}
		if names[roots[i]+"|"+service.Container] == nil {
			names[roots[i]+"|"+service.Container] = webNames(roots[i], report.Certificates, service.Container, map[string][]string{
				"Tomcat":      javaHomes(targets, roots, roots[i], service.Container, "Tomcat"),
				"Jetty":       javaHomes(targets, roots, roots[i], service.Container, "Jetty"),
				"WildFly":     javaHomes(targets, roots, roots[i], service.Container, "WildFly"),
				"Spring Boot": javaHomes(targets, roots, roots[i], service.Container, "Spring Boot"),
				"Quarkus":     javaHomes(targets, roots, roots[i], service.Container, "Quarkus"),
			})
		}
		// What a service sends is another program's choice, so a fault in
		// reading it is that service's alone.
		before := service.ReportService
		what := "checking the service on " + net.JoinHostPort(service.Address, strconv.Itoa(service.Port))
		if !guard(report, what, func() {
			refused := probeService(service, report.Machine.HostName, pol)
			if web := names[roots[i]+"|"+service.Container][service.Port]; web != nil {
				service.NamesSkipped = web.Skipped
				probeSites(service, web.Names, report.Machine.HostName, refused, pol)
			}
		}) {
			service.ReportService = before
			service.NotChecked = "an internal error stopped the check (see PROBLEMS)"
		}
	}
	for _, target := range targets {
		check.Services = append(check.Services, target.ReportService)
	}
	report.ServiceCheck = check
}

// javaHomes lists the folders the servers of one kind ("Tomcat", "Jetty")
// among the services were started with, for one root and container.
func javaHomes(services []subject.ProbeTarget, roots []string, root, container, application string) []string {
	homes := []string{}
	for i, service := range services {
		if service.Application == application && service.Home != "" && roots[i] == root && service.Container == container &&
			!slices.Contains(homes, service.Home) {
			homes = append(homes, service.Home)
		}
	}
	return homes
}

// targetsOf asks the subjects which of the programs' ports to connect to.
func targetsOf(processes processreport.Result) []subject.ProbeTarget {
	found := []subject.ProbeTarget{}
	for _, s := range subjects.Hosts {
		if probing, ok := s.(subject.Probing); ok {
			found = append(found, probing.Targets(processes)...)
		}
	}
	return found
}

// containerServices are the services found in one running container, and
// where its files are.
type containerServices struct {
	name     string
	root     string
	services []subject.ProbeTarget
}

// containerTargets finds the services in the running containers (the
// machine's own scan only). The container's network is its own, so its
// services are connected to at its own address: reachable from this machine
// for Docker's bridge, Podman's network (as root) and a Kubernetes pod's
// address. One that cannot be reached says so. A service already connected
// to at the same address and port (a container on this machine's network)
// is not done twice.
func containerTargets(root string, report *hostreport.Report) []containerServices {
	if runtime.GOOS != "linux" || (root != "/" && root != "") {
		return nil
	}
	found := []containerServices{}
	for _, container := range containers.FindRunning() {
		processes, err := running.ReadContainer(container.Pid)
		if err != nil {
			report.Problems = append(report.Problems, "the services of container "+container.Name+
				" were not checked: its programs could not be read: "+err.Error())
			continue
		}
		address, shared := running.ContainerAddress(container.Pid)
		services := targetsOf(processes)
		for i := range services {
			switch {
			case shared: // this machine's network: the addresses are ours
			case address == "":
				services[i].NotChecked = "the container's network address could not be found"
			case services[i].Address == "127.0.0.1" || services[i].Address == "::1":
				services[i].Address = address // open on every address: reached on its own
			}
			// A port open to the container only (127.0.0.1) is not in the list.
		}
		if len(services) > 0 {
			found = append(found, containerServices{name: container.Name, root: container.Root, services: services})
		}
	}
	return found
}

// webNames gives what the configuration and the certificates say about each
// TLS port: the host names to try, and why others were left out. The
// configuration names come first (nginx and Apache say which port each is
// for). The names in the certificates the services use are added for the
// ports those services listen on: whatever the proxy, they are the names
// clients ask for.
func webNames(root string, certificates []hostreport.MachineCertificate, container string, homes map[string][]string) map[int]*serviceconf.WebPort {
	names := map[int]*serviceconf.WebPort{}
	entry := func(port int) *serviceconf.WebPort {
		if names[port] == nil {
			names[port] = &serviceconf.WebPort{Port: port, Names: []string{}, Skipped: []string{}}
		}
		return names[port]
	}
	for _, port := range serviceconf.WebHosts(root) {
		port := port
		names[port.Port] = &port
	}
	for _, home := range homes["Tomcat"] { // read from the folder each was started with
		for _, port := range serviceconf.TomcatPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, home := range homes["WildFly"] { // standalone.xml: the HTTPS listeners and their keystores
		for _, port := range serviceconf.WildFlyPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, jar := range homes["Spring Boot"] { // the jar: settings in it and next to it
		for _, port := range serviceconf.SpringBootPorts(root, jar) {
			entry(port.Port).Merge(port)
		}
	}
	for _, jar := range homes["Quarkus"] { // quarkus-run.jar: settings in it, beside it, and Keycloak's keycloak.conf
		for _, port := range serviceconf.QuarkusPorts(root, jar) {
			entry(port.Port).Merge(port)
		}
	}
	for _, home := range homes["Jetty"] { // and the names in each keystore its settings open
		for _, port := range serviceconf.JettyPorts(root, home) {
			entry(port.Port).Merge(port)
		}
	}
	for _, certificate := range certificates {
		if certificate.Container != container { // a container's ports are its own
			continue
		}
		for _, use := range certificate.UsedBy {
			if use.Use != hostreport.UseListening {
				continue
			}
			for _, port := range use.Ports {
				entry(port).Add(certificate.DNSNames)
				if use.Host != "" { // a binding made for one name
					entry(port).Add([]string{use.Host})
				}
			}
		}
	}
	return names
}

// probeSites connects to a port again for each name its web server answers
// to, and keeps the answers that differ from the default's. already is the
// name the default was asked with.
//
// A server that serves only the sites it has names for (IIS with only SNI
// bindings, nginx with ssl_reject_handshake) turns the default away. Then
// refused is set: the first name that is answered takes the default's place,
// and the others are compared with it. A port that did not answer for any
// other reason, such as one that does not speak TLS, is left alone.
func probeSites(service *subject.ProbeTarget, names []string, already string, refused bool, pol *policy.Policy) {
	if service.TLS == nil && !refused {
		return
	}
	original := service.NotChecked
	for _, name := range names {
		if name == already { // the default was asked with this name
			continue
		}
		if service.TLS == nil {
			service.NotChecked = ""
			probeNamed(service, name, pol)
			continue
		}
		other := *service
		other.TLS, other.NotChecked = nil, ""
		probeNamed(&other, name, pol)
		switch {
		case other.TLS == nil:
			// Said, not dropped: a site that could not be tried is not a
			// site that answers like the default.
			service.NamesSkipped = append(service.NamesSkipped, "no answer for "+name+": "+other.NotChecked)
		case !sameAnswer(service.TLS, other.TLS):
			service.Sites = append(service.Sites, hostreport.SiteResult{Name: name, TLS: other.TLS})
		}
	}
	if service.TLS == nil { // no name got an answer either: the first reason stands
		service.NotChecked = original
	}
}

// sameAnswer says whether two scans of one port found the same thing. The
// name sent and the session features are not compared: the first is the
// difference being tried, and the second is slow to read and not about the
// site.
func sameAnswer(a, b *tlsreport.Report) bool {
	plain := func(r *tlsreport.Report) string {
		copied := *r
		copied.ServerNameSent, copied.SessionFeatures = "", nil
		text, _ := json.Marshal(copied)
		return string(text)
	}
	return plain(a) == plain(b)
}

// probeService scans one port. The machine's name is sent as the server
// name first, as some servers answer only to a name, and if that gets
// nowhere the scan is made again without one. refused says the port did not
// answer either way (as opposed to answering, or not being TLS).
func probeService(service *subject.ProbeTarget, hostName string, pol *policy.Policy) (refused bool) {
	// failure is why the first attempt got nowhere: the second, without a
	// name, can fail only because it has none.
	var failure string
	for _, name := range []string{hostName, ""} {
		done, why := attempt(service, name, pol)
		if done {
			return false
		}
		if failure == "" {
			failure = why
		}
	}
	service.NotChecked = failure
	return true
}

// probeNamed scans one port with one server name, and records what it
// accepted or why not.
func probeNamed(service *subject.ProbeTarget, name string, pol *policy.Policy) {
	if done, why := attempt(service, name, pol); !done {
		service.NotChecked = why
	}
}

// attempt scans the port once with the given server name. It says whether
// that settled the matter (the service's result, or NotChecked, is set), and
// if not, why the attempt failed.
func attempt(service *subject.ProbeTarget, name string, pol *policy.Policy) (done bool, failure string) {
	result, err := scanner.Scan(scanner.Options{
		Host: service.Address, Port: strconv.Itoa(service.Port), Protocol: service.Protocol, ServerName: name,
		Timeout: probeTimeout, Policy: pol,
		// Only this port: no web request, and no QUIC.
		RedirectCheck: scanner.RedirectOff, QUICCheck: scanner.QUICCheckOff,
		// Anything that greets as MySQL is left alone, unless it is
		// the database server itself, on loopback.
		StopAtMySQL: !service.IsMySQLServer,
	})
	switch {
	case errors.Is(err, scanner.ErrMySQLLeftAlone):
		// Not a second try either: that is one more counted connection.
		service.NotChecked = err.Error()
		return true, ""
	case err != nil:
		return false, err.Error()
	case result.TLS == nil:
		service.NotChecked = "not TLS (" + result.Service + ")"
		return true, ""
	case !acceptedAVersion(result):
		return false, refused(result)
	}
	service.Service, service.TLS = result.Service, result.TLS
	return true, ""
}

// acceptedAVersion says whether the scan got as far as a TLS version.
func acceptedAVersion(result *netreport.Server) bool {
	for _, version := range result.TLS.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

// refused says that no TLS version was accepted, with what the scan saw
// ("server replied 454 TLS currently unavailable").
func refused(result *netreport.Server) string {
	text := "no TLS connection was accepted"
	if len(result.TLS.Problems) == 0 {
		return text
	}
	seen := result.TLS.Problems[0]
	if _, after, found := strings.Cut(seen, "(results may be incomplete): "); found {
		return text + ": " + after
	}
	return text
}
